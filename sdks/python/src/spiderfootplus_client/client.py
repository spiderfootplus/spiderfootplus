"""A client for the Spiderfootplus REST API (`spiderfootplus serve`).

Standard library only. Every method maps to one route in
crates/spiderfootplus-api/static/openapi.yaml, plus a few helpers the spec
cannot express: `wait`, `iter_events` and `stream`.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterator, List, Optional

from .types import (
    Classified,
    Correlation,
    Diff,
    Event,
    EventType,
    Grade,
    HealthState,
    ApiToken,
    KeyStatus,
    LogLine,
    ModuleMeta,
    ModuleStat,
    Monitor,
    MonitorRun,
    NewApiToken,
    PushResult,
    Rule,
    Scan,
    ScanStarted,
    ServerInfo,
    TypeCount,
)

DEFAULT_URL = "http://127.0.0.1:5001"
#: Statuses after which a scan no longer changes.
DONE = frozenset({"FINISHED", "ABORTED", "FAILED"})


class ApiError(Exception):
    """The server answered with an error status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


class Client:
    """Talks to one Spiderfootplus server.

    ``url`` defaults to ``SPIDERFOOTPLUS_URL`` or http://127.0.0.1:5001, and
    ``token`` to ``SPIDERFOOTPLUS_API_TOKEN`` (the token `spiderfootplus serve`
    prints; leave it unset for a server run with ``--no-auth``).
    """

    def __init__(
        self,
        url: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        self.url = (url or os.environ.get("SPIDERFOOTPLUS_URL") or DEFAULT_URL).rstrip("/")
        self.token = token if token is not None else os.environ.get("SPIDERFOOTPLUS_API_TOKEN")
        self.timeout = timeout

    # -- plumbing ---------------------------------------------------------

    def _open(
        self,
        method: str,
        path: str,
        query: Optional[Dict[str, Any]] = None,
        body: Any = None,
        timeout: Optional[float] = None,
        accept: str = "application/json",
    ):
        url = self.url + path
        if query:
            q = {k: v for k, v in query.items() if v is not None}
            if q:
                url += "?" + urllib.parse.urlencode(q)
        data = None
        headers = {"Accept": accept, "User-Agent": "spiderfootplus-client-python"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            return urllib.request.urlopen(req, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                msg = json.loads(raw).get("error") or raw
            except (ValueError, AttributeError):
                msg = raw or e.reason
            raise ApiError(e.code, str(msg).strip()) from None

    def _call(self, method: str, path: str, query=None, body=None) -> Any:
        with self._open(method, path, query, body) as res:
            raw = res.read()
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return raw.decode("utf-8", "replace")

    # -- server -----------------------------------------------------------

    def version(self) -> Dict[str, str]:
        """Server name and version."""
        return self._call("GET", "/api/version")

    def openapi(self) -> Dict[str, Any]:
        """The server's OpenAPI document."""
        return self._call("GET", "/api/openapi.json")

    def modules(self) -> List[ModuleMeta]:
        return self._call("GET", "/api/modules")

    def event_types(self) -> List[EventType]:
        return self._call("GET", "/api/event-types")

    def rules(self) -> List[Rule]:
        """Bundled correlation rules, to explain a finding."""
        return self._call("GET", "/api/rules")

    # -- API keys ---------------------------------------------------------

    def keys(self) -> List[KeyStatus]:
        """Modules that take an API key, and whether each has one. Keys are never returned."""
        return self._call("GET", "/api/keys")

    def set_key(self, module: str, key: str) -> KeyStatus:
        """Store a module's key (encrypted); scans started from now on use it."""
        return self._call("PUT", f"/api/keys/{_q(module)}", body={"key": key})

    def delete_key(self, module: str) -> None:
        self._call("DELETE", f"/api/keys/{_q(module)}")

    # -- cloud ------------------------------------------------------------

    def cloud(self) -> Dict[str, Any]:
        """Whether the server holds a Spiderfootplus Cloud token, and the site it pushes to."""
        return self._call("GET", "/api/cloud")

    # -- monitors ---------------------------------------------------------

    def monitors(self) -> List[Monitor]:
        return self._call("GET", "/api/monitors")

    def create_monitor(self, target: str, **fields: Any) -> Monitor:
        """Create a monitor. Fields: name, use_case, modules, every_secs (>= 900),
        webhook, webhook_secret, alert_on, enabled."""
        return self._call("POST", "/api/monitors", body={"target": target, **fields})

    def monitor(self, monitor_id: str) -> Monitor:
        return self._call("GET", f"/api/monitors/{_q(monitor_id)}")

    def update_monitor(self, monitor_id: str, **fields: Any) -> Monitor:
        """Change a monitor (not its target). An empty webhook or webhook_secret clears it."""
        return self._call("PATCH", f"/api/monitors/{_q(monitor_id)}", body=fields)

    def delete_monitor(self, monitor_id: str) -> None:
        """Delete a monitor; its scans are kept."""
        self._call("DELETE", f"/api/monitors/{_q(monitor_id)}")

    def run_monitor(self, monitor_id: str) -> None:
        """Run a monitor now, outside its schedule."""
        self._call("POST", f"/api/monitors/{_q(monitor_id)}/run")

    def monitor_runs(self, monitor_id: str) -> List[MonitorRun]:
        """The monitor's runs (up to the last 100), newest first."""
        return self._call("GET", f"/api/monitors/{_q(monitor_id)}/runs")

    def test_monitor(self, monitor_id: str) -> Dict[str, Any]:
        """Send a signed sample alert to the monitor's webhook. Raises
        ApiError(400) when it has none, (502) when the webhook refuses it."""
        return self._call("POST", f"/api/monitors/{_q(monitor_id)}/test")

    # -- data-source health -------------------------------------------------

    def health(self) -> HealthState:
        """The latest data-source health check, and whether one is running."""
        return self._call("GET", "/api/health")

    def check_health(self) -> None:
        """Start a health check of every module's data source (a minute or two)."""
        self._call("POST", "/api/health")

    # -- server ------------------------------------------------------------

    def server(self) -> ServerInfo:
        """What the server runs with: version, uptime, database, proxy,
        modules and keys, scans, monitors, tokens, last health check."""
        return self._call("GET", "/api/server")

    def tokens(self) -> List[ApiToken]:
        """Named API tokens (never their values). Needs the server's own token."""
        return self._call("GET", "/api/tokens")

    def create_token(
        self, name: str, read_only: bool = True, *, role: Optional[str] = None
    ) -> NewApiToken:
        """Make a named token for someone else; the answer holds the token,
        once. ``role`` is ``"read_only"`` (look at scans, nothing more),
        ``"operator"`` (also start, pause, stop and delete scans and mark
        false positives) or ``"full"`` (everything but managing tokens).
        Without it, ``read_only`` chooses between the first and the last.
        Needs the server's own token."""
        body: Dict[str, Any] = {"name": name}
        if role is None:
            body["read_only"] = read_only
        else:
            body["role"] = role
        return self._call("POST", "/api/tokens", body=body)

    def delete_token(self, token_id: str) -> None:
        """Revoke a named token; it stops working at once."""
        self._call("DELETE", f"/api/tokens/{_q(token_id)}")

    # -- scans ------------------------------------------------------------

    def classify(self, target: str) -> Classified:
        """How a target would be read (kind, value, spec), without starting a
        scan. Usernames and names need the ``kind:value`` form
        (``username:jsmith``). Raises ApiError(422) when it is not recognised;
        the message says how to mark it."""
        return self._call("GET", "/api/targets/classify", query={"q": target})

    def scans(self, limit: Optional[int] = None, offset: int = 0) -> List[Scan]:
        """Scans, newest first: every scan, or one page of them with ``limit``
        (up to 1000) and ``offset``."""
        if limit is None:
            return self._call("GET", "/api/scans")
        return self._call("GET", "/api/scans", query={"limit": limit, "offset": offset})

    def start_scan(
        self,
        target: str,
        name: Optional[str] = None,
        modules: Optional[List[str]] = None,
        use_case: Optional[str] = None,
        options: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> ScanStarted:
        """Start a scan. ``use_case``: passive, footprint (default), investigate or all.
        ``modules`` is an explicit list; dependencies are not added.
        ``options`` sets module options for this scan only, e.g.
        ``{"port_scan": {"ports": "80,443"}}``; API keys are not accepted here."""
        body: Dict[str, Any] = {"target": target}
        if name is not None:
            body["name"] = name
        if modules is not None:
            body["modules"] = modules
        if use_case is not None:
            body["use_case"] = use_case
        if options is not None:
            body["options"] = options
        return self._call("POST", "/api/scans", body=body)

    def scan(self, scan_id: str) -> Scan:
        return self._call("GET", f"/api/scans/{_q(scan_id)}")

    def delete_scan(self, scan_id: str) -> None:
        """Delete a finished scan and its data."""
        self._call("DELETE", f"/api/scans/{_q(scan_id)}")

    def events(
        self,
        scan_id: str,
        type: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
        after: Optional[str] = None,
    ) -> List[Event]:
        """One page of a scan's events, oldest first (``limit`` up to 5000).
        ``after`` is the id of the last event of the previous page and gives
        the page that follows it (``offset`` is then ignored); it needs a
        server newer than 0.10."""
        return self._call(
            "GET",
            f"/api/scans/{_q(scan_id)}/events",
            query={"type": type, "limit": limit, "offset": offset, "after": after},
        )

    def iter_events(
        self, scan_id: str, type: Optional[str] = None, page_size: int = 1000
    ) -> Iterator[Event]:
        """Every event of a scan, fetched page by page."""
        offset = 0
        while True:
            page = self.events(scan_id, type=type, limit=page_size, offset=offset)
            yield from page
            if len(page) < page_size:
                return
            offset += len(page)

    def stats(self, scan_id: str) -> List[ModuleStat]:
        """Per-module work (events handled, errors, time spent), busiest first; live while running."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/stats")

    def summary(self, scan_id: str) -> List[TypeCount]:
        """Event counts per type."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/summary")

    def correlations(self, scan_id: str) -> List[Correlation]:
        """The scan's findings."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/correlations")

    def mark_false_positives(
        self, scan_id: str, events: List[str], false_positive: bool = True
    ) -> Dict[str, int]:
        """Mark events (by id) as false positives, or clear the mark with
        ``false_positive=False``. The findings of a scan that has ended are
        worked out again without them. Returns ``changed`` and ``findings``."""
        return self._call(
            "PUT",
            f"/api/scans/{_q(scan_id)}/false-positives",
            body={"events": events, "false_positive": false_positive},
        )

    def grade(self, scan_id: str) -> Grade:
        """Posture grade (A-F) and score."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/grade")

    def push(self, scan_id: str) -> PushResult:
        """Upload the scan to the Spiderfootplus Cloud account whose token the server holds."""
        return self._call("POST", f"/api/scans/{_q(scan_id)}/push")

    def diff(self, scan_id: str, against: Optional[str] = None) -> Diff:
        """What changed since an earlier scan (default: the previous scan of the same target)."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/diff", query={"against": against})

    def export(self, scan_id: str, format: str = "json") -> bytes:
        """Every event of the scan as a file: json, csv, gexf, sarif or xlsx."""
        with self._open(
            "GET", f"/api/scans/{_q(scan_id)}/export", query={"format": format}, accept="*/*"
        ) as res:
            return res.read()

    def logs(self, scan_id: str) -> List[LogLine]:
        """The last 500 log lines."""
        return self._call("GET", f"/api/scans/{_q(scan_id)}/logs")

    def stream(self, scan_id: str, timeout: Optional[float] = None) -> Iterator[Event]:
        """Events as a running scan finds them; ends when the scan does.
        Raises ApiError(404) if the scan is not running. If the client falls
        behind, the server says so (a ``resync`` frame) and the missed events
        are read back from the stored ones, so each event comes once."""
        res = self._open(
            "GET",
            f"/api/scans/{_q(scan_id)}/stream",
            accept="text/event-stream",
            timeout=timeout or 3600,
        )
        seen = set()
        with res:
            data: List[str] = []
            kind = "message"
            for raw in res:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("data:"):
                    value = line[5:]
                    data.append(value[1:] if value.startswith(" ") else value)
                elif line.startswith("event:"):
                    kind = line[6:].strip()
                elif line == "":
                    if kind == "resync":
                        for ev in self.iter_events(scan_id):
                            if ev.get("id") not in seen:
                                seen.add(ev.get("id"))
                                yield ev
                    elif data:
                        ev = json.loads("\n".join(data))
                        if ev.get("id") not in seen:
                            seen.add(ev.get("id"))
                            yield ev
                    data, kind = [], "message"

    def stop(self, scan_id: str) -> None:
        self._call("POST", f"/api/scans/{_q(scan_id)}/stop")

    def pause(self, scan_id: str) -> None:
        self._call("POST", f"/api/scans/{_q(scan_id)}/pause")

    def resume(self, scan_id: str) -> None:
        self._call("POST", f"/api/scans/{_q(scan_id)}/resume")

    def wait(
        self, scan_id: str, poll: float = 2.0, timeout: Optional[float] = None
    ) -> Scan:
        """Block until the scan is FINISHED, ABORTED or FAILED, and return it.
        Raises TimeoutError after ``timeout`` seconds."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            s = self.scan(scan_id)
            if s.get("status") in DONE:
                return s
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"scan {scan_id} still {s.get('status')}")
            time.sleep(poll)
