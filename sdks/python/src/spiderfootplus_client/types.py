"""Response shapes, from the schemas in openapi.yaml. Plain dicts at runtime."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, TypedDict

ScanStatus = Literal["CREATED", "RUNNING", "PAUSED", "STOPPING", "FINISHED", "ABORTED", "FAILED"]
UseCase = Literal["passive", "footprint", "investigate", "all"]
AlertOn = Literal["any", "findings", "critical", "high", "medium", "low"]


class ModuleOption(TypedDict, total=False):
    key: str
    default: str
    description: str


class ModuleMeta(TypedDict, total=False):
    name: str
    summary: str
    categories: List[str]
    use_cases: List[str]
    flags: List[str]
    watched: List[str]
    produced: List[str]
    options: List[ModuleOption]
    source: Optional[str]


class ModuleStat(TypedDict, total=False):
    module: str
    handled: int
    errors: int
    #: Time spent in handlers, summed over concurrent handlers.
    busy_ms: int
    slowest_ms: int


class EventType(TypedDict, total=False):
    name: str
    description: str
    raw: bool
    kind: Literal["ENTITY", "SUBENTITY", "DESCRIPTOR", "DATA", "INTERNAL"]


class Scan(TypedDict, total=False):
    id: str
    name: str
    target: str
    target_kind: str
    status: ScanStatus
    modules: List[str]
    created: str
    started: Optional[str]
    ended: Optional[str]
    event_count: int


class ScanStarted(TypedDict):
    id: str
    status: ScanStatus


class Event(TypedDict, total=False):
    id: str
    scan_id: str
    event_type: str
    data: str
    module: str
    source_id: Optional[str]
    confidence: int
    visibility: int
    risk: int
    generated: str
    hash: str
    on_target: bool
    false_positive: bool


class Correlation(TypedDict, total=False):
    id: str
    scan_id: str
    rule_id: str
    rule_name: str
    risk: str
    title: str
    event_ids: List[str]


class Rule(TypedDict, total=False):
    id: str
    name: str
    description: str
    risk: str


# Functional form: "from" is a Python keyword. It is "store" (the encrypted
# key store) or "config" (config file or environment variable).
KeyStatus = TypedDict(
    "KeyStatus",
    {
        "module": str,
        "summary": str,
        "source": Optional[str],
        "set": bool,
        "from": Optional[str],
        "hint": Optional[str],
    },
    total=False,
)


class Grade(TypedDict, total=False):
    grade: Literal["A", "B", "C", "D", "F"]
    score: float
    findings: int
    by_risk: Dict[str, int]


class Delta(TypedDict, total=False):
    label: str
    event_type: str
    added: List[str]
    removed: List[str]


class Diff(TypedDict, total=False):
    old_target: str
    new_target: str
    old_id: str
    new_id: str
    deltas: List[Delta]
    findings_new: List[str]
    findings_gone: List[str]


class Monitor(TypedDict, total=False):
    id: str
    target: str
    name: str
    use_case: UseCase
    modules: List[str]
    every_secs: int
    webhook: Optional[str]
    has_secret: bool
    alert_on: AlertOn
    enabled: bool
    running: bool
    created: str
    next_run: str
    last_run: Optional[str]
    last_scan: Optional[str]
    last_summary: Optional[str]
    last_error: Optional[str]


class LogLine(TypedDict, total=False):
    scan_id: str
    at: str
    module: str
    level: str
    message: str


class TypeCount(TypedDict):
    type: str
    count: int


class PushResult(TypedDict, total=False):
    id: str
    url: str
    replaced: bool
    removed_oldest: int


class Classified(TypedDict, total=False):
    """How a target string is read (GET /api/targets/classify)."""

    kind: str
    value: str
    #: The form that reads back as the same target, e.g. ``username:jsmith``.
    spec: str
    event_type: str


class HealthState(TypedDict, total=False):
    running: bool
    #: Same shape as `spiderfootplus health --json`, or None before the first check.
    report: Optional[Dict[str, Any]]
    #: When the report was made (kept across restarts).
    checked_at: Optional[str]


class MonitorRun(TypedDict, total=False):
    monitor_id: str
    scan_id: Optional[str]
    started: str
    ended: Optional[str]
    #: finished, aborted or failed; ``error`` when the scan could not start.
    status: str
    summary: Optional[str]
    #: Whether an alert was delivered.
    alerted: bool
    error: Optional[str]


class ApiToken(TypedDict, total=False):
    """A named API token. Its value is never listed, only its first characters."""

    id: str
    name: str
    prefix: str
    #: What the token may do: ``read_only`` (look at scans), ``operator`` (also
    #: start, pause, stop and delete scans and mark false positives) or
    #: ``full`` (everything but managing tokens). A server older than roles
    #: does not send it.
    role: str
    #: Read-only tokens can look at scans but not start, change or delete anything.
    read_only: bool
    created: str
    last_used: Optional[str]


class NewApiToken(ApiToken, total=False):
    #: The token itself; it is in this answer only.
    token: str


class ServerInfo(TypedDict, total=False):
    version: str
    uptime_secs: int
    url: Optional[str]
    #: ``token``, or ``off`` when the server runs with --no-auth.
    auth: str
    #: Who is asking: ``admin`` (the server's own token), ``full``,
    #: ``operator`` or ``read_only`` (a named token), or ``open`` (--no-auth).
    caller: str
    #: ``total``, ``read_only`` and ``operator``.
    tokens: Dict[str, int]
    database: str
    #: Any password in it is replaced by ``***``.
    proxy: Optional[str]
    modules: int
    keyed_modules: int
    keys_set: int
    scans: int
    #: ``total`` and ``enabled``.
    monitors: Dict[str, int]
    health_checked: Optional[str]
