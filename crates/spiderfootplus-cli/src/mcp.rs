//! A Model Context Protocol (MCP) server over stdio, so AI agents can drive
//! Spiderfootplus directly: run scans, follow them, and read findings,
//! evidence, events, changes and reports.
//!
//! Transport is newline-delimited JSON-RPC 2.0 on stdin/stdout, the stdio
//! transport every MCP client speaks. The protocol owns stdout, so all logging
//! and progress stay on stderr.
//!
//! Requests are handled concurrently: a long `scan` call does not block
//! `ping`, `scan_status` or anything else. A scan call reports progress when
//! the client sends a progress token, stops its scan when the client cancels
//! the call, and hands back the scan id when it runs past `wait_secs` so the
//! agent can poll `scan_status` instead of hitting a client timeout.

use serde_json::{json, Value};
use spiderfootplus_core::{
    scan::{ScanHandle, ScanRequest},
    Correlation, GlobalConfig, Store, Target,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use uuid::Uuid;

/// MCP revisions we speak, newest first. A client asking for one of these
/// gets it; any other request gets the newest.
const SUPPORTED: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// How long `scan` waits by default before handing back the scan id.
const DEFAULT_WAIT_SECS: u64 = 240;
const URI_PREFIX: &str = "spiderfootplus://scans/";

const INSTRUCTIONS: &str = "Spiderfootplus maps the external attack surface of a domain, IP, \
netblock or other target from public sources and grades what it finds. Only scan targets the \
user owns or is authorised in writing to assess.\n\n\
Typical flow: `scan` a target (it waits up to wait_secs, default 240, and returns the scan id \
if the scan is still running; then poll `scan_status`). Read `findings` for the graded issues, \
`explain_finding` for one finding's evidence and meaning, `events` for the raw data (hostnames, \
IPs, open ports, software...), `diff` for what changed since the previous scan of the same \
target, and `report` for a full write-up. Scans are stored, so `list_scans` and scan \
references (`last`, a short id, or a target) work across sessions.";

/// Everything a request handler needs; cheap to clone.
#[derive(Clone)]
struct Ctx {
    cfg: Arc<GlobalConfig>,
    legacy: Option<PathBuf>,
    out: mpsc::UnboundedSender<Value>,
    /// Scans started in this session that are still running.
    running: Arc<Mutex<HashMap<Uuid, Running>>>,
    /// `tools/call` requests driving a scan, by request id, so a
    /// `notifications/cancelled` can stop the scan.
    calls: Arc<Mutex<HashMap<String, Uuid>>>,
}

#[derive(Clone)]
struct Running {
    handle: ScanHandle,
    started: Instant,
    target: String,
}

impl Ctx {
    fn send(&self, msg: Value) {
        let _ = self.out.send(msg);
    }
    async fn store(&self) -> anyhow::Result<Store> {
        Store::open(&self.cfg.database).await
    }
}

/// What a `tools/call` came with besides its arguments.
struct Call {
    /// The request id, as JSON text, for cancellation.
    key: Option<String>,
    progress: Option<Value>,
}

/// A tool's answer: text for the model, plus structured data when there is some.
struct Out {
    text: String,
    data: Option<Value>,
}

impl Out {
    fn text(text: impl Into<String>) -> Self {
        Out {
            text: text.into(),
            data: None,
        }
    }
    fn with(text: impl Into<String>, data: Value) -> Self {
        Out {
            text: text.into(),
            data: Some(data),
        }
    }
}

/// Run the MCP server until stdin closes.
pub async fn serve(cfg: GlobalConfig, legacy: Option<PathBuf>) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(msg) = rx.recv().await {
            let mut s = serde_json::to_string(&msg).unwrap_or_default();
            s.push('\n');
            if stdout.write_all(s.as_bytes()).await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });
    let ctx = Ctx {
        cfg: Arc::new(cfg),
        legacy,
        out: tx,
        running: Default::default(),
        calls: Default::default(),
    };
    // Handlers run as local tasks, so a slow one never blocks the others;
    // the scans they start run on the multi-threaded pool.
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut lines = BufReader::new(tokio::io::stdin()).lines();
            while let Some(line) = lines.next_line().await? {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<Value>(line) else {
                    ctx.send(rpc_err(None, -32700, "parse error"));
                    continue;
                };
                let c = ctx.clone();
                tokio::task::spawn_local(async move {
                    if let Some(resp) = handle(&c, req).await {
                        c.send(resp);
                    }
                });
            }
            anyhow::Ok(())
        })
        .await?;
    // The client has gone. Stop this session's scans so each ends with a
    // final status rather than staying RUNNING in the database.
    let left: Vec<ScanHandle> = ctx
        .running
        .lock()
        .unwrap()
        .values()
        .map(|r| r.handle.clone())
        .collect();
    for h in &left {
        h.stop();
    }
    for h in left {
        let _ = tokio::time::timeout(Duration::from_secs(15), h.wait()).await;
    }
    drop(ctx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    Ok(())
}

async fn handle(ctx: &Ctx, req: Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let reply = |r: anyhow::Result<Value>, code: i64| -> Value {
        match r {
            Ok(v) => ok(id.clone(), v),
            Err(e) => rpc_err(id.clone(), code, &format!("{e:#}")),
        }
    };
    Some(match method {
        "initialize" => ok(id, initialize(&params)),
        "ping" => ok(id, json!({})),
        "notifications/cancelled" => {
            if let Some(rid) = params.get("requestId") {
                let scan = ctx.calls.lock().unwrap().remove(&rid.to_string());
                if let Some(scan) = scan {
                    if let Some(r) = ctx.running.lock().unwrap().get(&scan) {
                        r.handle.stop();
                    }
                }
            }
            return None;
        }
        m if m.starts_with("notifications/") => return None,
        "tools/list" => ok(id, json!({ "tools": tool_defs() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if !TOOLS.contains(&name) {
                return Some(rpc_err(id, -32602, &format!("unknown tool: {name}")));
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let call = Call {
                key: id.as_ref().map(Value::to_string),
                progress: params
                    .pointer("/_meta/progressToken")
                    .filter(|v| !v.is_null())
                    .cloned(),
            };
            match call_tool(ctx, &call, name, &args).await {
                Ok(out) => ok(id, tool_result(&out.text, out.data, false)),
                Err(e) => ok(id, tool_result(&format!("Error: {e:#}"), None, true)),
            }
        }
        "resources/list" => reply(resources_list(ctx).await, -32603),
        "resources/templates/list" => ok(id, json!({ "resourceTemplates": resource_templates() })),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            reply(resource_read(ctx, uri).await, -32002)
        }
        "prompts/list" => ok(id, json!({ "prompts": prompt_defs() })),
        "prompts/get" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            reply(prompt_get(name, &args), -32602)
        }
        // A request we don't handle gets an error; a notification (no id)
        // is silently ignored, as the spec requires.
        _ if id.is_some() => rpc_err(id, -32601, "method not found"),
        _ => return None,
    })
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let ver = asked
        .filter(|v| SUPPORTED.contains(v))
        .unwrap_or(SUPPORTED[0]);
    json!({
        "protocolVersion": ver,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "listChanged": false, "subscribe": false },
            "prompts": { "listChanged": false },
        },
        "serverInfo": {
            "name": "spiderfootplus",
            "title": "Spiderfootplus",
            "version": env!("CARGO_PKG_VERSION"),
            "websiteUrl": "https://spiderfootplus.com",
        },
        "instructions": INSTRUCTIONS,
    })
}

fn ok(id: Option<Value>, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": result})
}

fn rpc_err(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "error": {"code": code, "message": message}})
}

fn tool_result(text: &str, data: Option<Value>, is_error: bool) -> Value {
    let mut v = json!({"content": [{"type": "text", "text": text}], "isError": is_error});
    if let Some(d) = data {
        v["structuredContent"] = d;
    }
    v
}

// ---------------------------------------------------------------------------
// Tools

const TOOLS: [&str; 11] = [
    "scan",
    "scan_status",
    "stop_scan",
    "list_scans",
    "findings",
    "explain_finding",
    "events",
    "diff",
    "report",
    "modules",
    "profiles",
];

const SCAN_REF: &str = "Which scan: last (default), a short id from list_scans, the full id, \
or a target you scanned (its newest scan)";

/// Annotations: what a tool does to the world, for clients that ask before
/// running tools.
fn hints(read_only: bool, open_world: bool) -> Value {
    json!({ "readOnlyHint": read_only, "destructiveHint": false, "idempotentHint": read_only, "openWorldHint": open_world })
}

fn scan_ref_schema() -> Value {
    json!({ "type": "object", "properties": { "scan": { "type": "string", "description": SCAN_REF } } })
}

fn tool_defs() -> Value {
    let profiles: Vec<String> = crate::profiles::all()
        .map(|v| v.into_iter().map(|p| p.name).collect())
        .unwrap_or_default();
    json!([
        {
            "name": "scan",
            "title": "Scan a target",
            "description": "Scan the external attack surface of a target from public sources and \
                return the posture grade and findings. Waits up to wait_secs (default 240) for \
                the scan to finish; if it is still running then, returns its id so you can poll \
                scan_status. Only scan targets the user owns or is authorised to assess.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "What to scan: a domain, IP, netblock, ASN, email or phone number, e.g. example.com; a username or person's name as username:jsmith or name:John Smith" },
                    "profile": { "type": "string", "enum": profiles, "description": "Scan profile (see the profiles tool). Default: standard. quick is fastest; passive sends nothing to the target itself." },
                    "wait_secs": { "type": "integer", "minimum": 0, "maximum": 3600, "description": "Seconds to wait for the scan before returning its id (default 240; 0 returns at once)" }
                },
                "required": ["target"]
            },
            "annotations": hints(false, true),
        },
        {
            "name": "scan_status",
            "title": "Scan status",
            "description": "How a scan is going: while running, events so far, elapsed time and the busiest modules; once done, the grade and findings.",
            "inputSchema": scan_ref_schema(),
            "annotations": hints(true, false),
        },
        {
            "name": "stop_scan",
            "title": "Stop a scan",
            "description": "Stop a scan this session started. What it found so far is kept and graded.",
            "inputSchema": scan_ref_schema(),
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
        },
        {
            "name": "list_scans",
            "title": "List scans",
            "description": "Stored scans, newest first, with id, target, status, event count and date.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Only scans whose target contains this" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "How many (default 20)" }
                }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "findings",
            "title": "Findings",
            "description": "The graded security findings of a scan, worst first, numbered for explain_finding.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan": { "type": "string", "description": SCAN_REF },
                    "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Leave out findings below this severity" }
                }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "explain_finding",
            "title": "Explain a finding",
            "description": "One finding in detail: what the rule checks and why it matters, and the evidence (the events that triggered it and where each came from).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan": { "type": "string", "description": SCAN_REF },
                    "finding": { "type": ["integer", "string"], "description": "The finding's number from the findings tool, or a rule id" }
                },
                "required": ["finding"]
            },
            "annotations": hints(true, false),
        },
        {
            "name": "events",
            "title": "Scan data",
            "description": "The raw data a scan collected. With no type or contains, lists the event types found and their counts; otherwise the matching events (type, value, module).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan": { "type": "string", "description": SCAN_REF },
                    "type": { "type": "string", "description": "Event type, e.g. INTERNET_NAME, IP_ADDRESS, TCP_PORT_OPEN, SOFTWARE_USED; several comma-separated" },
                    "contains": { "type": "string", "description": "Only events whose value contains this (case-insensitive)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "How many (default 50)" },
                    "offset": { "type": "integer", "minimum": 0, "description": "Skip this many, for paging" }
                }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "diff",
            "title": "What changed",
            "description": "What changed between two scans of a target: hosts, addresses, ports, software and findings added or gone. Defaults to the latest scan against the previous finished scan of the same target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan": { "type": "string", "description": "The newer scan (default last)" },
                    "against": { "type": "string", "description": "The older scan (default: the previous finished scan of the same target)" }
                }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "report",
            "title": "Full report",
            "description": "The full report of a scan as Markdown (default) or JSON: grade, findings, exposed surface, data-source health.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan": { "type": "string", "description": SCAN_REF },
                    "format": { "type": "string", "enum": ["markdown", "json"], "description": "markdown (default) or json" }
                }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "modules",
            "title": "Modules",
            "description": "The scanner modules, with a one-line description of each.",
            "inputSchema": {
                "type": "object",
                "properties": { "search": { "type": "string", "description": "Only modules whose name or description contains this" } }
            },
            "annotations": hints(true, false),
        },
        {
            "name": "profiles",
            "title": "Scan profiles",
            "description": "The scan profiles to pass to scan, and what each runs.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": hints(true, false),
        }
    ])
}

async fn call_tool(ctx: &Ctx, call: &Call, name: &str, args: &Value) -> anyhow::Result<Out> {
    let str_arg = |k: &str| {
        args.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let scan_arg = || str_arg("scan").unwrap_or_else(|| "last".into());
    match name {
        "scan" => {
            let target =
                str_arg("target").ok_or_else(|| anyhow::anyhow!("'target' is required"))?;
            let wait = args
                .get("wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_WAIT_SECS)
                .min(3600);
            let run = start_scan(ctx, &target, str_arg("profile").as_deref()).await?;
            let id = run.handle.id;
            if let Some(k) = &call.key {
                ctx.calls.lock().unwrap().insert(k.clone(), id);
            }
            let done = wait_for(ctx, call, &run, Duration::from_secs(wait)).await;
            if let Some(k) = &call.key {
                ctx.calls.lock().unwrap().remove(k);
            }
            let store = ctx.store().await?;
            if done {
                finished(&store, id).await
            } else {
                Ok(running_status(&run, &store).await)
            }
        }
        "scan_status" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            let run = ctx.running.lock().unwrap().get(&id).cloned();
            match run {
                Some(run) => Ok(running_status(&run, &store).await),
                None => finished(&store, id).await,
            }
        }
        "stop_scan" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            let run = ctx.running.lock().unwrap().get(&id).cloned();
            let Some(run) = run else {
                anyhow::bail!(
                    "scan {} is not running in this session",
                    crate::scanref::short(id)
                );
            };
            run.handle.stop();
            let _ = tokio::time::timeout(Duration::from_secs(30), run.handle.wait()).await;
            finished(&store, id).await
        }
        "list_scans" => {
            let store = ctx.store().await?;
            let filter = str_arg("target").map(|t| t.to_lowercase());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let rows: Vec<_> = store
                .list_scans()
                .await?
                .into_iter()
                .filter(|s| match &filter {
                    Some(f) => s.target.to_lowercase().contains(f),
                    None => true,
                })
                .take(limit)
                .collect();
            if rows.is_empty() {
                return Ok(Out::text(if filter.is_some() {
                    "No stored scans match that target."
                } else {
                    "No scans stored yet. Run `scan` first."
                }));
            }
            let mut o = String::new();
            for s in &rows {
                o.push_str(&format!(
                    "{}  {}  {}  {} events  {}\n",
                    crate::scanref::short(s.id),
                    s.target,
                    s.status.as_str(),
                    s.event_count,
                    s.created.format("%Y-%m-%d %H:%M UTC")
                ));
            }
            let data: Vec<Value> = rows
                .iter()
                .map(|s| {
                    json!({ "id": s.id, "short_id": crate::scanref::short(s.id), "target": s.target,
                        "status": s.status.as_str(), "events": s.event_count, "created": s.created })
                })
                .collect();
            Ok(Out::with(o, json!({ "scans": data })))
        }
        "findings" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            let floor = str_arg("min_severity")
                .map(|s| severity_rank(&s))
                .unwrap_or(0);
            let all = sorted_findings(&store, id).await?;
            let shown: Vec<(usize, &Correlation)> = all
                .iter()
                .enumerate()
                .map(|(i, f)| (i + 1, f))
                .filter(|(_, f)| severity_rank(&f.risk) >= floor)
                .collect();
            if shown.is_empty() {
                return Ok(Out::with(
                    if all.is_empty() {
                        "No findings for this scan."
                    } else {
                        "No findings at or above that severity."
                    },
                    json!({ "findings": [] }),
                ));
            }
            let mut o = String::new();
            for (n, f) in &shown {
                o.push_str(&format!(
                    "{n}. [{}] {}  (rule {}, {} evidence)\n",
                    f.risk.to_uppercase(),
                    f.title,
                    f.rule_id,
                    f.event_ids.len()
                ));
            }
            o.push_str("\nCall explain_finding with a number for its evidence and meaning.");
            let data: Vec<Value> = shown
                .iter()
                .map(|(n, f)| json!({ "number": n, "severity": f.risk.to_uppercase(), "title": f.title, "rule": f.rule_id, "evidence_count": f.event_ids.len() }))
                .collect();
            Ok(Out::with(o, json!({ "findings": data })))
        }
        "explain_finding" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            explain(&store, id, args.get("finding").unwrap_or(&Value::Null)).await
        }
        "events" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            events(&store, id, str_arg("type"), str_arg("contains"), args).await
        }
        "diff" => {
            let store = ctx.store().await?;
            let new = crate::scanref::resolve(&store, &scan_arg()).await?;
            let (old, same_modules) = match str_arg("against") {
                Some(a) => (crate::scanref::resolve(&store, &a).await?, true),
                None => spiderfootplus_core::diff::previous(&store, new)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "no earlier finished scan of this target to compare with; scan it again, or pass `against`"
                        )
                    })?,
            };
            let d = spiderfootplus_core::diff::gather(&store, old, new).await?;
            let mut text = if d.is_empty() {
                format!(
                    "No change between {} and {}.",
                    crate::scanref::short(old),
                    crate::scanref::short(new)
                )
            } else {
                d.markdown()
            };
            if !same_modules {
                text.push_str("\n\nNote: the earlier scan ran different modules, so some of this may come from the change of settings rather than the target.");
            }
            Ok(Out::with(text, serde_json::to_value(&d)?))
        }
        "report" => {
            let store = ctx.store().await?;
            let id = crate::scanref::resolve(&store, &scan_arg()).await?;
            let rep = crate::report::gather(&store, id).await?;
            Ok(match str_arg("format").as_deref() {
                Some("json") => Out::text(rep.json()),
                _ => Out::text(rep.markdown()),
            })
        }
        "modules" => {
            let reg = crate::build_registry(&ctx.cfg, ctx.legacy.as_ref());
            let q = str_arg("search").map(|s| s.to_lowercase());
            let mut metas = reg.metas();
            metas.sort_by(|a, b| a.name.cmp(&b.name));
            let mut o = String::new();
            for meta in metas.iter().filter(|m| match &q {
                Some(q) => {
                    m.name.to_lowercase().contains(q) || m.summary.to_lowercase().contains(q)
                }
                None => true,
            }) {
                o.push_str(&format!("{}  â€”  {}\n", meta.name, meta.summary));
            }
            Ok(Out::text(if o.is_empty() {
                "No module matches.".to_string()
            } else {
                o
            }))
        }
        "profiles" => {
            let mut o = String::new();
            for p in crate::profiles::all()? {
                o.push_str(&format!("{}  â€”  {}\n", p.name, p.about));
            }
            Ok(Out::text(o))
        }
        other => Err(anyhow::anyhow!("unknown tool: {other}")),
    }
}

/// Start a scan in the background and remember it for this session.
async fn start_scan(ctx: &Ctx, target: &str, profile: Option<&str>) -> anyhow::Result<Running> {
    let parsed = Target::parse(target).ok_or_else(|| match Target::hint(target) {
        Some(h) => anyhow::anyhow!("could not parse target '{target}'; {h}"),
        None => anyhow::anyhow!("could not parse target '{target}'"),
    })?;
    let mut cfg = (*ctx.cfg).clone();
    let reg = crate::build_registry(&cfg, ctx.legacy.as_ref());
    let plan = crate::plan_scan(&reg, &mut cfg, profile, Vec::new(), None, &[])?;
    let store = Store::open(&cfg.database).await?;
    let scanner = spiderfootplus_core::Scanner::new(cfg, store, reg);
    let handle = scanner
        .start(ScanRequest {
            name: None,
            target: parsed,
            modules: plan.wanted,
            resolve_deps: plan.resolve_deps,
        })
        .await?;
    let run = Running {
        handle: handle.clone(),
        started: Instant::now(),
        target: target.to_string(),
    };
    ctx.running.lock().unwrap().insert(handle.id, run.clone());
    // Keep the scanner alive until the scan ends, then forget it.
    let running = ctx.running.clone();
    tokio::spawn(async move {
        let _ = handle.wait().await;
        running.lock().unwrap().remove(&handle.id);
        drop(scanner);
    });
    Ok(run)
}

/// Wait up to `limit` for the scan to end, sending progress notifications if
/// the client asked for them. True when the scan ended.
async fn wait_for(ctx: &Ctx, call: &Call, run: &Running, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    let done = run.handle.wait();
    tokio::pin!(done);
    loop {
        tokio::select! {
            _ = &mut done => return true,
            _ = tick.tick() => {
                if Instant::now() >= deadline {
                    return false;
                }
                if let Some(token) = &call.progress {
                    let events = run.handle.events_stored.load(Ordering::Relaxed);
                    ctx.send(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": token,
                            "progress": run.started.elapsed().as_secs(),
                            "message": format!("Scanning {}: {events} events so far", run.target),
                        }
                    }));
                }
            }
        }
    }
}

async fn running_status(run: &Running, store: &Store) -> Out {
    let id = run.handle.id;
    let events = run.handle.events_stored.load(Ordering::Relaxed);
    let secs = run.started.elapsed().as_secs();
    let busiest: Vec<String> = run
        .handle
        .module_stats()
        .into_iter()
        .filter(|s| s.handled > 0)
        .take(5)
        .map(|s| format!("{} ({})", s.module, s.handled))
        .collect();
    let so_far = store.correlations(id).await.map(|v| v.len()).unwrap_or(0);
    let mut o = format!(
        "Scan {} of {} is still running: {}m {:02}s, {events} events so far.\n",
        crate::scanref::short(id),
        run.target,
        secs / 60,
        secs % 60
    );
    if !busiest.is_empty() {
        o.push_str(&format!("Busiest modules: {}.\n", busiest.join(", ")));
    }
    o.push_str("Call scan_status with this scan id to check again, or stop_scan to end it early.");
    Out::with(
        o,
        json!({ "scan_id": id, "short_id": crate::scanref::short(id), "target": run.target,
            "status": "RUNNING", "elapsed_secs": secs, "events": events, "findings_so_far": so_far }),
    )
}

/// The summary of a scan that is no longer running here.
async fn finished(store: &Store, id: Uuid) -> anyhow::Result<Out> {
    let rec = store
        .get_scan(id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no scan {id}"))?;
    if !rec.status.is_terminal() {
        return Ok(Out::with(
            format!(
                "Scan {} of {} is {} in another process ({} events so far). Check again later.",
                crate::scanref::short(id),
                rec.target,
                rec.status.as_str(),
                rec.event_count
            ),
            json!({ "scan_id": id, "status": rec.status.as_str(), "events": rec.event_count }),
        ));
    }
    let found = sorted_findings(store, id).await?;
    let (grade, score) = crate::ui::grade_for(&found);
    let conf = crate::confidence::for_scan(store, id).await.ok();
    let mut o = format!(
        "Scan {} of {} {}: grade {grade} ({score:.0}/100), {} events, {}.\n",
        crate::scanref::short(id),
        rec.target,
        rec.status.as_str().to_lowercase(),
        rec.event_count,
        plural(found.len(), "finding")
    );
    if let Some(c) = &conf {
        o.push_str(&format!("Confidence: {}.\n", c.summary()));
    }
    if found.is_empty() {
        o.push_str("No findings.\n");
    } else {
        o.push_str("Findings:\n");
        for (i, f) in found.iter().enumerate() {
            o.push_str(&format!(
                "  {}. [{}] {}\n",
                i + 1,
                f.risk.to_uppercase(),
                f.title
            ));
        }
        o.push_str("\nCall explain_finding with a number for the evidence, events for the raw data, or report for the full write-up.");
    }
    let data = json!({
        "scan_id": id,
        "short_id": crate::scanref::short(id),
        "target": rec.target,
        "status": rec.status.as_str(),
        "grade": grade.to_string(),
        "score": (score * 10.0).round() / 10.0,
        "events": rec.event_count,
        "confidence": conf.as_ref().map(|c| c.level.word()),
        "findings": found.iter().enumerate().map(|(i, f)| json!({
            "number": i + 1, "severity": f.risk.to_uppercase(), "title": f.title, "rule": f.rule_id,
        })).collect::<Vec<_>>(),
    });
    Ok(Out::with(o, data))
}

/// "1 finding", "3 findings".
fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// A source event's value as short context: its first line, at most 80 characters.
fn brief(s: &str) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if line.chars().count() > 80 || s.lines().nth(1).is_some() {
        format!("{}…", line.chars().take(80).collect::<String>())
    } else {
        line.to_string()
    }
}

fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Findings worst first, then by title: the order `findings` numbers them in.
async fn sorted_findings(store: &Store, id: Uuid) -> anyhow::Result<Vec<Correlation>> {
    let mut v = store.correlations(id).await?;
    v.sort_by(|a, b| {
        severity_rank(&b.risk)
            .cmp(&severity_rank(&a.risk))
            .then_with(|| a.title.cmp(&b.title))
    });
    Ok(v)
}

async fn explain(store: &Store, id: Uuid, which: &Value) -> anyhow::Result<Out> {
    let all = sorted_findings(store, id).await?;
    if all.is_empty() {
        anyhow::bail!("this scan has no findings");
    }
    let pick = match which {
        Value::Number(n) => n.as_u64().map(|n| n as usize),
        Value::String(s) => s.trim().parse::<usize>().ok(),
        _ => None,
    };
    let f = match (pick, which.as_str()) {
        (Some(n), _) => all.get(n.wrapping_sub(1)).ok_or_else(|| {
            anyhow::anyhow!("there is no finding {n}; this scan has {}", all.len())
        })?,
        (None, Some(rule)) => all
            .iter()
            .find(|f| f.rule_id.eq_ignore_ascii_case(rule.trim()))
            .ok_or_else(|| anyhow::anyhow!("no finding from rule '{rule}' in this scan"))?,
        _ => anyhow::bail!("'finding' is required: a number from findings, or a rule id"),
    };
    let rules = spiderfootplus_core::correlation::bundled_rules();
    let rule = rules.iter().find(|r| r.id == f.rule_id);
    // Only the evidence that is shown, and the event each came from.
    let shown = f.event_ids.len().min(25);
    let mut events = store.events_by_ids(id, &f.event_ids[..shown]).await?;
    let parents: Vec<Uuid> = events.iter().filter_map(|e| e.source_id).collect();
    events.extend(store.events_by_ids(id, &parents).await?);
    let by_id: HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    let cut = |s: &str| -> String {
        let s: String = s.chars().take(300).collect();
        s.replace('\n', " ")
    };
    let mut o = format!("[{}] {}\n", f.risk.to_uppercase(), f.title);
    o.push_str(&format!(
        "Rule: {} ({})\n",
        rule.map(|r| r.meta.name.as_str()).unwrap_or(&f.rule_name),
        f.rule_id
    ));
    if let Some(r) = rule {
        let d = r.meta.description.trim();
        if !d.is_empty() {
            o.push_str(&format!("What it means: {d}\n"));
        }
    }
    o.push_str(&format!(
        "\nEvidence ({} events{}):\n",
        f.event_ids.len(),
        if f.event_ids.len() > shown {
            ", first 25"
        } else {
            ""
        }
    ));
    let mut evidence = Vec::new();
    for e in f.event_ids.iter().filter_map(|i| by_id.get(i)).take(shown) {
        let src = e.source_id.and_then(|s| by_id.get(&s));
        let via = src
            .map(|s| format!(", from {} {}", s.event_type, brief(&s.data)))
            .unwrap_or_default();
        o.push_str(&format!(
            "- {}: {} (by {}{via})\n",
            e.event_type,
            cut(&e.data),
            e.module
        ));
        evidence.push(json!({
            "type": e.event_type, "value": cut(&e.data), "module": e.module,
            "source": src.map(|s| json!({ "type": s.event_type, "value": brief(&s.data) })),
        }));
    }
    let data = json!({
        "severity": f.risk.to_uppercase(), "title": f.title, "rule": f.rule_id,
        "rule_name": rule.map(|r| r.meta.name.clone()).unwrap_or_else(|| f.rule_name.clone()),
        "description": rule.map(|r| r.meta.description.trim().to_string()),
        "evidence_count": f.event_ids.len(), "evidence": evidence,
    });
    Ok(Out::with(o, data))
}

async fn events(
    store: &Store,
    id: Uuid,
    ty: Option<String>,
    contains: Option<String>,
    args: &Value,
) -> anyhow::Result<Out> {
    if ty.is_none() && contains.is_none() {
        let counts = store.summary(id).await?;
        let mut o = String::from("Event types in this scan (pass one as `type` to list them):\n");
        for (t, n) in &counts {
            o.push_str(&format!("  {t}: {n}\n"));
        }
        let data: Vec<Value> = counts
            .iter()
            .map(|(t, n)| json!({ "type": t, "count": n }))
            .collect();
        return Ok(Out::with(o, json!({ "types": data })));
    }
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 500) as usize;
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    // Filtered and paged by the database, so a large scan is not read whole
    // to answer one question about it.
    let filter = spiderfootplus_core::EventFilter {
        types: ty.as_deref(),
        contains: contains.as_deref(),
        with_root: false,
    };
    let total = store.count_events(id, &filter).await?.max(0) as usize;
    let page = store
        .find_events(id, &filter, limit as i64, offset as i64)
        .await?;
    if page.is_empty() {
        return Ok(Out::with(
            "No matching events.",
            json!({ "total": total, "events": [] }),
        ));
    }
    let cut = |s: &str| -> String { s.chars().take(300).collect::<String>().replace('\n', " ") };
    let mut o = format!(
        "{} matching events; showing {}-{}:\n",
        total,
        offset + 1,
        offset + page.len()
    );
    for e in &page {
        o.push_str(&format!(
            "{}  {}  ({})\n",
            e.event_type,
            cut(&e.data),
            e.module
        ));
    }
    if offset + page.len() < total {
        o.push_str(&format!(
            "More: call again with offset {}.\n",
            offset + page.len()
        ));
    }
    let data: Vec<Value> = page
        .iter()
        .map(|e| json!({ "type": e.event_type, "value": cut(&e.data), "module": e.module }))
        .collect();
    Ok(Out::with(
        o,
        json!({ "total": total, "offset": offset, "events": data }),
    ))
}

// ---------------------------------------------------------------------------
// Resources: each stored scan's report and findings.

fn resource_templates() -> Value {
    json!([
        {
            "uriTemplate": format!("{URI_PREFIX}{{scan}}/report"),
            "name": "scan-report",
            "title": "Scan report",
            "description": "The full report of a scan. {scan} is last, a short id, the full id or a target.",
            "mimeType": "text/markdown",
        },
        {
            "uriTemplate": format!("{URI_PREFIX}{{scan}}/findings"),
            "name": "scan-findings",
            "title": "Scan findings",
            "description": "A scan's grade and findings as JSON.",
            "mimeType": "application/json",
        }
    ])
}

async fn resources_list(ctx: &Ctx) -> anyhow::Result<Value> {
    let store = ctx.store().await?;
    let list: Vec<Value> = store
        .list_scans()
        .await?
        .into_iter()
        .filter(|s| s.status.is_terminal())
        .take(25)
        .map(|s| {
            json!({
                "uri": format!("{URI_PREFIX}{}/report", s.id),
                "name": format!("report-{}", crate::scanref::short(s.id)),
                "title": format!("Report: {} ({})", s.target, s.created.format("%Y-%m-%d %H:%M")),
                "mimeType": "text/markdown",
            })
        })
        .collect();
    Ok(json!({ "resources": list }))
}

async fn resource_read(ctx: &Ctx, uri: &str) -> anyhow::Result<Value> {
    let rest = uri
        .strip_prefix(URI_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("resource not found: {uri}"))?;
    let (scan, kind) = rest
        .rsplit_once('/')
        .ok_or_else(|| anyhow::anyhow!("resource not found: {uri}"))?;
    let store = ctx.store().await?;
    let id = crate::scanref::resolve(&store, scan)
        .await
        .map_err(|e| anyhow::anyhow!("resource not found: {uri} ({e})"))?;
    let (mime, text) = match kind {
        "report" => (
            "text/markdown",
            crate::report::gather(&store, id).await?.markdown(),
        ),
        "findings" => (
            "application/json",
            serde_json::to_string_pretty(&finished(&store, id).await?.data)?,
        ),
        _ => anyhow::bail!("resource not found: {uri}"),
    };
    Ok(json!({ "contents": [{ "uri": uri, "mimeType": mime, "text": text }] }))
}

// ---------------------------------------------------------------------------
// Prompts: ready-made workflows a user can pick in their client.

fn prompt_defs() -> Value {
    json!([
        {
            "name": "assess_attack_surface",
            "title": "Assess an attack surface",
            "description": "Scan a target and write a prioritised assessment of its external exposure.",
            "arguments": [
                { "name": "target", "description": "Domain, IP or netblock you own or are authorised to assess", "required": true },
                { "name": "profile", "description": "Scan profile (default standard)", "required": false }
            ]
        },
        {
            "name": "whats_changed",
            "title": "What changed",
            "description": "Re-scan a target and explain what changed since the last scan.",
            "arguments": [
                { "name": "target", "description": "A target you have scanned before", "required": true }
            ]
        },
        {
            "name": "triage_findings",
            "title": "Triage findings",
            "description": "Go through a stored scan's findings and say which need action first.",
            "arguments": [
                { "name": "scan", "description": "last (default), a short id, or a target", "required": false }
            ]
        }
    ])
}

fn prompt_get(name: &str, args: &Value) -> anyhow::Result<Value> {
    let arg = |k: &str| {
        args.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let need = |k: &str| arg(k).ok_or_else(|| anyhow::anyhow!("argument '{k}' is required"));
    let (description, text) = match name {
        "assess_attack_surface" => {
            let target = need("target")?;
            let profile = arg("profile").unwrap_or("standard");
            (
                "Scan a target and assess its exposure",
                format!(
                    "Assess the external attack surface of {target} with Spiderfootplus. I own it or am \
                     authorised to assess it.\n\n\
                     1. Run `scan` on {target} with profile {profile}. If it is still running when the call \
                     returns, poll `scan_status` until it finishes.\n\
                     2. Read `findings`, and `explain_finding` for each high or critical one.\n\
                     3. Use `events` to look at the exposed surface: hostnames (INTERNET_NAME), open ports \
                     (TCP_PORT_OPEN), software (SOFTWARE_USED) and anything a finding points to.\n\n\
                     Then write a short assessment: the grade and what it means; the findings to fix first, \
                     each with why it matters and the concrete fix; notable exposure; and next steps. Use only \
                     what the scan found, and say where the data is thin."
                ),
            )
        }
        "whats_changed" => {
            let target = need("target")?;
            (
                "Re-scan a target and explain the change",
                format!(
                    "Find out what changed on {target} since it was last scanned.\n\n\
                     1. Run `scan` on {target} with the same profile as before (check `list_scans` and the \
                     earlier `report` if unsure). Poll `scan_status` if it is still running.\n\
                     2. Call `diff` with the new scan.\n\n\
                     Summarise what appeared and what went away (hosts, addresses, ports, software, findings), \
                     which changes matter for security and why, and what to check or do next."
                ),
            )
        }
        "triage_findings" => {
            let scan = arg("scan").unwrap_or("last");
            (
                "Triage a scan's findings",
                format!(
                    "Triage the findings of Spiderfootplus scan `{scan}`.\n\n\
                     Call `findings`, then `explain_finding` for each one above low severity. For each, decide: \
                     act now, schedule, or accept, with a one-line reason drawn from the evidence. Group repeats \
                     of the same rule. Finish with a short ordered to-do list."
                ),
            )
        }
        other => anyhow::bail!("unknown prompt: {other}"),
    };
    Ok(json!({
        "description": description,
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
    }))
}

// ---------------------------------------------------------------------------
// `spiderfootplus mcp config`: how to add this server to a client.

/// The snippet that adds Spiderfootplus to an MCP client. `None` prints all.
pub fn client_config(client: Option<&str>) -> anyhow::Result<String> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| {
            let s = p.display().to_string();
            // canonicalize on Windows adds a \\?\ prefix most clients reject.
            s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
        })
        .unwrap_or_else(|| "spiderfootplus".into());
    let server = json!({ "command": exe, "args": ["mcp"] });
    let pretty = |v: Value| serde_json::to_string_pretty(&v).unwrap_or_default();
    let desktop_path = if cfg!(windows) {
        r"%APPDATA%\Claude\claude_desktop_config.json"
    } else if cfg!(target_os = "macos") {
        "~/Library/Application Support/Claude/claude_desktop_config.json"
    } else {
        "~/.config/Claude/claude_desktop_config.json"
    };
    let quoted = if exe.contains(' ') {
        format!("\"{exe}\"")
    } else {
        exe.clone()
    };
    let entries: Vec<(&str, String)> = vec![
        (
            "claude-code",
            format!("# Claude Code: run once (add --scope user to use it in every project)\nclaude mcp add spiderfootplus -- {quoted} mcp\n"),
        ),
        (
            "claude-desktop",
            format!(
                "# Claude Desktop: merge into {desktop_path}, then restart Claude\n{}\n",
                pretty(json!({ "mcpServers": { "spiderfootplus": server } }))
            ),
        ),
        (
            "cursor",
            format!(
                "# Cursor: merge into ~/.cursor/mcp.json (or .cursor/mcp.json in a project)\n{}\n",
                pretty(json!({ "mcpServers": { "spiderfootplus": server } }))
            ),
        ),
        (
            "vscode",
            format!(
                "# VS Code: merge into .vscode/mcp.json\n{}\n",
                pretty(json!({ "servers": { "spiderfootplus": { "type": "stdio", "command": exe, "args": ["mcp"] } } }))
            ),
        ),
        (
            "codex",
            format!(
                "# Codex: add to ~/.codex/config.toml\n[mcp_servers.spiderfootplus]\ncommand = '{exe}'\nargs = [\"mcp\"]\n"
            ),
        ),
    ];
    match client {
        Some(c) => entries
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(c))
            .map(|(_, s)| s.clone())
            .ok_or_else(|| {
                let names: Vec<&str> = entries.iter().map(|(n, _)| *n).collect();
                anyhow::anyhow!("unknown client '{c}'; one of: {}", names.join(", "))
            }),
        None => Ok(entries
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>()
            .join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_a_supported_version() {
        let v = initialize(&json!({ "protocolVersion": "2025-06-18" }));
        assert_eq!(v["protocolVersion"], "2025-06-18");
        let v = initialize(&json!({ "protocolVersion": "1999-01-01" }));
        assert_eq!(v["protocolVersion"], SUPPORTED[0]);
        let v = initialize(&json!({}));
        assert_eq!(v["protocolVersion"], SUPPORTED[0]);
    }

    #[test]
    fn every_tool_is_defined_once() {
        let defs = tool_defs();
        let names: Vec<&str> = defs
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, TOOLS.to_vec());
        for t in defs.as_array().unwrap() {
            assert_eq!(t["inputSchema"]["type"], "object", "{}", t["name"]);
            assert!(t["annotations"].is_object(), "{}", t["name"]);
        }
    }

    #[test]
    fn prompts_need_their_arguments() {
        assert!(prompt_get("assess_attack_surface", &json!({})).is_err());
        let p = prompt_get("assess_attack_surface", &json!({ "target": "example.com" })).unwrap();
        let text = p["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("example.com") && text.contains("authorised"));
        assert!(prompt_get("triage_findings", &json!({})).is_ok());
        assert!(prompt_get("nope", &json!({})).is_err());
    }

    #[test]
    fn severity_order() {
        assert!(severity_rank("critical") > severity_rank("HIGH"));
        assert!(severity_rank("LOW") > severity_rank("INFO"));
    }

    #[test]
    fn client_config_knows_its_clients() {
        assert!(client_config(Some("cursor"))
            .unwrap()
            .contains("mcpServers"));
        assert!(client_config(Some("vscode")).unwrap().contains("\"stdio\""));
        assert!(client_config(Some("nope")).is_err());
        assert!(client_config(None).unwrap().contains("claude mcp add"));
    }
}
