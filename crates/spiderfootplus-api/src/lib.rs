//! REST API. The web UI is a consumer of this API like any other client,
//! which is the opposite of server-rendered legacy pages.
//!
//! Auth: a bearer token is required on every /api route unless the server
//! was started with `--no-auth`. The server's own token is generated on first
//! start and printed, or set with SPIDERFOOTPLUS_API_TOKEN; named tokens,
//! optionally read-only, are made on the Settings page (`/api/tokens`).
//! Outside /api there is the web UI and `/healthz`, which need no token and
//! tell nothing.

mod admin;
pub use admin::Caller;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event as SseEvent, Sse},
        Html, IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use spiderfootplus_core::{scan::ScanRequest, Scanner, Target};
use std::convert::Infallible;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub scanner: Arc<Scanner>,
    pub token: Option<Arc<String>>,
    /// Runs monitors; `serve` starts its loop.
    pub monitors: Arc<spiderfootplus_core::monitor::Scheduler>,
    /// The latest data-source health check, and whether one is running.
    pub health: Arc<std::sync::Mutex<HealthState>>,
    /// The web UI's address, when known (for links and the Server panel).
    pub url: Option<String>,
    pub started: std::time::SystemTime,
}

#[derive(Default)]
pub struct HealthState {
    running: bool,
    /// When (RFC 3339) and the report.
    last: Option<(String, serde_json::Value)>,
}

impl AppState {
    /// `link_base` is the web UI's address, used to link alerts to scans.
    pub fn new(
        scanner: Arc<Scanner>,
        token: Option<Arc<String>>,
        link_base: Option<String>,
    ) -> Self {
        let monitors =
            spiderfootplus_core::monitor::Scheduler::new(scanner.clone(), link_base.clone());
        Self {
            scanner,
            token,
            monitors,
            health: Default::default(),
            url: link_base,
            started: std::time::SystemTime::now(),
        }
    }
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/version", get(version))
        .route("/openapi.json", get(openapi))
        .route("/modules", get(modules))
        .route("/event-types", get(event_types))
        .route("/rules", get(rules))
        .route("/keys", get(list_keys))
        .route("/keys/{module}", put(set_key).delete(delete_key))
        .route("/targets/classify", get(classify))
        .route("/scans", get(list_scans).post(create_scan))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/events", get(scan_events))
        .route("/scans/{id}/summary", get(scan_summary))
        .route("/scans/{id}/logs", get(scan_logs))
        .route("/scans/{id}/correlations", get(scan_correlations))
        .route("/scans/{id}/false-positives", put(mark_false_positives))
        .route("/scans/{id}/export", get(scan_export))
        .route("/scans/{id}/diff", get(scan_diff))
        .route("/scans/{id}/grade", get(scan_grade))
        .route("/scans/{id}/push", post(push_scan))
        .route("/cloud", get(cloud_status))
        .route("/scans/{id}/stats", get(scan_stats))
        .route("/scans/{id}/stream", get(scan_stream))
        .route("/scans/{id}/stop", post(stop_scan))
        .route("/scans/{id}/pause", post(pause_scan))
        .route("/scans/{id}/resume", post(resume_scan))
        .route("/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/monitors/{id}",
            get(get_monitor)
                .patch(update_monitor)
                .delete(delete_monitor),
        )
        .route("/monitors/{id}/run", post(run_monitor))
        .route("/monitors/{id}/runs", get(admin::monitor_runs))
        .route("/monitors/{id}/test", post(admin::test_monitor))
        .route("/health", get(get_health).post(run_health))
        .route("/server", get(admin::server_info))
        .route("/tokens", get(admin::list_tokens).post(admin::create_token))
        .route("/tokens/{id}", delete(admin::delete_token))
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .with_state(state);
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/ui/{*file}", get(asset))
        .nest("/api", api)
        // The embedded UI is served from this same origin, so it needs no CORS.
        // Deny cross-origin requests by default: with bearer auth, a permissive
        // policy would let any site read API responses if a token leaked to a
        // browser. Cross-origin access, if ever needed, should be opt-in config.
        .layer(CorsLayer::new())
}

async fn auth(
    State(st): State<AppState>,
    headers: HeaderMap,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    match identify(&st, &headers, req.uri(), req.method()).await {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err((code, why)) => err(code, why),
    }
}

/// `?token=` on the live stream.
#[derive(Deserialize)]
struct StreamToken {
    token: Option<String>,
}

/// Who is calling, from the Authorization header (or, on the live stream
/// only, `?token=`), and whether they may make this request.
async fn identify(
    st: &AppState,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    method: &axum::http::Method,
) -> Result<Caller, (StatusCode, &'static str)> {
    let Some(own) = &st.token else {
        return Ok(Caller::Open);
    };
    let from_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    // EventSource cannot set headers, so the live stream, and only it, takes
    // ?token=. Anywhere else a token in the URL would end up in logs. The
    // browser percent-encodes it, which matters for a token the operator
    // chose: a platform's generated secret is base64, with `+`, `/` and `=`.
    let from_query = || {
        uri.path()
            .ends_with("/stream")
            .then(|| Query::<StreamToken>::try_from_uri(uri).ok())
            .flatten()
            .and_then(|Query(q)| q.token)
    };
    // An empty token is never a token, whatever the server was started with.
    let presented = from_header.or_else(from_query).filter(|t| !t.is_empty());
    let caller = match presented.as_deref() {
        Some(t) if admin::same_secret(t, own) => Some(Caller::Admin),
        Some(t) if t.starts_with("sfpt_") => match st.scanner.store.find_api_token(t).await {
            Ok(Some(rec)) => Some(Caller::Named {
                read_only: rec.read_only,
            }),
            _ => None,
        },
        _ => None,
    };
    let Some(caller) = caller else {
        return Err((StatusCode::UNAUTHORIZED, "missing or invalid bearer token"));
    };
    let reads = matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD);
    if caller == (Caller::Named { read_only: true }) && !reads {
        return Err((
            StatusCode::FORBIDDEN,
            "this token is read-only; it can look at scans but not start, change or delete anything",
        ));
    }
    Ok(caller)
}

/// The UI only loads its own files: no inline or third-party scripts.
const CSP: &str = concat!(
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; ",
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; ",
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
);

fn ui_headers(
    content_type: &'static str,
    cache: &'static str,
) -> [(header::HeaderName, &'static str); 5] {
    [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, cache),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ]
}

/// Debug builds only: with `SPIDERFOOTPLUS_UI_DIR` pointing at `static/`, the
/// UI is read from disk on every request, so UI work needs no rebuild. Only
/// names in the embedded table are served, so no other path is reachable.
fn from_disk(rel: &str) -> Option<Vec<u8>> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let dir = std::env::var_os("SPIDERFOOTPLUS_UI_DIR")?;
    std::fs::read(std::path::Path::new(&dir).join(rel)).ok()
}

async fn index() -> Response {
    let body = from_disk("index.html")
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| include_str!("../static/index.html").to_string());
    (
        ui_headers("text/html; charset=utf-8", "no-cache"),
        Html(body),
    )
        .into_response()
}

/// GET /healthz: the server is up and answering. It takes no token, so a
/// hosting platform or a load balancer can ask without holding a secret, and
/// for the same reason it says nothing about the server (`/api/server` does,
/// to a caller with a token).
async fn healthz() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], "ok\n")
}

/// The web UI's files, embedded in the binary.
static ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/app.js"),
    ),
    (
        "scan.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/scan.js"),
    ),
    (
        "graph.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/graph.js"),
    ),
    (
        "monitors.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/monitors.js"),
    ),
    (
        "server.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/server.js"),
    ),
    (
        "lib.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/lib.js"),
    ),
    (
        "theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../static/ui/theme.js"),
    ),
    (
        "app.css",
        "text/css; charset=utf-8",
        include_bytes!("../static/ui/app.css"),
    ),
    (
        "mark.svg",
        "image/svg+xml",
        include_bytes!("../static/ui/mark.svg"),
    ),
    (
        "fonts/GeistMono-Regular.ttf",
        "font/ttf",
        include_bytes!("../static/ui/fonts/GeistMono-Regular.ttf"),
    ),
    (
        "fonts/GeistMono-SemiBold.ttf",
        "font/ttf",
        include_bytes!("../static/ui/fonts/GeistMono-SemiBold.ttf"),
    ),
];

async fn asset(Path(file): Path<String>) -> Response {
    match ASSETS.iter().find(|(name, _, _)| *name == file) {
        // Revalidate scripts and styles so an upgraded binary is picked up at once.
        Some((_, ct, body)) => {
            let cache = if file.starts_with("fonts/") {
                "public, max-age=604800"
            } else {
                "no-cache"
            };
            match from_disk(&format!("ui/{file}")) {
                Some(fresh) => (ui_headers(ct, cache), fresh).into_response(),
                None => (ui_headers(ct, cache), *body).into_response(),
            }
        }
        None => err(StatusCode::NOT_FOUND, "no such file"),
    }
}

/// The API contract, served as JSON (source: static/openapi.yaml).
async fn openapi() -> Response {
    static SPEC: &str = include_str!("../static/openapi.yaml");
    match spiderfootplus_core::yaml::from_str::<serde_json::Value>(SPEC) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "name": "Spiderfootplus", "version": spiderfootplus_core::VERSION }))
}

async fn modules(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.scanner.registry.metas()).unwrap())
}

async fn event_types() -> Json<serde_json::Value> {
    let mut v: Vec<_> = spiderfootplus_core::EventTypes::global()
        .all()
        .cloned()
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Json(serde_json::to_value(v).unwrap())
}

/// Correlation rules, so a client can show what a finding means.
async fn rules() -> Json<serde_json::Value> {
    let v: Vec<_> = spiderfootplus_core::correlation::bundled_rules()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "name": r.meta.name,
                "description": r.meta.description.trim(),
                "risk": r.meta.risk,
            })
        })
        .collect();
    Json(serde_json::Value::Array(v))
}

/// A module takes a key when it declares an `api_key` option.
fn keyed(meta: &spiderfootplus_core::ModuleMeta) -> bool {
    meta.options.iter().any(|o| o.key == "api_key")
}

/// "••••abcd": enough to tell two keys apart, never the key.
fn mask(key: &str) -> String {
    let tail: Vec<char> = key.chars().rev().take(4).collect();
    if key.chars().count() <= 8 {
        return "••••".into();
    }
    format!("••••{}", tail.into_iter().rev().collect::<String>())
}

/// Every module that takes an API key, and whether it has one. Key values are
/// never returned, only a masked hint for keys held in the key store.
async fn list_keys(State(st): State<AppState>) -> Response {
    let store = tokio::task::spawn_blocking(spiderfootplus_core::Keystore::open).await;
    let store = match store {
        Ok(Ok(ks)) => Some(ks),
        _ => None,
    };
    let rows: Vec<_> = st
        .scanner
        .registry
        .metas()
        .into_iter()
        .filter(|m| keyed(m))
        .map(|m| {
            let set = st.scanner.has_api_key(&m.name);
            let held = store.as_ref().and_then(|ks| ks.get(&m.name));
            let source = match (set, held) {
                (false, _) => None,
                (true, Some(_)) => Some("store"),
                (true, None) => Some("config"),
            };
            serde_json::json!({
                "module": m.name,
                "summary": m.summary,
                "source": m.source,
                "set": set,
                "from": source,
                "hint": held.filter(|_| set).map(mask),
            })
        })
        .collect();
    Json(rows).into_response()
}

#[derive(Deserialize)]
struct NewKey {
    key: String,
}

/// The module's lowercase name if it takes an API key, else the error to send.
fn keyed_module(st: &AppState, module: &str) -> Result<String, (StatusCode, String)> {
    let module = module.to_lowercase();
    match st.scanner.registry.get(&module) {
        Some(m) if keyed(m.meta()) => Ok(module),
        Some(_) => Err((
            StatusCode::BAD_REQUEST,
            format!("{module} does not take an API key"),
        )),
        None => Err((StatusCode::NOT_FOUND, format!("no module named {module}"))),
    }
}

/// Store a module's key (encrypted, in the same key store as
/// `spiderfootplus keys set`) and use it for scans started from now on.
async fn set_key(
    State(st): State<AppState>,
    Path(module): Path<String>,
    Json(body): Json<NewKey>,
) -> Response {
    let module = match keyed_module(&st, &module) {
        Ok(m) => m,
        Err((status, msg)) => return err(status, msg),
    };
    let key = body.key.trim().to_string();
    if key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control) {
        return err(
            StatusCode::BAD_REQUEST,
            "key must be 1-4096 printable characters",
        );
    }
    let (m, k) = (module.clone(), key.clone());
    let saved = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        spiderfootplus_core::Keystore::open()?.set(&m, &k)
    })
    .await;
    match saved {
        Ok(Ok(())) => {
            st.scanner.set_api_key(&module, Some(key.clone()));
            Json(serde_json::json!({"module": module, "set": true, "from": "store", "hint": mask(&key)}))
                .into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Remove a module's key from the key store and stop using it.
async fn delete_key(State(st): State<AppState>, Path(module): Path<String>) -> Response {
    let module = match keyed_module(&st, &module) {
        Ok(m) => m,
        Err((status, msg)) => return err(status, msg),
    };
    let m = module.clone();
    let removed = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        spiderfootplus_core::Keystore::open()?.remove(&m)
    })
    .await;
    match removed {
        Ok(Ok(true)) => {
            st.scanner.set_api_key(&module, None);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(false)) => err(
            StatusCode::CONFLICT,
            format!("no stored key for {module}; a key set in the config file or environment has to be removed there"),
        ),
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct NewScan {
    target: String,
    name: Option<String>,
    #[serde(default)]
    modules: Vec<String>,
    /// "passive" | "footprint" | "investigate" | "all"; used when modules is empty.
    use_case: Option<String>,
    /// Module options for this scan only: `{"port_scan": {"ports": "top100"}}`.
    /// They take the place of the configured values for this one scan. API
    /// keys and passwords are not accepted here; they are set with `/keys`.
    #[serde(default)]
    options: spiderfootplus_core::scan::ScanOptions,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

#[derive(Deserialize)]
struct ClassifyQuery {
    q: String,
}

/// What kind of target a string is, as `POST /scans` would read it. The web
/// UI calls it as the user types.
async fn classify(Query(q): Query<ClassifyQuery>) -> Response {
    match Target::parse(&q.q) {
        Some(t) => Json(serde_json::json!({
            "kind": t.kind.name(),
            "value": t.value,
            "spec": t.spec(),
            "event_type": t.event_type(),
        }))
        .into_response(),
        None => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": unclassified(&q.q),
                "suggest": Target::suggest(&q.q).map(|t| serde_json::json!({
                    "kind": t.kind.name(),
                    "spec": t.spec(),
                })),
            })),
        )
            .into_response(),
    }
}

/// "could not classify target", plus how to write it when it looks like a
/// name or a username.
fn unclassified(raw: &str) -> String {
    match Target::hint(raw) {
        Some(h) => format!("could not classify target; {h}"),
        None => "could not classify target".into(),
    }
}

async fn create_scan(State(st): State<AppState>, Json(req): Json<NewScan>) -> Response {
    let Some(target) = Target::parse(&req.target) else {
        return err(StatusCode::BAD_REQUEST, unclassified(&req.target));
    };
    let resolve_deps = req.modules.is_empty();
    let modules = if !req.modules.is_empty() {
        req.modules
    } else {
        match req.use_case.as_deref().unwrap_or("footprint") {
            "passive" => st
                .scanner
                .registry
                .for_use_case(spiderfootplus_core::UseCase::Passive),
            "investigate" => st
                .scanner
                .registry
                .for_use_case(spiderfootplus_core::UseCase::Investigate),
            "all" => st.scanner.registry.default_names(),
            _ => st
                .scanner
                .registry
                .for_use_case(spiderfootplus_core::UseCase::Footprint),
        }
    };
    match st
        .scanner
        .start_with_options(
            ScanRequest {
                name: req.name,
                target,
                modules,
                resolve_deps,
            },
            req.options,
        )
        .await
    {
        Ok(h) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": h.id, "status": h.status() })),
        )
            .into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ScanListQuery {
    /// Page size; every scan when left out.
    limit: Option<i64>,
    #[serde(default)]
    offset: i64,
}

/// Scans, newest first. `X-Total-Count` carries how many there are in all,
/// so a client that pages knows when it has them.
async fn list_scans(State(st): State<AppState>, Query(q): Query<ScanListQuery>) -> Response {
    let store = &st.scanner.store;
    let page = match q.limit {
        Some(limit) => store.list_scans_page(limit.clamp(1, 1000), q.offset).await,
        None => store.list_scans().await,
    };
    match page {
        Ok(v) => {
            let total = match q.limit {
                Some(_) => store.count_scans().await.unwrap_or(v.len() as i64),
                None => v.len() as i64,
            };
            (
                [(
                    header::HeaderName::from_static("x-total-count"),
                    total.to_string(),
                )],
                Json(v),
            )
                .into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.store.get_scan(id).await {
        Ok(Some(mut rec)) => {
            if let Some(h) = st.scanner.handle(id) {
                // The engine has no paused state of its own: a paused scan
                // is a running one that hands out no work.
                rec.status = match h.status() {
                    spiderfootplus_core::ScanStatus::Running if h.is_paused() => {
                        spiderfootplus_core::ScanStatus::Paused
                    }
                    live => live,
                };
            }
            Json(rec).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "no such scan"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn delete_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if st.scanner.handle(id).is_some() {
        return err(StatusCode::CONFLICT, "scan is running; stop it first");
    }
    match st.scanner.store.delete_scan(id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct EventQuery {
    #[serde(rename = "type")]
    event_type: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    /// The id of the last event of the previous page: the page after it.
    /// Steadier than `offset` on a scan that is still running.
    after: Option<Uuid>,
}
fn default_limit() -> i64 {
    500
}

/// The answer when `id` names no scan. Without it, a route that reads a
/// scan's rows would answer an unknown scan with an empty list, and the
/// grade would be an A.
async fn no_scan(st: &AppState, id: Uuid) -> Option<Response> {
    match st.scanner.store.get_scan(id).await {
        Ok(Some(_)) => None,
        Ok(None) => Some(err(StatusCode::NOT_FOUND, "no such scan")),
        Err(e) => Some(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

async fn scan_events(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<EventQuery>,
) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    let store = &st.scanner.store;
    let limit = q.limit.min(5000);
    let Some(after) = q.after else {
        return match store
            .events(id, q.event_type.as_deref(), limit, q.offset)
            .await
        {
            Ok(v) => Json(v).into_response(),
            Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    };
    let filter = spiderfootplus_core::EventFilter {
        types: q.event_type.as_deref(),
        contains: None,
        with_root: true,
    };
    match store.events_after(id, &filter, Some(after), limit).await {
        Ok(v) => Json(v).into_response(),
        // The only way this fails short of a storage error: `after` names
        // no event of this scan.
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn scan_summary(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    match st.scanner.store.summary(id).await {
        Ok(v) => {
            let rows: Vec<_> = v
                .into_iter()
                .map(|(t, n)| serde_json::json!({"type": t, "count": n}))
                .collect();
            Json(rows).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn scan_logs(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    match st.scanner.store.logs(id, 500).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn scan_correlations(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    match st.scanner.store.correlations(id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct FalsePositives {
    /// Ids of events of this scan.
    events: Vec<Uuid>,
    /// `false` clears the mark.
    #[serde(default = "yes")]
    false_positive: bool,
}
fn yes() -> bool {
    true
}

/// Mark events as false positives, or clear the mark. The findings of a scan
/// that has ended are worked out again at once, without the marked events
/// and what was derived from them; a running scan does that when it ends.
async fn mark_false_positives(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<FalsePositives>,
) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    if req.events.len() > 10_000 {
        return err(StatusCode::BAD_REQUEST, "at most 10000 events in one call");
    }
    let store = &st.scanner.store;
    let changed = match store
        .set_false_positive(id, &req.events, req.false_positive)
        .await
    {
        Ok(n) => n,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if changed > 0 && st.scanner.handle(id).is_none() {
        let found = match spiderfootplus_core::correlation::correlate_scan(store, id).await {
            Ok(f) => f,
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        };
        if let Err(e) = store.replace_correlations(id, &found).await {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    }
    match store.correlations(id).await {
        Ok(found) => {
            Json(serde_json::json!({ "changed": changed, "findings": found.len() })).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ExportQuery {
    #[serde(default = "default_format")]
    format: String,
}
fn default_format() -> String {
    "json".into()
}

async fn scan_export(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<ExportQuery>,
) -> Response {
    if q.format.eq_ignore_ascii_case("xlsx") {
        return scan_workbook(&st, id).await;
    }
    let Some(fmt) = spiderfootplus_core::ExportFormat::parse(&q.format) else {
        return err(
            StatusCode::BAD_REQUEST,
            "format must be json, csv, gexf, sarif or xlsx",
        );
    };
    match st.scanner.store.get_scan(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such scan"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    let ct = match fmt {
        spiderfootplus_core::ExportFormat::Json => "application/json",
        spiderfootplus_core::ExportFormat::Csv => "text/csv",
        spiderfootplus_core::ExportFormat::Gexf => "application/xml",
        spiderfootplus_core::ExportFormat::Sarif => "application/sarif+json",
    };
    // Sent as it is read from the database, so a large scan is not held in
    // memory to export it. An error part-way ends the response short, which
    // the client sees as a failed download rather than a complete file.
    let pieces = st.scanner.store.export_stream(id, fmt);
    let body =
        axum::body::Body::from_stream(futures::stream::unfold(pieces, |mut pieces| async move {
            pieces.recv().await.map(|piece| (piece, pieces))
        }));
    ([(header::CONTENT_TYPE, ct)], body).into_response()
}

/// The scan as an Excel workbook. A workbook is one compressed file, so
/// unlike the other formats it is built whole before it is sent.
async fn scan_workbook(st: &AppState, id: Uuid) -> Response {
    let store = &st.scanner.store;
    let scan = match store.get_scan(id).await {
        Ok(Some(s)) => s,
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such scan"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let built = async {
        let events = store.all_events(id).await?;
        let found = store.correlations(id).await?;
        tokio::task::spawn_blocking(move || {
            spiderfootplus_core::xlsx::workbook(&scan, &events, &found)
        })
        .await?
    }
    .await;
    match built {
        Ok(bytes) => (
            [
                (
                    header::CONTENT_TYPE,
                    spiderfootplus_core::xlsx::CONTENT_TYPE.to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"scan-{id}.xlsx\""),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

/// Whether this server can push scans to a Spiderfootplus Cloud account
/// (a token is stored with `spiderfootplus cloud login`), and where to.
async fn cloud_status() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "connected": spiderfootplus_core::cloud::stored_token().is_some(),
        "url": spiderfootplus_core::cloud::base_url(),
    }))
}

/// Upload a finished scan to the account whose token this server holds.
async fn push_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if st.scanner.handle(id).is_some() {
        return err(
            StatusCode::CONFLICT,
            "the scan is still running; push it when it finishes",
        );
    }
    let client = match spiderfootplus_core::cloud::Client::from_env() {
        Ok(c) => c,
        Err(e) => return err(StatusCode::PRECONDITION_FAILED, format!("{e:#}")),
    };
    match client.push(&st.scanner.store, id).await {
        Ok(p) => Json(p).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

/// The scan's posture grade (A–F) and score, from its findings: the same
/// grade the CLI and reports show.
async fn scan_grade(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if let Some(r) = no_scan(&st, id).await {
        return r;
    }
    match st.scanner.store.correlations(id).await {
        Ok(found) => {
            let (grade, score) = spiderfootplus_core::correlation::grade(&found);
            let mut tally = std::collections::BTreeMap::<String, usize>::new();
            for c in &found {
                *tally.entry(c.risk.to_ascii_uppercase()).or_default() += 1;
            }
            Json(serde_json::json!({
                "grade": grade.to_string(),
                "score": (score * 10.0).round() / 10.0,
                "findings": found.len(),
                "by_risk": tally,
            }))
            .into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Per-module work for a scan: live counters while it runs, the stored
/// record after.
async fn scan_stats(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    if let Some(h) = st.scanner.handle(id) {
        return Json(h.module_stats()).into_response();
    }
    match st.scanner.store.get_scan(id).await {
        Ok(Some(_)) => match st.scanner.store.module_stats(id).await {
            Ok(stats) => Json(stats).into_response(),
            Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Ok(None) => err(StatusCode::NOT_FOUND, "no such scan"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DiffQuery {
    /// The older scan to compare against; defaults to the previous scan of
    /// the same target.
    against: Option<Uuid>,
}

/// What changed since an earlier scan: hosts, addresses, ports, software,
/// URLs and email addresses added or gone, and new or resolved findings.
async fn scan_diff(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<DiffQuery>,
) -> Response {
    let old = match q.against {
        Some(a) => a,
        None => match st.scanner.store.get_scan(id).await {
            Ok(None) => return err(StatusCode::NOT_FOUND, "no such scan"),
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            Ok(Some(_)) => match st.scanner.store.previous_scan(id).await {
                Ok(Some(prev)) => prev,
                Ok(None) => {
                    return err(
                        StatusCode::NOT_FOUND,
                        "no earlier scan of this target to compare with",
                    )
                }
                Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            },
        },
    };
    match spiderfootplus_core::diff::gather(&st.scanner.store, old, id).await {
        Ok(d) => Json(d).into_response(),
        Err(e) => err(StatusCode::NOT_FOUND, format!("{e:#}")),
    }
}

/// Server-sent events of accepted events for a running scan.
async fn scan_stream(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let Some(h) = st.scanner.handle(id) else {
        return err(StatusCode::NOT_FOUND, "scan is not running");
    };
    let rx = h.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        let frame = match rx.recv().await {
            Ok(ev) => SseEvent::default()
                .event("event")
                .data(serde_json::to_string(&*ev).unwrap_or_default()),
            // The client fell behind and missed events: tell it to re-read
            // the stored ones instead of silently skipping them.
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => SseEvent::default()
                .event("resync")
                .data(format!("{{\"missed\":{n}}}")),
            Err(_) => return None,
        };
        Some((Ok::<SseEvent, Infallible>(frame), rx))
    });
    let stream: std::pin::Pin<Box<dyn Stream<Item = Result<SseEvent, Infallible>> + Send>> =
        Box::pin(stream);
    Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::default())
        .into_response()
}

async fn stop_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.handle(id) {
        Some(h) => {
            h.stop();
            Json(serde_json::json!({"status": "STOPPING"})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "scan is not running"),
    }
}

async fn pause_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.handle(id) {
        Some(h) => {
            h.pause();
            let _ = st
                .scanner
                .store
                .set_status(id, spiderfootplus_core::ScanStatus::Paused)
                .await;
            Json(serde_json::json!({"status": "PAUSED"})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "scan is not running"),
    }
}

async fn resume_scan(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.handle(id) {
        Some(h) => {
            h.resume();
            let _ = st
                .scanner
                .store
                .set_status(id, spiderfootplus_core::ScanStatus::Running)
                .await;
            Json(serde_json::json!({"status": "RUNNING"})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "scan is not running"),
    }
}

// ---- data-source health -----------------------------------------------------------

/// The latest health check (null before the first) and whether one runs now.
async fn get_health(State(st): State<AppState>) -> Json<serde_json::Value> {
    let (running, last) = {
        let h = st.health.lock().unwrap();
        (h.running, h.last.clone())
    };
    // The newest check, from this run of the server or kept from an earlier
    // one (or from `spiderfootplus health`).
    let (report, checked_at) = match last {
        Some((at, report)) => (Some(report), Some(at)),
        None => match st.scanner.store.last_health().await.ok().flatten() {
            Some((at, report)) => (Some(report), Some(at.to_rfc3339())),
            None => (None, None),
        },
    };
    Json(serde_json::json!({ "running": running, "report": report, "checked_at": checked_at }))
}

/// Start a health check of every module's data source. It takes a minute or
/// two; poll GET /api/health for the result.
async fn run_health(State(st): State<AppState>) -> Response {
    {
        let mut h = st.health.lock().unwrap();
        if h.running {
            return err(StatusCode::CONFLICT, "a health check is already running");
        }
        h.running = true;
    }
    let health = st.health.clone();
    let scanner = st.scanner.clone();
    tokio::spawn(async move {
        let res = spiderfootplus_core::health::run(
            &scanner.registry,
            &scanner.cfg,
            &[],
            std::time::Duration::from_secs(90),
            8,
        )
        .await;
        let done = match res {
            Ok(report) => serde_json::to_value(&report).ok(),
            Err(e) => {
                tracing::warn!("health check failed: {e:#}");
                None
            }
        };
        if let Some(v) = &done {
            let now = std::time::SystemTime::now();
            let at = spiderfootplus_core::store::rfc3339(now);
            if let Err(e) = scanner.store.save_health(now.into(), v).await {
                tracing::warn!("keeping the health check: {e:#}");
            }
            let mut h = health.lock().unwrap();
            h.last = Some((at, v.clone()));
        }
        health.lock().unwrap().running = false;
    });
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"running": true})),
    )
        .into_response()
}

// ---- monitors -------------------------------------------------------------------

use spiderfootplus_core::monitor::{Monitor, MonitorSpec};

fn monitor_json(st: &AppState, m: &Monitor) -> serde_json::Value {
    let mut v = serde_json::to_value(m).unwrap_or_default();
    v["running"] = serde_json::Value::Bool(st.monitors.is_running(m.id));
    v
}

async fn list_monitors(State(st): State<AppState>) -> Response {
    match st.scanner.store.monitors().await {
        Ok(list) => Json(
            list.iter()
                .map(|m| monitor_json(&st, m))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn create_monitor(State(st): State<AppState>, Json(spec): Json<MonitorSpec>) -> Response {
    let m = match Monitor::create(spec) {
        Ok(m) => m,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    if let Err(e) = st.scanner.store.save_monitor(&m).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    (StatusCode::CREATED, Json(monitor_json(&st, &m))).into_response()
}

async fn get_monitor(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.store.monitor(id).await {
        Ok(Some(m)) => Json(monitor_json(&st, &m)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn update_monitor(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(spec): Json<MonitorSpec>,
) -> Response {
    let mut m = match st.scanner.store.monitor(id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if spec
        .target
        .as_deref()
        .is_some_and(|t| !t.eq_ignore_ascii_case(&m.target))
    {
        return err(
            StatusCode::BAD_REQUEST,
            "a monitor's target cannot change; create a new one",
        );
    }
    if let Err(e) = m.apply(spec) {
        return err(StatusCode::BAD_REQUEST, format!("{e:#}"));
    }
    match st.scanner.store.save_monitor(&m).await {
        Ok(()) => Json(monitor_json(&st, &m)).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn delete_monitor(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.store.delete_monitor(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Run a monitor now, outside its schedule.
async fn run_monitor(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.store.monitor(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    if st.monitors.clone().spawn(id) {
        (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"running": true})),
        )
            .into_response()
    } else {
        err(StatusCode::CONFLICT, "this monitor is already running")
    }
}

pub async fn serve(state: AppState, bind: &str) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tokio::spawn(
        state
            .monitors
            .clone()
            .run(std::time::Duration::from_secs(30)),
    );
    tracing::info!("Spiderfootplus listening on http://{bind}");
    let scanner = state.scanner.clone();
    if scanner.cfg.retention_days > 0 {
        tokio::spawn(retention(scanner.clone()));
    }
    tokio::select! {
        served = axum::serve(listener, router(state)) => served?,
        _ = shutdown_signal() => stop_scans(&scanner).await,
    }
    Ok(())
}

/// Every few hours, delete ended scans older than `retention_days`, keeping
/// the newest scan of each target so monitors and diffs always have one to
/// compare with. The database file keeps its size; the freed space is reused
/// by later scans (`spiderfootplus prune` gives it back to the disk).
async fn retention(scanner: Arc<Scanner>) {
    let days = scanner.cfg.retention_days.min(36_500) as i64;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
    loop {
        tick.tick().await;
        let before = spiderfootplus_core::store::days_ago(days);
        match scanner.store.prune(before, 1).await {
            Ok(gone) if !gone.is_empty() => tracing::info!(
                "retention: deleted {} scans older than {days} days",
                gone.len()
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("retention: {e:#}"),
        }
    }
}

/// Ctrl+C, or SIGTERM where there is one (`docker stop`, a service manager).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// How long the server waits, when it is asked to exit, for its scans to stop
/// and store what they have.
const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(45);

/// Stop every running scan and wait for each to end, so it is left stopped,
/// with its findings worked out, instead of looking as if it still ran.
async fn stop_scans(scanner: &Scanner) {
    let running = scanner.running();
    if running.is_empty() {
        return;
    }
    tracing::warn!(
        "stopping {} running scan(s); what they found is kept and `resume` continues them",
        running.len()
    );
    for scan in &running {
        scan.stop();
    }
    let all = async {
        for scan in &running {
            scan.wait().await;
        }
    };
    if tokio::time::timeout(STOP_WAIT, all).await.is_err() {
        tracing::warn!("some scans did not stop in time; they are closed on the next start");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spiderfootplus_core::{GlobalConfig, ModuleRegistry, Store};

    // axum validates route paths when they are registered and panics on an
    // invalid one (0.8 switched path params from `/:id` to `/{id}`). Building
    // the router here turns that into a test failure instead of a crash on
    // `spiderfootplus serve`.
    #[tokio::test]
    async fn router_builds() {
        let store = Store::open_for_tests().await.unwrap();
        let scanner = Scanner::new(GlobalConfig::default(), store, ModuleRegistry::new());
        let _ = router(AppState::new(Arc::new(scanner), None, None));
    }

    async fn state_with_token() -> AppState {
        let store = Store::open_for_tests().await.unwrap();
        let scanner = Scanner::new(GlobalConfig::default(), store, ModuleRegistry::new());
        AppState::new(Arc::new(scanner), Some(Arc::new("own-token".into())), None)
    }

    fn bearer(t: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {t}").parse().unwrap(),
        );
        h
    }

    #[tokio::test]
    async fn the_servers_own_token_and_named_tokens_are_told_apart() {
        use axum::http::{Method, Uri};
        let st = state_with_token().await;
        let (ro, _) = st
            .scanner
            .store
            .create_api_token("viewer", true)
            .await
            .unwrap();
        let (rw, _) = st
            .scanner
            .store
            .create_api_token("ci", false)
            .await
            .unwrap();
        let scans: Uri = "/scans".parse().unwrap();
        let who = |h: HeaderMap, m: Method| {
            let st = st.clone();
            let scans = scans.clone();
            async move {
                identify(&st, &h, &scans, &m)
                    .await
                    .map_err(|(code, _)| code)
            }
        };
        assert_eq!(
            who(bearer("own-token"), Method::POST).await,
            Ok(Caller::Admin)
        );
        assert_eq!(
            who(bearer(&ro), Method::GET).await,
            Ok(Caller::Named { read_only: true })
        );
        // A read-only token cannot start, change or delete anything.
        assert_eq!(
            who(bearer(&ro), Method::POST).await,
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            who(bearer(&ro), Method::DELETE).await,
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            who(bearer(&rw), Method::POST).await,
            Ok(Caller::Named { read_only: false })
        );
        assert_eq!(
            who(bearer("own-tokeX"), Method::GET).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            who(HeaderMap::new(), Method::GET).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        // A revoked token stops working.
        let id = st.scanner.store.api_tokens().await.unwrap()[0].id;
        st.scanner.store.delete_api_token(id).await.unwrap();
        assert_eq!(
            who(bearer(&ro), Method::GET).await,
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn only_the_live_stream_takes_a_token_in_the_url() {
        use axum::http::{Method, Uri};
        let st = state_with_token().await;
        let none = HeaderMap::new();
        let stream: Uri = "/scans/x/stream?token=own-token".parse().unwrap();
        let events: Uri = "/scans/x/events?token=own-token".parse().unwrap();
        assert_eq!(
            identify(&st, &none, &stream, &Method::GET).await.ok(),
            Some(Caller::Admin)
        );
        assert_eq!(
            identify(&st, &none, &events, &Method::GET)
                .await
                .map_err(|(code, _)| code)
                .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn scans_page_events_follow_a_cursor_and_exports_stream() {
        use spiderfootplus_core::store::ScanRecord;
        use spiderfootplus_core::Event;
        let st = state_with_token().await;
        let store = st.scanner.store.clone();
        let mut ids = Vec::new();
        for i in 0..3 {
            let id = Uuid::new_v4();
            // The first is the newest.
            let rec: ScanRecord = serde_json::from_value(serde_json::json!({
                "id": id,
                "name": format!("scan {i}"),
                "target": "example.com",
                "target_kind": "domain",
                "status": "FINISHED",
                "modules": [],
                "created": format!("2026-01-01T00:0{}:00Z", 5 - i),
                "started": null,
                "ended": null,
                "event_count": 0,
            }))
            .unwrap();
            store.create_scan(&rec).await.unwrap();
            ids.push(id);
        }
        let scan = ids[0];
        let root = Event::root(scan, "example.com");
        let mut evs = vec![root.clone()];
        for i in 0..6 {
            let ip = format!("192.0.2.{i}");
            evs.push(Event::new(scan, "IP_ADDRESS", ip, "m", Some(&root)));
        }
        store.insert_events(&evs).await.unwrap();

        async fn body(res: Response) -> Vec<u8> {
            axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec()
        }
        let json = |bytes: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();

        // A page of scans, newest first, with the total in a header.
        let page = ScanListQuery {
            limit: Some(2),
            offset: 0,
        };
        let res = list_scans(State(st.clone()), Query(page)).await;
        assert_eq!(res.headers()["x-total-count"], "3");
        let listed = json(body(res).await);
        assert_eq!(listed.as_array().unwrap().len(), 2);
        assert_eq!(listed[0]["id"], ids[0].to_string());
        // Without a limit: every scan, as before.
        let all = ScanListQuery {
            limit: None,
            offset: 0,
        };
        let res = list_scans(State(st.clone()), Query(all)).await;
        assert_eq!(json(body(res).await).as_array().unwrap().len(), 3);

        // Events by cursor: each event once, ROOT included as with offsets.
        let mut after = None;
        let mut seen = Vec::new();
        loop {
            let q = EventQuery {
                event_type: None,
                limit: 3,
                offset: 0,
                after,
            };
            let res = scan_events(State(st.clone()), Path(scan), Query(q)).await;
            assert_eq!(res.status(), StatusCode::OK);
            let page = json(body(res).await);
            let page = page.as_array().unwrap().clone();
            let Some(last) = page.last() else { break };
            after = Some(Uuid::parse_str(last["id"].as_str().unwrap()).unwrap());
            seen.extend(page.iter().map(|e| e["id"].as_str().unwrap().to_string()));
        }
        assert_eq!(seen.len(), 7);
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 7);
        let bad = EventQuery {
            event_type: None,
            limit: 3,
            offset: 0,
            after: Some(Uuid::new_v4()),
        };
        let res = scan_events(State(st.clone()), Path(scan), Query(bad)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // The streamed export is the whole document.
        let fmt = |f: &str| ExportQuery { format: f.into() };
        let res = scan_export(State(st.clone()), Path(scan), Query(fmt("json"))).await;
        assert_eq!(res.headers()[header::CONTENT_TYPE], "application/json");
        let doc = json(body(res).await);
        assert_eq!(doc["events"].as_array().unwrap().len(), 7);
        assert_eq!(doc["scan"]["id"], scan.to_string());
        let res = scan_export(State(st.clone()), Path(scan), Query(fmt("csv"))).await;
        assert_eq!(
            String::from_utf8(body(res).await).unwrap().lines().count(),
            8
        );
        let missing = scan_export(State(st.clone()), Path(Uuid::new_v4()), Query(fmt("json")));
        assert_eq!(missing.await.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn openapi_documents_every_route() {
        let spec: serde_json::Value =
            spiderfootplus_core::yaml::from_str(include_str!("../static/openapi.yaml"))
                .expect("openapi.yaml parses");
        let paths = spec["paths"].as_object().expect("paths");
        // Every `.route("/...")` registered on the API router.
        let src = include_str!("lib.rs");
        let api = &src
            [src.find("let api = Router::new()").unwrap()..src.find(".layer(middleware").unwrap()];
        for line in api.lines() {
            if let Some(rest) = line.trim().strip_prefix(".route(\"") {
                let route = &rest[..rest.find('"').unwrap()];
                assert!(
                    paths.contains_key(&format!("/api{route}")),
                    "openapi.yaml is missing /api{route}"
                );
            }
        }
    }

    #[test]
    fn every_ui_file_is_embedded() {
        // index.html and the modules reference these by name; a missing entry
        // would be a 404 in the browser, so check the table matches the folder.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static/ui");
        let mut on_disk: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() {
                on_disk.push(p.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        for name in on_disk {
            assert!(
                ASSETS.iter().any(|(n, _, _)| *n == name),
                "static/ui/{name} is not served"
            );
        }
        let html = include_str!("../static/index.html");
        for (name, _, _) in ASSETS {
            if name.ends_with(".js") && *name != "theme.js" && *name != "app.js" {
                continue; // loaded by app.js imports, not by index.html
            }
            if name.starts_with("fonts/") {
                continue;
            }
            assert!(
                html.contains(&format!("/ui/{name}")),
                "index.html does not load {name}"
            );
        }
    }
}
