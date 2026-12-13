//! The REST API, driven through its router the way a client would: real
//! requests, the auth layer, a real (in-memory) store and real scans run by
//! two small test modules. No socket is opened.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use spiderfootplus_api::{router, AppState};
use spiderfootplus_core::module::OptionSpec;
use spiderfootplus_core::{
    Event, GlobalConfig, Module, ModuleCtx, ModuleMeta, ModuleRegistry, Scanner, Store, UseCase,
};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const TOKEN: &str = "own-token";

fn meta(name: &str, flags: &[&str], options: &[&str]) -> ModuleMeta {
    ModuleMeta {
        name: name.into(),
        summary: "test".into(),
        categories: vec![],
        use_cases: vec![UseCase::Footprint],
        flags: flags.iter().map(|f| f.to_string()).collect(),
        watched: vec!["INTERNET_NAME".into()],
        produced: vec!["IP_ADDRESS".into()],
        options: options
            .iter()
            .map(|k| OptionSpec {
                key: k.to_string(),
                default: String::new(),
                description: "test".into(),
            })
            .collect(),
        source: None,
    }
}

/// Two addresses for the target, then done.
struct Quick(ModuleMeta);
#[async_trait]
impl Module for Quick {
    fn meta(&self) -> &ModuleMeta {
        &self.0
    }
    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        ctx.emit("IP_ADDRESS", "192.0.2.1", event).await;
        ctx.emit("IP_ADDRESS", "192.0.2.2", event).await;
        Ok(())
    }
}

/// Reports one address and then never returns, so a scan stays running
/// until it is stopped.
struct Stuck(ModuleMeta);
#[async_trait]
impl Module for Stuck {
    fn meta(&self) -> &ModuleMeta {
        &self.0
    }
    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        ctx.emit("IP_ADDRESS", "192.0.2.9", event).await;
        std::future::pending::<()>().await;
        Ok(())
    }
}

struct App {
    router: Router,
    state: AppState,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }
}

impl App {
    /// A server with its own token; `open` builds one with auth turned off.
    async fn new() -> Self {
        Self::with_token(Some(TOKEN)).await
    }

    async fn with_token(token: Option<&str>) -> Self {
        let store = Store::open_for_tests().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(Quick(meta("quick", &[], &[]))));
        reg.register(Arc::new(Stuck(meta("stuck", &[], &[]))));
        reg.register(Arc::new(Quick(meta("keyed", &["apikey"], &["api_key"]))));
        let scanner = Arc::new(Scanner::new(GlobalConfig::default(), store, reg));
        let state = AppState::new(scanner, token.map(|t| Arc::new(t.to_string())), None);
        Self {
            router: router(state.clone()),
            state,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (parts, body) = res.into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: axum::body::to_bytes(body, usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        }
    }

    async fn get(&self, path: &str) -> Reply {
        self.send(Method::GET, path, Some(TOKEN), None).await
    }
    async fn post(&self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(TOKEN), Some(body)).await
    }
    async fn delete(&self, path: &str) -> Reply {
        self.send(Method::DELETE, path, Some(TOKEN), None).await
    }

    /// Start a scan of example.com with one module; its id.
    async fn start(&self, module: &str) -> String {
        let r = self
            .post(
                "/api/scans",
                json!({"target": "example.com", "modules": [module]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        r.json()["id"].as_str().unwrap().to_string()
    }

    /// Wait until the scan's status is one of `want`; the scan as last read.
    async fn until(&self, id: &str, want: &[&str]) -> Value {
        for _ in 0..400 {
            let scan = self.get(&format!("/api/scans/{id}")).await.json();
            if want.contains(&scan["status"].as_str().unwrap_or("")) {
                return scan;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("scan {id} never reached {want:?}");
    }

    async fn finished(&self) -> String {
        let id = self.start("quick").await;
        self.until(&id, &["FINISHED"]).await;
        id
    }
}

const NOWHERE: &str = "00000000-0000-4000-8000-000000000000";

#[tokio::test]
async fn every_api_route_needs_the_token() {
    let app = App::new().await;
    for path in ["/api/version", "/api/scans", "/api/modules", "/api/server"] {
        let r = app.send(Method::GET, path, None, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(r.json()["error"].as_str().unwrap().contains("token"));
        let r = app.send(Method::GET, path, Some("wrong"), None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(app.get(path).await.status, StatusCode::OK, "{path}");
    }
    // A token in the URL is taken on the live stream only.
    let r = app
        .send(
            Method::GET,
            &format!("/api/scans?token={TOKEN}"),
            None,
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_stream_takes_a_token_the_way_a_browser_sends_it() {
    // A token the operator chose can hold any character: the secret a hosting
    // platform generates is base64, with + / and =. The header carries it as
    // it is; the web UI percent-encodes it into the stream's address.
    let token = "kY+7/Zq=&x";
    let app = App::with_token(Some(token)).await;
    let stream = format!("/api/scans/{NOWHERE}/stream");
    // Signed in, so the answer is about the scan, which does not exist.
    let r = app.send(Method::GET, &stream, Some(token), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    let encoded = format!("{stream}?token=kY%2B7%2FZq%3D%26x");
    let r = app.send(Method::GET, &encoded, None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    for wrong in ["?token=wrong", "?token=", "?token=kY+7/Zq=&x", ""] {
        let r = app
            .send(Method::GET, &format!("{stream}{wrong}"), None, None)
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{wrong}");
    }
}

#[tokio::test]
async fn the_health_check_needs_no_token_and_tells_nothing() {
    // What a hosting platform asks to learn that the server is up. It holds
    // no secret, so the answer must not depend on one or give anything away.
    let app = App::new().await;
    for token in [None, Some("wrong"), Some(TOKEN)] {
        let r = app.send(Method::GET, "/healthz", token, None).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.text(), "ok\n");
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    }
    // It is a path of its own, not a way into the API.
    let r = app.send(Method::GET, "/healthz/x", None, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = app.send(Method::POST, "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_read_only_token_reads_and_cannot_change() {
    let app = App::new().await;
    let made = app
        .post("/api/tokens", json!({"name": "viewer", "read_only": true}))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let viewer = made.json()["token"].as_str().unwrap().to_string();

    let r = app
        .send(Method::GET, "/api/scans", Some(&viewer), None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let body = json!({"target": "example.com", "modules": ["quick"]});
    let r = app
        .send(Method::POST, "/api/scans", Some(&viewer), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["error"].as_str().unwrap().contains("read-only"));
    // Nor can it look at or make tokens.
    let r = app
        .send(Method::GET, "/api/tokens", Some(&viewer), None)
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let who = app
        .send(Method::GET, "/api/server", Some(&viewer), None)
        .await;
    assert_eq!(who.json()["auth"], "token");
    assert_ne!(
        who.json()["caller"],
        app.get("/api/server").await.json()["caller"]
    );
}

#[tokio::test]
async fn an_operator_token_runs_scans_and_cannot_change_the_server() {
    let app = App::new().await;
    let made = app
        .post(
            "/api/tokens",
            json!({"name": "analyst", "role": "operator"}),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    assert_eq!(made.json()["role"], "operator");
    assert_eq!(made.json()["read_only"], false);
    let op = made.json()["token"].as_str().unwrap().to_string();

    let who = app.send(Method::GET, "/api/server", Some(&op), None).await;
    assert_eq!(who.json()["caller"], "operator");
    assert_eq!(who.json()["tokens"]["operator"], 1);

    // It gets past the door on the scan routes (there is no such scan)...
    let none = "/api/scans/00000000-0000-0000-0000-000000000000";
    let r = app.send(Method::DELETE, none, Some(&op), None).await;
    assert_ne!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = app
        .send(Method::POST, &format!("{none}/stop"), Some(&op), None)
        .await;
    assert_ne!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    // ...reads what a read-only token reads...
    let r = app.send(Method::GET, "/api/keys", Some(&op), None).await;
    assert_eq!(r.status, StatusCode::OK);
    // ...and is refused the server's settings.
    for (method, path, body) in [
        (Method::PUT, "/api/keys/shodan", json!({"key": "k"})),
        (Method::DELETE, "/api/keys/shodan", json!(null)),
        (
            Method::POST,
            "/api/monitors",
            json!({"target": "example.com"}),
        ),
        (Method::POST, "/api/health", json!(null)),
        (Method::POST, "/api/tokens", json!({"name": "more"})),
    ] {
        let body = (!body.is_null()).then_some(body);
        let r = app.send(method.clone(), path, Some(&op), body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert!(
            r.json()["error"].as_str().unwrap().contains("operator") || path == "/api/tokens",
            "{}",
            r.text()
        );
    }
}

#[tokio::test]
async fn a_token_is_read_only_unless_a_role_or_the_older_flag_says_otherwise() {
    let app = App::new().await;
    for (body, role) in [
        (json!({"name": "a"}), "read_only"),
        (json!({"name": "b", "read_only": true}), "read_only"),
        (json!({"name": "c", "read_only": false}), "full"),
        (json!({"name": "d", "role": "full"}), "full"),
        (
            json!({"name": "e", "role": "operator", "read_only": true}),
            "operator",
        ),
    ] {
        let made = app.post("/api/tokens", body.clone()).await;
        assert_eq!(made.status, StatusCode::CREATED, "{body}");
        assert_eq!(made.json()["role"], role, "{body}");
        assert_eq!(made.json()["read_only"], role == "read_only", "{body}");
    }
    let bad = app
        .post("/api/tokens", json!({"name": "f", "role": "admin"}))
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn tokens_are_made_listed_and_revoked() {
    let app = App::new().await;
    let made = app.post("/api/tokens", json!({"name": "ci"})).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let secret = made.json()["token"].as_str().unwrap().to_string();
    assert!(secret.starts_with("sfpt_"));

    let listed = app.get("/api/tokens").await;
    let rows = listed.json();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["name"], "ci");
    // The secret is shown once, when the token is made.
    assert!(!listed.text().contains(&secret));

    assert_eq!(
        app.send(Method::GET, "/api/scans", Some(&secret), None)
            .await
            .status,
        StatusCode::OK
    );
    let id = rows[0]["id"].as_str().unwrap();
    let gone = app.delete(&format!("/api/tokens/{id}")).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.send(Method::GET, "/api/scans", Some(&secret), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.delete(&format!("/api/tokens/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    // A token needs a name.
    let r = app.post("/api/tokens", json!({"name": "  "})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn without_auth_everything_is_open_but_tokens_are_refused() {
    let app = App::with_token(None).await;
    let r = app.send(Method::GET, "/api/server", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["auth"], "off");
    let r = app
        .send(
            Method::POST,
            "/api/tokens",
            None,
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn the_web_ui_is_served_with_a_strict_policy() {
    let app = App::new().await;
    // The page and its files need no token; the API calls they make do.
    let page = app.send(Method::GET, "/", None, None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    let csp = page.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(page.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    // The page has no inline script, which the policy would block anyway.
    let html = page.text();
    for tag in html.split("<script").skip(1) {
        let open = &tag[..tag.find('>').unwrap()];
        assert!(open.contains("src="), "inline script in index.html");
    }

    let js = app.send(Method::GET, "/ui/app.js", None, None).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/javascript"));
    assert!(js.headers.contains_key(header::CONTENT_SECURITY_POLICY));
    let font = app
        .send(Method::GET, "/ui/fonts/GeistMono-Regular.ttf", None, None)
        .await;
    assert_eq!(font.status, StatusCode::OK);
    for missing in [
        "/ui/nope.js",
        "/ui/../openapi.yaml",
        "/ui/%2e%2e/index.html",
    ] {
        let r = app.send(Method::GET, missing, None, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{missing}");
    }
}

#[tokio::test]
async fn cross_origin_requests_get_no_cors_grant() {
    let app = App::new().await;
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/api/scans")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
        .body(Body::empty())
        .unwrap();
    let res = app.router.clone().oneshot(req).await.unwrap();
    assert!(!res
        .headers()
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn catalog_routes_describe_the_engine() {
    let app = App::new().await;
    let v = app.get("/api/version").await.json();
    assert_eq!(v["version"], spiderfootplus_core::VERSION);

    let mods = app.get("/api/modules").await.json();
    let names: Vec<_> = mods
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"quick") && names.contains(&"stuck"));

    let types = app.get("/api/event-types").await.json();
    let types = types.as_array().unwrap();
    assert!(types.iter().any(|t| t["name"] == "IP_ADDRESS"));
    let sorted: Vec<_> = types.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(sorted.windows(2).all(|w| w[0] <= w[1]));

    let rules = app.get("/api/rules").await.json();
    let rules = rules.as_array().unwrap();
    assert!(!rules.is_empty());
    for r in rules {
        assert!(r["id"].is_string() && r["name"].is_string() && r["risk"].is_string());
    }

    // The contract is served as JSON and lists the route it is served from.
    let spec = app.get("/api/openapi.json").await.json();
    assert!(spec["paths"]["/api/openapi.json"].is_object());
    assert!(spec["paths"]["/api/scans/{id}/events"].is_object());
}

#[tokio::test]
async fn targets_are_classified_as_a_scan_would_read_them() {
    let app = App::new().await;
    let r = app.get("/api/targets/classify?q=example.com").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["kind"], "domain");
    assert_eq!(r.json()["event_type"], "INTERNET_NAME");
    let r = app.get("/api/targets/classify?q=192.0.2.0/24").await;
    assert_eq!(r.json()["kind"], "netblock");
    let r = app.get("/api/targets/classify?q=%21%21%21").await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.json()["error"].is_string());
    // The query is required.
    let r = app.get("/api/targets/classify").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn keys_list_only_keyed_modules_and_never_a_key() {
    let app = App::new().await;
    let rows = app.get("/api/keys").await.json();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["module"], "keyed");
    assert_eq!(rows[0]["set"], false);
    assert!(rows[0]["hint"].is_null());

    // Refusals that are decided before the key store is touched.
    let put =
        |path: &'static str, body: Value| app.send(Method::PUT, path, Some(TOKEN), Some(body));
    let r = put("/api/keys/nope", json!({"key": "abc"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = put("/api/keys/quick", json!({"key": "abc"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = put("/api/keys/keyed", json!({"key": "   "})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = put("/api/keys/keyed", json!({"key": "line\nbreak"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        app.delete("/api/keys/nope").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.delete("/api/keys/quick").await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_scan_runs_and_every_view_of_it_answers() {
    let app = App::new().await;
    let id = app.start("quick").await;
    let scan = app.until(&id, &["FINISHED"]).await;
    assert_eq!(scan["target"], "example.com");
    assert_eq!(scan["target_kind"], "domain");
    // ROOT, the name itself and two addresses.
    assert!(scan["event_count"].as_i64().unwrap() >= 3, "{scan}");

    let listed = app.get("/api/scans").await.json();
    assert_eq!(listed[0]["id"], id);

    let events = app.get(&format!("/api/scans/{id}/events")).await.json();
    let events = events.as_array().unwrap();
    let ips: Vec<_> = events
        .iter()
        .filter(|e| e["event_type"] == "IP_ADDRESS")
        .map(|e| e["data"].as_str().unwrap())
        .collect();
    assert_eq!(ips.len(), 2);
    assert!(ips.contains(&"192.0.2.1") && ips.contains(&"192.0.2.2"));
    let only = app
        .get(&format!("/api/scans/{id}/events?type=IP_ADDRESS&limit=1"))
        .await
        .json();
    assert_eq!(only.as_array().unwrap().len(), 1);
    assert_eq!(only[0]["event_type"], "IP_ADDRESS");
    // A limit above the cap is cut down, not refused.
    let r = app
        .get(&format!("/api/scans/{id}/events?limit=999999"))
        .await;
    assert_eq!(r.status, StatusCode::OK);

    let summary = app.get(&format!("/api/scans/{id}/summary")).await.json();
    let ip_row = summary
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "IP_ADDRESS")
        .expect("a count for IP_ADDRESS");
    assert_eq!(ip_row["count"], 2);

    let logs = app.get(&format!("/api/scans/{id}/logs")).await;
    assert_eq!(logs.status, StatusCode::OK);
    assert!(logs.json().is_array());

    let found = app.get(&format!("/api/scans/{id}/correlations")).await;
    assert_eq!(found.status, StatusCode::OK);
    let findings = found.json().as_array().unwrap().len();
    let grade = app.get(&format!("/api/scans/{id}/grade")).await.json();
    assert_eq!(grade["findings"], findings);
    assert!(["A", "B", "C", "D", "F"].contains(&grade["grade"].as_str().unwrap()));

    let stats = app.get(&format!("/api/scans/{id}/stats")).await.json();
    let quick = stats
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "quick")
        .expect("stats for the module that ran");
    assert!(quick["handled"].as_i64().unwrap() >= 1, "{quick}");
    assert_eq!(quick["errors"], 0);

    // A finished scan has no live stream and nothing to stop.
    for (method, path) in [
        (Method::GET, "stream"),
        (Method::POST, "stop"),
        (Method::POST, "pause"),
        (Method::POST, "resume"),
    ] {
        let r = app
            .send(
                method,
                &format!("/api/scans/{id}/{path}"),
                Some(TOKEN),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn exports_come_in_every_format() {
    let app = App::new().await;
    let id = app.finished().await;
    let export = |fmt: &'static str| {
        let path = format!("/api/scans/{id}/export?format={fmt}");
        let app = &app;
        async move { app.get(&path).await }
    };

    let r = export("json").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "application/json");
    let doc = r.json();
    assert_eq!(doc["scan"]["id"], id);
    let n = doc["events"].as_array().unwrap().len();
    assert!(n >= 3);

    let csv = export("csv").await.text();
    assert_eq!(csv.lines().count(), n + 1, "a header and a row per event");
    assert!(csv.contains("192.0.2.1"));

    let gexf = export("gexf").await.text();
    assert!(gexf.starts_with("<?xml"));
    assert!(gexf.trim_end().ends_with("</gexf>"));
    assert_eq!(gexf.matches("<node ").count(), n);

    let sarif = export("sarif").await.json();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"][0]["results"].is_array());

    let book = export("xlsx").await;
    assert_eq!(book.status, StatusCode::OK);
    assert!(book.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .ends_with("spreadsheetml.sheet"));
    assert!(book.headers[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .ends_with(".xlsx\""));
    // A zip: its first file's header, and the end record with eight files.
    assert_eq!(&book.body[..4], b"PK");
    let end = &book.body[book.body.len() - 22..];
    assert_eq!(&end[..4], b"PK");
    assert_eq!(end[10], 8);

    assert_eq!(export("pdf").await.status, StatusCode::BAD_REQUEST);
    let r = app
        .get(&format!("/api/scans/{NOWHERE}/export?format=json"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_are_marked_as_false_positives_and_unmarked() {
    let app = App::new().await;
    let id = app.finished().await;
    let path = format!("/api/scans/{id}/false-positives");
    let events = app.get(&format!("/api/scans/{id}/events")).await.json();
    let pick = |ty: &str| {
        events
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event_type"] == ty)
            .unwrap()["id"]
            .clone()
    };
    let (ip, root) = (pick("IP_ADDRESS"), pick("ROOT"));
    let marked = || {
        let (app, path) = (&app, format!("/api/scans/{id}/events"));
        async move {
            app.get(&path)
                .await
                .json()
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["false_positive"] == true)
                .map(|e| e["id"].clone())
                .collect::<Vec<_>>()
        }
    };
    assert!(marked().await.is_empty());

    let put = |body: Value| app.send(Method::PUT, &path, Some(TOKEN), Some(body));
    // The target itself cannot be a false positive; an id of no event is ignored.
    let r = put(json!({"events": [ip, root, NOWHERE]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["changed"], 1);
    assert!(r.json()["findings"].is_number());
    assert_eq!(marked().await, vec![ip.clone()]);
    assert_eq!(put(json!({"events": [ip]})).await.json()["changed"], 0);
    let csv = app
        .get(&format!("/api/scans/{id}/export?format=json"))
        .await
        .json();
    assert_eq!(
        csv["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["false_positive"] == true)
            .count(),
        1
    );

    let r = put(json!({"events": [ip], "false_positive": false})).await;
    assert_eq!(r.json()["changed"], 1);
    assert!(marked().await.is_empty());

    assert!(put(json!({"events": "all"})).await.status.is_client_error());
    let r = app
        .send(
            Method::PUT,
            &format!("/api/scans/{NOWHERE}/false-positives"),
            Some(TOKEN),
            Some(json!({"events": []})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_scan_takes_options_of_its_own_but_no_secrets() {
    let app = App::new().await;
    let start = |options: Value| {
        app.post(
            "/api/scans",
            json!({"target": "example.com", "modules": ["keyed"], "options": options}),
        )
    };
    let r = start(json!({"keyed": {"api_key": "secret-value"}})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(!r.text().contains("secret-value"));
    let r = start(json!({"keyed": {"no_such_option": "1"}})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("no_such_option"));
    let r = start(json!({"no_such_module": {"x": "1"}})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = start(json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

#[tokio::test]
async fn a_scan_that_does_not_exist_is_a_404_on_every_route() {
    let app = App::new().await;
    for path in [
        "",
        "/events",
        "/summary",
        "/logs",
        "/correlations",
        "/grade",
        "/stats",
        "/diff",
        "/export?format=json",
        "/stream",
    ] {
        let r = app.get(&format!("/api/scans/{NOWHERE}{path}")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "GET {path}");
        assert!(r.json()["error"].is_string(), "GET {path}");
    }
    for path in ["/stop", "/pause", "/resume"] {
        let r = app
            .send(
                Method::POST,
                &format!("/api/scans/{NOWHERE}{path}"),
                Some(TOKEN),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "POST {path}");
    }
    // An id that is not an id is the client's mistake.
    let r = app.get("/api/scans/not-a-uuid").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_scan_is_refused_when_it_cannot_start() {
    let app = App::new().await;
    let r = app.post("/api/scans", json!({"target": "!!!"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.json()["error"].as_str().unwrap().contains("classify"));
    let r = app
        .post(
            "/api/scans",
            json!({"target": "example.com", "modules": ["no_such_module"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    // No body, or one that is not the expected shape.
    let r = app.post("/api/scans", json!({"name": "no target"})).await;
    assert!(r.status.is_client_error());
    let r = app
        .send(Method::POST, "/api/scans", Some(TOKEN), None)
        .await;
    assert!(r.status.is_client_error());
    assert!(app
        .get("/api/scans")
        .await
        .json()
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_running_scan_pauses_resumes_stops_and_is_then_deleted() {
    let app = App::new().await;
    let id = app.start("stuck").await;
    app.until(&id, &["RUNNING"]).await;
    // Wait until the module's one event is stored: how soon that is depends
    // on the database (a file, or a server some distance away).
    let stored = format!("/api/scans/{id}/events?type=IP_ADDRESS");
    for _ in 0..400 {
        if app.get(&stored).await.json()[0]["data"] == "192.0.2.9" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Running: it cannot be deleted, and its stream opens.
    let r = app.delete(&format!("/api/scans/{id}")).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let stats = app.get(&format!("/api/scans/{id}/stats")).await;
    assert_eq!(stats.status, StatusCode::OK);

    let post = |path: &'static str| {
        let path = format!("/api/scans/{id}/{path}");
        let app = &app;
        async move { app.send(Method::POST, &path, Some(TOKEN), None).await }
    };
    let r = post("pause").await;
    assert_eq!(r.json()["status"], "PAUSED");
    assert_eq!(app.until(&id, &["PAUSED"]).await["status"], "PAUSED");
    let r = post("resume").await;
    assert_eq!(r.status, StatusCode::OK);
    app.until(&id, &["RUNNING"]).await;

    let r = post("stop").await;
    assert_eq!(r.json()["status"], "STOPPING");
    let scan = app.until(&id, &["ABORTED"]).await;
    // What it had found before it was stopped is kept.
    assert!(scan["event_count"].as_i64().unwrap() >= 2, "{scan}");
    let events = app
        .get(&format!("/api/scans/{id}/events?type=IP_ADDRESS"))
        .await
        .json();
    assert_eq!(events[0]["data"], "192.0.2.9", "{events}");

    // The engine lets go of the scan a moment after it stores the status.
    let mut deleted = StatusCode::CONFLICT;
    for _ in 0..200 {
        deleted = app.delete(&format!("/api/scans/{id}")).await.status;
        if deleted != StatusCode::CONFLICT {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert_eq!(
        app.get(&format!("/api/scans/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.get(&format!("/api/scans/{id}/events")).await.status,
        StatusCode::NOT_FOUND
    );
    // Its log and options went with it.
    let store = &app.state.scanner.store;
    let scan_id = id.parse().unwrap();
    assert!(store.logs(scan_id, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_live_stream_sends_events_as_they_are_found() {
    use futures::StreamExt;
    let app = App::new().await;
    let id = app.start("stuck").await;
    app.until(&id, &["RUNNING"]).await;

    let req = Request::builder()
        .uri(format!("/api/scans/{id}/stream?token={TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let res = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));

    // Stop the scan; the stream then ends by itself.
    let stop = app
        .send(
            Method::POST,
            &format!("/api/scans/{id}/stop"),
            Some(TOKEN),
            None,
        )
        .await;
    assert_eq!(stop.status, StatusCode::OK);
    let mut body = res.into_body().into_data_stream();
    let read = async {
        let mut text = String::new();
        while let Some(chunk) = body.next().await {
            text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
        text
    };
    let text = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("the stream ends when the scan does");
    // Whatever was sent is well-formed server-sent events.
    for block in text.split("\n\n").filter(|b| !b.trim().is_empty()) {
        assert!(
            block
                .lines()
                .all(|l| l.starts_with("event:") || l.starts_with("data:") || l.starts_with(':')),
            "not an SSE block: {block:?}"
        );
    }
    app.until(&id, &["ABORTED"]).await;
}

#[tokio::test]
async fn a_scan_is_compared_with_the_one_before_it() {
    let app = App::new().await;
    let first = app.finished().await;
    // With nothing earlier, there is nothing to compare with.
    let r = app.get(&format!("/api/scans/{first}/diff")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let second = app.finished().await;
    let r = app.get(&format!("/api/scans/{second}/diff")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let named = app
        .get(&format!("/api/scans/{second}/diff?against={first}"))
        .await;
    assert_eq!(named.status, StatusCode::OK);
    assert_eq!(named.json(), r.json());
    let r = app
        .get(&format!("/api/scans/{second}/diff?against={NOWHERE}"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Paging the list: newest first, with the total alongside.
    let page = app.get("/api/scans?limit=1").await;
    assert_eq!(page.headers["x-total-count"], "2");
    assert_eq!(page.json()[0]["id"], second);
    let page = app.get("/api/scans?limit=1&offset=1").await;
    assert_eq!(page.json()[0]["id"], first);
    let page = app.get("/api/scans?limit=1&offset=2").await;
    assert!(page.json().as_array().unwrap().is_empty());
}

#[tokio::test]
async fn monitors_are_created_changed_and_removed() {
    let app = App::new().await;
    assert!(app
        .get("/api/monitors")
        .await
        .json()
        .as_array()
        .unwrap()
        .is_empty());

    let r = app
        .post(
            "/api/monitors",
            json!({"target": "example.com", "every_secs": 3600, "modules": ["quick"], "enabled": false}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let mon = r.json();
    let id = mon["id"].as_str().unwrap().to_string();
    assert_eq!(mon["target"], "example.com");
    assert_eq!(mon["every_secs"], 3600);
    assert_eq!(mon["running"], false);

    let one = app.get(&format!("/api/monitors/{id}")).await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.json()["id"], id);
    assert_eq!(
        app.get("/api/monitors")
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let patch = |body: Value| {
        let path = format!("/api/monitors/{id}");
        let app = &app;
        async move {
            app.send(Method::PATCH, &path, Some(TOKEN), Some(body))
                .await
        }
    };
    let r = patch(json!({"every_secs": 7200, "name": "weekly"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["every_secs"], 7200);
    assert_eq!(r.json()["name"], "weekly");
    // A webhook must be a URL, and its secret never comes back.
    let r = patch(json!({"webhook": "not a url"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = patch(json!({"webhook": "https://hooks.example/x", "webhook_secret": "s3cret-value"}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(!r.text().contains("s3cret-value"));
    let listed = app.get("/api/monitors").await.text();
    assert!(!listed.contains("s3cret-value"));

    let runs = app.get(&format!("/api/monitors/{id}/runs")).await;
    assert_eq!(runs.status, StatusCode::OK);
    assert!(runs.json().as_array().unwrap().is_empty());

    // Refusals.
    let r = app.post("/api/monitors", json!({"target": "!!!"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    for path in ["", "/runs"] {
        let r = app.get(&format!("/api/monitors/{NOWHERE}{path}")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    for path in ["/run", "/test"] {
        let r = app
            .send(
                Method::POST,
                &format!("/api/monitors/{NOWHERE}{path}"),
                Some(TOKEN),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }

    assert_eq!(
        app.delete(&format!("/api/monitors/{id}")).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.delete(&format!("/api/monitors/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(app.get("/api/server").await.json()["monitors"]["total"], 0);
}

#[tokio::test]
async fn a_monitor_run_on_demand_starts_a_scan() {
    let app = App::new().await;
    let r = app
        .post(
            "/api/monitors",
            json!({"target": "example.com", "every_secs": 86400, "modules": ["quick"], "enabled": false}),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let run = app
        .send(
            Method::POST,
            &format!("/api/monitors/{id}/run"),
            Some(TOKEN),
            None,
        )
        .await;
    assert_eq!(run.status, StatusCode::ACCEPTED, "{}", run.text());
    // The run shows up in the monitor's history once its scan has ended.
    for _ in 0..400 {
        let runs = app.get(&format!("/api/monitors/{id}/runs")).await.json();
        if runs.as_array().is_some_and(|r| !r.is_empty()) {
            let scans = app.get("/api/scans").await.json();
            assert_eq!(scans.as_array().unwrap().len(), 1);
            assert_eq!(scans[0]["target"], "example.com");
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the monitor never recorded its run");
}

#[tokio::test]
async fn the_server_reports_what_it_runs_with() {
    let app = App::new().await;
    let id = app.finished().await;
    let info = app.get("/api/server").await.json();
    assert_eq!(info["auth"], "token");
    assert_eq!(info["modules"], 3);
    assert_eq!(info["keyed_modules"], 1);
    assert_eq!(info["keys_set"], 0);
    assert_eq!(info["scans"], 1);
    assert!(info["uptime_secs"].is_number());
    let _ = id;

    let health = app.get("/api/health").await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.json()["running"], false);
    assert!(health.json()["report"].is_null());

    let cloud = app.get("/api/cloud").await;
    assert_eq!(cloud.status, StatusCode::OK);
    assert!(cloud.json()["connected"].is_boolean());
    assert!(cloud.json()["url"].is_string());
}

#[tokio::test]
async fn unknown_routes_and_methods_are_refused() {
    let app = App::new().await;
    assert_eq!(app.get("/api/nope").await.status, StatusCode::NOT_FOUND);
    let r = app
        .send(Method::PUT, "/api/scans", Some(TOKEN), Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    let r = app.delete("/api/version").await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}
