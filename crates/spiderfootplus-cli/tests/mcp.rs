//! Drives `spiderfootplus mcp` over stdio, as an MCP client would.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

struct Session {
    child: Child,
    stdin: ChildStdin,
    out: Receiver<Value>,
    db: std::path::PathBuf,
}

impl Session {
    fn start() -> Self {
        // The tests run on threads of one process and can start within the
        // same tick of the clock, so the time alone does not make the name
        // unique: two tests would then share a database.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let db = std::env::temp_dir().join(format!(
            "spiderfootplus-mcp-test-{}-{}-{}.db",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut child = Command::new(env!("CARGO_BIN_EXE_spiderfootplus"))
            .arg("mcp")
            .env("SPIDERFOOTPLUS_DATABASE", &db)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start spiderfootplus mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, out) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: Value = serde_json::from_str(&line).expect("stdout carries only JSON-RPC");
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        Session {
            child,
            stdin,
            out,
            db,
        }
    }

    fn send(&mut self, msg: Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        self.response(id, 30)
    }

    /// The response to `id`, skipping notifications and other responses.
    fn response(&mut self, id: i64, secs: u64) -> Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let v = self
                .out
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no response to request {id} within {secs}s"));
            if v["id"] == json!(id) {
                return v;
            }
        }
    }

    fn call(&mut self, id: i64, tool: &str, args: Value) -> Value {
        self.request(id, "tools/call", json!({ "name": tool, "arguments": args }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", self.db.display()));
        }
    }
}

fn text(result: &Value) -> &str {
    result["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
}

#[test]
fn handshake_listings_and_errors() {
    let mut s = Session::start();
    let init = s.request(
        1,
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "spiderfootplus");
    let caps = &init["result"]["capabilities"];
    assert!(
        caps["tools"].is_object() && caps["resources"].is_object() && caps["prompts"].is_object()
    );
    s.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let tools = s.request(2, "tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for want in [
        "scan",
        "scan_status",
        "findings",
        "explain_finding",
        "events",
        "diff",
        "report",
    ] {
        assert!(names.contains(&want), "missing tool {want}");
    }

    let prompts = s.request(3, "prompts/list", json!({}));
    assert!(prompts["result"]["prompts"].as_array().unwrap().len() >= 3);
    let p = s.request(
        4,
        "prompts/get",
        json!({ "name": "assess_attack_surface", "arguments": { "target": "example.com" } }),
    );
    assert!(p["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("example.com"));

    let templates = s.request(5, "resources/templates/list", json!({}));
    assert_eq!(
        templates["result"]["resourceTemplates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let resources = s.request(6, "resources/list", json!({}));
    assert_eq!(resources["result"]["resources"], json!([]));

    let empty = s.call(7, "list_scans", json!({}));
    assert!(text(&empty).contains("No scans stored yet"));
    let no_scan = s.call(8, "findings", json!({}));
    assert_eq!(no_scan["result"]["isError"], true);

    assert_eq!(s.call(9, "nope", json!({}))["error"]["code"], -32602);
    assert_eq!(
        s.request(10, "nope/nope", json!({}))["error"]["code"],
        -32601
    );
    assert_eq!(s.call(11, "scan", json!({}))["result"]["isError"], true);
    s.send(json!("not a request"));
    writeln!(s.stdin, "{{ not json").unwrap();
    s.stdin.flush().unwrap();
    assert_eq!(s.request(12, "ping", json!({}))["result"], json!({}));

    let profiles = s.call(13, "profiles", json!({}));
    assert!(text(&profiles).contains("passive"));
}

#[test]
fn a_running_scan_does_not_block_and_can_be_cancelled() {
    let mut s = Session::start();
    s.request(
        1,
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {} }),
    );
    // A scan that would wait up to 10 minutes...
    s.send(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "scan", "arguments": { "target": "example.com", "profile": "passive", "wait_secs": 600 },
                    "_meta": { "progressToken": "p1" } }
    }));
    std::thread::sleep(Duration::from_millis(500));
    // ...does not hold up other requests,
    assert_eq!(s.request(3, "ping", json!({}))["result"], json!({}));
    // The scan is stored once its database is open, which on a busy
    // machine can take longer than the pause above: ask until it is there.
    let mut status = json!(null);
    for attempt in 0..60 {
        status = s.call(
            100 + attempt,
            "scan_status",
            json!({ "scan": "example.com" }),
        );
        if text(&status).contains("still running") || text(&status).contains("finished") {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        text(&status).contains("still running") || text(&status).contains("finished"),
        "{status}"
    );
    // and cancelling the call stops the scan and answers it.
    s.send(json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } }));
    let done = s.response(2, 90);
    let summary = &done["result"]["structuredContent"];
    assert!(
        ["ABORTED", "FINISHED"].contains(&summary["status"].as_str().unwrap_or("")),
        "{done}"
    );
    let listed = s.call(5, "list_scans", json!({ "target": "example" }));
    assert_eq!(
        listed["result"]["structuredContent"]["scans"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
