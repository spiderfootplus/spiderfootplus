// Tests against a small fake server; no Spiderfootplus binary needed.
// Run from sdks/typescript: npm test (builds first).

import assert from "node:assert/strict";
import http from "node:http";
import { after, before, beforeEach, test } from "node:test";
import { ApiError, Client } from "../dist/index.js";

const TOKEN = "t0ken";
const EVENTS = Array.from({ length: 5 }, (_, i) => ({
  id: String(i),
  event_type: "INTERNET_NAME",
  data: `h${i}.example.com`,
}));
let polls = 0;
let seen = [];
let server;
let url;

function send(res, status, body, type = "application/json") {
  const raw = body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": type });
  res.end(raw);
}

before(async () => {
  server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://x");
    let raw = "";
    for await (const chunk of req) raw += chunk;
    seen.push({ method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), body: raw ? JSON.parse(raw) : undefined });
    if (req.headers.authorization !== `Bearer ${TOKEN}`) return send(res, 401, { error: "missing or invalid bearer token" });
    const p = u.pathname;
    if (p === "/api/version") return send(res, 200, { name: "spiderfootplus", version: "0.7.0" });
    if (p === "/api/scans" && req.method === "POST") return send(res, 201, { id: "s1", status: "RUNNING" });
    if (p === "/api/scans" && req.method === "GET") return send(res, 200, [{ id: "s1", status: "FINISHED" }]);
    if (p === "/api/scans/s1") {
      polls += 1;
      return send(res, 200, { id: "s1", status: polls >= 3 ? "FINISHED" : "RUNNING" });
    }
    if (p === "/api/scans/nope") return send(res, 404, { error: "scan not found" });
    if (p === "/api/scans/s1/events") {
      const off = Number(u.searchParams.get("offset") ?? 0);
      const lim = Number(u.searchParams.get("limit") ?? 500);
      return send(res, 200, EVENTS.slice(off, off + lim));
    }
    if (p === "/api/scans/s1/false-positives" && req.method === "PUT") {
      return send(res, 200, { changed: JSON.parse(raw).events.length, findings: 0 });
    }
    if (p === "/api/scans/s1/export") return send(res, 200, "id,type\n", "text/csv");
    if (p === "/api/keys/shodan" && req.method === "DELETE") return send(res, 204);
    if (p === "/api/scans/s1/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      // Split one event across writes to exercise buffering.
      const first = `event: event\ndata: ${JSON.stringify(EVENTS[0])}\n\n`;
      res.write(first.slice(0, 20));
      res.write(first.slice(20));
      res.write(`event: event\r\ndata: ${JSON.stringify(EVENTS[1])}\r\n\r\n`);
      res.write(": keep-alive\n\n");
      res.write('event: resync\ndata: {"missed":3}\n\n');
      return res.end();
    }
    return send(res, 404, { error: "no route" });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

beforeEach(() => {
  polls = 0;
  seen = [];
});

const client = () => new Client({ url, token: TOKEN });

test("sends the bearer token", async () => {
  assert.equal((await client().version()).version, "0.7.0");
});

test("a bad token is an ApiError with the server's message", async () => {
  await assert.rejects(new Client({ url, token: "wrong" }).version(), (e) => {
    assert.ok(e instanceof ApiError);
    assert.equal(e.status, 401);
    assert.match(e.detail, /bearer token/);
    return true;
  });
});

test("404 carries the server's message", async () => {
  await assert.rejects(client().scan("nope"), (e) => e.status === 404 && e.detail === "scan not found");
});

test("startScan sends the body as given", async () => {
  await client().startScan({ target: "example.com", use_case: "passive" });
  assert.deepEqual(seen.at(-1).body, { target: "example.com", use_case: "passive" });
});

test("wait polls until the scan is done", async () => {
  const s = await client().wait("s1", { pollMs: 5 });
  assert.equal(s.status, "FINISHED");
  assert.equal(polls, 3);
});

test("wait times out", async () => {
  await assert.rejects(client().wait("s1", { pollMs: 5, timeoutMs: 0 }), /still RUNNING/);
});

test("iterEvents pages through every event", async () => {
  const got = [];
  for await (const e of client().iterEvents("s1", { pageSize: 2 })) got.push(e.id);
  assert.deepEqual(got, ["0", "1", "2", "3", "4"]);
  assert.deepEqual(
    seen.filter((s) => s.path.endsWith("/events")).map((s) => s.query.offset),
    ["0", "2", "4"],
  );
});

test("events drops unset query params", async () => {
  await client().events("s1");
  assert.ok(!("type" in seen.at(-1).query));
  assert.ok(!("after" in seen.at(-1).query));
});

test("events sends the cursor", async () => {
  await client().events("s1", { limit: 2, after: "1" });
  assert.equal(seen.at(-1).query.after, "1");
});

test("scans pages only when asked", async () => {
  assert.equal((await client().scans())[0].id, "s1");
  assert.deepEqual(seen.at(-1).query, {});
  await client().scans({ limit: 50, offset: 100 });
  assert.deepEqual(seen.at(-1).query, { limit: "50", offset: "100" });
});

test("marks false positives", async () => {
  assert.equal((await client().markFalsePositives("s1", ["e1", "e2"])).changed, 2);
  assert.deepEqual(seen.at(-1).body, { events: ["e1", "e2"], false_positive: true });
  await client().markFalsePositives("s1", ["e1"], false);
  assert.equal(seen.at(-1).body.false_positive, false);
});

test("scan options go in the request", async () => {
  await client().startScan({ target: "example.com", options: { port_scan: { ports: "80" } } });
  assert.deepEqual(seen.at(-1).body.options, { port_scan: { ports: "80" } });
});

test("export returns bytes", async () => {
  assert.equal(new TextDecoder().decode(await client().export("s1", "csv")), "id,type\n");
});

test("204 resolves to undefined", async () => {
  assert.equal(await client().deleteKey("shodan"), undefined);
});

test("stream parses server-sent events", async () => {
  const got = [];
  for await (const e of client().stream("s1")) got.push(e.id);
  // Two live events, then a resync: the rest come from the stored events, each once.
  assert.deepEqual(got, ["0", "1", "2", "3", "4"]);
});
