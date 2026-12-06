// Smoke test of the web UI in a real browser: start the server on an empty
// database, run one small scan, open every page headless and check that it
// draws what it should without a script error.
//
//   cargo build -p spiderfootplus
//   node crates/spiderfootplus-api/tests/ui/smoke.mjs
//
// Uses Chrome, Edge or Chromium (set SPIDERFOOTPLUS_CHROME to choose one) and
// nothing else. Without a browser it says so and exits 0, unless --require
// is given (CI passes it). SPIDERFOOTPLUS_BIN names the binary to test.
//
// The scan is of a name under .invalid with the DNS module only, so the test
// needs no internet access and contacts no one.
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..", "..", "..");
const require = process.argv.includes("--require");
const exe = process.platform === "win32" ? ".exe" : "";
const bin = process.env.SPIDERFOOTPLUS_BIN || join(repo, "target", "debug", "spiderfootplus" + exe);
const TARGET = "smoke-test.invalid";

function findBrowser() {
  const named = process.env.SPIDERFOOTPLUS_CHROME || process.env.CHROME_BIN;
  if (named) return named;
  const pf = [process.env["ProgramFiles"], process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA].filter(Boolean);
  const candidates = [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/usr/bin/microsoft-edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ...pf.flatMap((d) => [
      join(d, "Google", "Chrome", "Application", "chrome.exe"),
      join(d, "Microsoft", "Edge", "Application", "msedge.exe"),
      join(d, "Chromium", "Application", "chrome.exe"),
    ]),
  ];
  return candidates.find((p) => existsSync(p)) || null;
}

const freePort = () =>
  new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(what, fn, { tries = 150, wait = 100 } = {}) {
  for (let i = 0; i < tries; i++) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {
      /* not yet */
    }
    await sleep(wait);
  }
  throw new Error(`timed out waiting for ${what}`);
}

/** The page's DOM after its scripts have run, and what the browser logged. */
function render(browser, profile, url) {
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-background-networking",
    `--user-data-dir=${profile}`,
    "--window-size=1440,900",
    "--enable-logging=stderr",
    "--v=0",
    // Let timers and fetches run, then print the document.
    "--virtual-time-budget=8000",
    "--dump-dom",
    url,
  ];
  // A sandbox needs privileges a CI container may not grant.
  if (process.env.CI || (process.getuid && process.getuid() === 0)) args.unshift("--no-sandbox");
  return new Promise((resolve, reject) => {
    execFile(browser, args, { maxBuffer: 64 << 20, timeout: 90_000 }, (err, stdout, stderr) => {
      if (err && !stdout) reject(new Error(`browser failed: ${err.message}\n${stderr.slice(-2000)}`));
      else resolve({ dom: stdout, log: stderr });
    });
  });
}

/** Lines the page's own scripts logged as errors (the browser's own
 *  extensions log to the same place and are not ours to fix). */
function scriptErrors(log, origin) {
  return log
    .split(/\r?\n/)
    .filter((l) => /CONSOLE/.test(l) && l.includes(origin))
    .filter((l) => /Uncaught|Error\b|Refused to|Content Security Policy|:ERROR:CONSOLE/.test(l));
}

const browser = findBrowser();
if (!browser) {
  const msg = "no Chrome, Edge or Chromium found (set SPIDERFOOTPLUS_CHROME)";
  if (require) {
    console.error(`ui smoke test: ${msg}`);
    process.exit(1);
  }
  console.log(`ui smoke test skipped: ${msg}`);
  process.exit(0);
}
if (!existsSync(bin)) {
  console.error(`ui smoke test: ${bin} not found; run \`cargo build -p spiderfootplus\` first`);
  process.exit(1);
}

const work = mkdtempSync(join(tmpdir(), "sfp-ui-smoke-"));
const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const server = spawn(bin, ["serve", "--no-auth", "-b", `127.0.0.1:${port}`], {
  env: { ...process.env, SPIDERFOOTPLUS_DATABASE: join(work, "smoke.db"), SPIDERFOOTPLUS_DATA_DIR: work, NO_COLOR: "1" },
  stdio: ["ignore", "pipe", "pipe"],
});
let serverLog = "";
server.stdout.on("data", (d) => (serverLog += d));
server.stderr.on("data", (d) => (serverLog += d));

const failures = [];
let pages = 0;
try {
  const getJson = async (path) => {
    const res = await fetch(base + path);
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    return res.json();
  };
  await until("the server to answer", () => getJson("/api/version"));

  const started = await fetch(base + "/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target: TARGET, modules: ["dns_resolve"] }),
  });
  if (started.status !== 201) throw new Error(`could not start the scan: HTTP ${started.status} ${await started.text()}`);
  const { id } = await started.json();
  const scan = await until("the scan to end", async () => {
    const s = await getJson(`/api/scans/${id}`);
    return ["FINISHED", "ABORTED", "FAILED"].includes(s.status) ? s : null;
  });
  if (scan.status !== "FINISHED") throw new Error(`the scan ended as ${scan.status}`);
  // One event marked as a false positive, so the events page has one to show.
  const events = await getJson(`/api/scans/${id}/events`);
  const marked = await fetch(`${base}/api/scans/${id}/false-positives`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ events: [events.find((e) => e.event_type !== "ROOT").id] }),
  });
  if (!marked.ok || (await marked.json()).changed !== 1) throw new Error(`could not mark a false positive: HTTP ${marked.status}`);
  const findings = await getJson(`/api/scans/${id}/correlations`);

  // Each page, and text that is only there once the page has drawn its data.
  const checks = [
    { name: "new scan", hash: "#/", want: ["New scan", "Filter scans", TARGET, "connected", "Options for this scan"] },
    { name: "overview", hash: `#/scan/${id}/overview`, want: [TARGET, "Posture", "What was found", "finished", "Excel"] },
    { name: "findings", hash: `#/scan/${id}/findings`, want: [TARGET, ...findings.slice(0, 1).map((f) => f.title)] },
    { name: "events", hash: `#/scan/${id}/events`, want: [TARGET, "internet name", "spiderfootplus", "false positive"] },
    { name: "events, filtered", hash: `#/scan/${id}/events?type=INTERNET_NAME`, want: [TARGET, "internet name"] },
    { name: "graph", hash: `#/scan/${id}/graph`, want: [TARGET, "nodes", "Search nodes"] },
    { name: "changes", hash: `#/scan/${id}/changes`, want: [TARGET] },
    { name: "log", hash: `#/scan/${id}/log`, want: ["scan started against " + TARGET, "1 modules active"] },
    { name: "monitoring", hash: "#/monitors", want: ["Monitoring"] },
    { name: "settings", hash: "#/settings", want: ["Settings", "What this server runs with", "Access tokens"] },
    { name: "a scan that does not exist", hash: "#/scan/00000000-0000-4000-8000-000000000000/overview", want: ["New scan"] },
  ];
  const profile = join(work, "profile");
  for (const c of checks) {
    const { dom, log } = await render(browser, profile, `${base}/${c.hash}`);
    pages++;
    const problems = [];
    if (!/<main\b[^>]*id="main"[^>]*>\s*\S/.test(dom)) problems.push("the page is empty");
    for (const text of c.want.filter(Boolean)) {
      if (!dom.includes(text)) problems.push(`missing ${JSON.stringify(text)}`);
    }
    for (const line of scriptErrors(log, base)) problems.push(`script error: ${line.trim().slice(0, 300)}`);
    console.log(`${problems.length ? "FAIL" : "ok  "}  ${c.name}`);
    for (const p of problems) {
      console.log(`        ${p}`);
      failures.push(`${c.name}: ${p}`);
    }
  }
} catch (e) {
  failures.push(String(e.message || e));
  console.error(`ui smoke test: ${e.message || e}`);
  if (serverLog) console.error(serverLog.slice(-2000));
} finally {
  server.kill();
  await sleep(300);
  try {
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch {
    /* the browser may still hold its profile for a moment */
  }
}

if (failures.length) {
  console.error(`\nui smoke test: ${failures.length} problem(s) on ${pages} page(s)`);
  process.exit(1);
}
console.log(`\nui smoke test: ${pages} pages ok`);
