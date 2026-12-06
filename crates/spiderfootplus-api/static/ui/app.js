// App shell: routing, the scan list, the new-scan page and settings.
import {
  $, $$, html, raw, mount, api, toast, ago, when, fmt, modules, forget, debounce,
  token, setToken, isLive, confirmDialog, announce, loadServer, caller, readOnly, READ_ONLY, roNote,
} from "./lib.js";
import { scanPage, leaveScan } from "./scan.js";
import { monitorsPage, leaveMonitors } from "./monitors.js";
import { loadServerPanel, loadTokens, CALLER_WORDS } from "./server.js";

const main = $("#main");
let scans = [];
// The list shows the newest scans and asks for older ones a page at a time, so
// a server with years of scans still opens at once.
const SCAN_PAGE = 100;
let scanLimit = SCAN_PAGE;
let scanTotal = 0;

// ---- routing --------------------------------------------------------------------

// Routes: #/, #/settings[/<section>], #/monitors and #/scan/<id>/<tab>?<filters>. The
// filters are a query string after the tab (#/scan/<id>/events?type=DNS_TEXT);
// links from older versions put them after a slash (…/events/type=DNS_TEXT).
export function parseHash(hash = location.hash) {
  const h = hash.replace(/^#\/?/, "");
  const at = h.indexOf("?");
  const parts = (at < 0 ? h : h.slice(0, at)).split("/").filter(Boolean);
  const query = at < 0 ? parts.slice(3).join("/") : h.slice(at + 1);
  return { parts, query };
}

function route() {
  const { parts, query } = parseHash();
  if (parts[0] !== "scan") leaveScan();
  if (parts[0] !== "monitors") leaveMonitors();
  closeSide(false);
  if (parts[0] === "scan" && parts[1]) {
    scanPage(main, parts[1], parts[2] || "overview", query);
  } else if (parts[0] === "settings") {
    settingsPage(parts[1]);
  } else if (parts[0] === "monitors") {
    monitorsPage(main);
  } else {
    newScanPage();
  }
  markActive();
}
window.addEventListener("hashchange", route);
export const go = (hash) => {
  if (location.hash === hash) route();
  else location.hash = hash;
};

// ---- scan list ------------------------------------------------------------------

function markActive() {
  const { parts } = parseHash();
  $(".nav-mon")?.classList.toggle("on", parts[0] === "monitors");
  const id = parts[0] === "scan" ? parts[1] : null;
  $$(".scanitem").forEach((a) => {
    const on = a.dataset.id === id;
    a.classList.toggle("on", on);
    if (on) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
}

function renderScans() {
  const q = $("#scan-filter").value.trim().toLowerCase();
  const rows = scans.filter((s) => !q || (s.target + " " + s.name + " " + s.status).toLowerCase().includes(q));
  if (!scans.length) {
    mount($("#scans"), html`<div class="empty"><b>No scans yet</b>${readOnly() ? "None on this server so far." : "Start one with New scan."}</div>`);
    return;
  }
  const older = scanTotal - scans.length;
  mount($("#scans"), [
    rows.length
      ? rows.map(
          (s) => html`<a class="scanitem" href="#/scan/${s.id}" data-id="${s.id}" title="${s.target}">
            <span class="t">${s.target}</span>
            <span class="m"><span class="status"><i class="dot ${s.status}"></i>${s.status.toLowerCase()}</span>
              <span class="grow"></span><span>${fmt(s.event_count)} ev</span><span>${ago(s.created)}</span></span>
          </a>`
        )
      : html`<div class="empty">${older > 0 && q ? "No match in the scans loaded so far." : "No scan matches."}</div>`,
    older > 0
      ? html`<button class="btn sm ghost scans-more" id="scans-more" type="button">Show older scans <span class="muted">${fmt(older)} more</span></button>`
      : "",
  ]);
  $("#scans-more")?.addEventListener("click", async (e) => {
    e.currentTarget.disabled = true;
    scanLimit += SCAN_PAGE;
    await refreshScans();
  });
  markActive();
}

export async function refreshScans() {
  // Compare with the last good list only, so a reconnect is not news.
  const before = scansLoaded && connOk ? new Map(scans.map((s) => [s.id, s.status])) : null;
  let ok = false;
  try {
    const res = await api("/scans?limit=" + scanLimit, { raw: true });
    scans = await res.json();
    scans.sort((a, b) => new Date(b.created) - new Date(a.created));
    // An older server sends every scan and no count.
    scanTotal = Math.max(Number(res.headers.get("X-Total-Count")) || 0, scans.length);
    ok = true;
    setConn(true);
  } catch (e) {
    setConn(false, e.message);
    if (e.status === 401) {
      scans = [];
      scanTotal = 0;
    }
  }
  renderScans();
  if (before && ok) announceChanges(before);
  scansLoaded = true;
  paintFirstRun();
  return scans;
}

// The scan list is rebuilt on every refresh, so it is not a live region;
// instead the status line says what changed, once.
const STATUS_WORDS = {
  RUNNING: "is running",
  PAUSED: "is paused",
  STOPPING: "is stopping",
  FINISHED: "finished",
  ABORTED: "was stopped",
  FAILED: "failed",
};
function announceChanges(before) {
  const said = [];
  for (const s of scans) {
    const was = before.get(s.id);
    if (was === undefined) said.push(`Scan ${s.target} started`);
    else if (was !== s.status && STATUS_WORDS[s.status]) said.push(`Scan ${s.target} ${STATUS_WORDS[s.status]}`);
  }
  if (said.length) announce(said.slice(0, 3).join(". ") + (said.length > 3 ? `, and ${said.length - 3} more changes` : ""));
}
export const knownScans = () => scans;

// On New scan, a word for someone with no scans yet. Waits for the scan list,
// so it does not flash for people who have scans.
let scansLoaded = false;
function paintFirstRun() {
  const box = $("#first-run");
  if (!box) return;
  mount(
    box,
    scansLoaded && !scans.length
      ? html`<div class="banner first-run"><b>Your first scan?</b> Start with a domain you own. <i>Footprint</i> maps what is exposed; <i>Passive</i> never contacts the target. Results stream in as they are found, and stay on this machine unless you save them to your account.</div>`
      : ""
  );
}

let connOk = null;
function setConn(ok, why = "") {
  if (connOk !== null && connOk !== ok) announce(ok ? "Connected to the server again" : "Lost the connection to the server");
  connOk = ok;
  const c = $("#conn");
  mount(c, html`<i class="dot ${ok ? "up" : "down"}"></i><span>${ok ? "connected" : "offline"}</span>`);
  c.title = ok ? "Connected to the Spiderfootplus server" : why;
}

$("#scan-filter").addEventListener("input", debounce(renderScans, 80));

// On narrow screens the scan list is a panel over the page, opened from the
// menu button: focus goes into it, and Escape closes it and returns focus.
function closeSide(refocus = true) {
  const side = $("#side");
  if (!side.classList.contains("open")) return;
  side.classList.remove("open");
  $("#menu").setAttribute("aria-expanded", "false");
  if (refocus) $("#menu").focus();
}
$("#menu").addEventListener("click", () => {
  const open = $("#side").classList.toggle("open");
  $("#menu").setAttribute("aria-expanded", String(open));
  if (open) $("#scan-filter").focus();
});
$("#side").addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeSide();
});

// The skip link moves focus to the page, without touching the hash router.
$("#skip").addEventListener("click", (e) => {
  e.preventDefault();
  const m = $("#main");
  m.focus();
  m.scrollTop = 0;
});

// Poll faster while something is running. Called again after starting a scan.
let pollTimer;
export function poll() {
  clearTimeout(pollTimer);
  const busy = scans.some((s) => isLive(s.status));
  pollTimer = setTimeout(async () => {
    if (!document.hidden) await refreshScans();
    poll();
  }, busy ? 3000 : 10000);
}

// ---- theme ----------------------------------------------------------------------

const THEMES = ["system", "dark", "light"];
function themePref() {
  try {
    return localStorage.getItem("sfp_theme") || "system";
  } catch {
    return "system";
  }
}
export function applyTheme(pref) {
  try {
    localStorage.setItem("sfp_theme", pref);
  } catch {
    /* storage blocked */
  }
  const light = pref === "light" || (pref === "system" && matchMedia("(prefers-color-scheme: light)").matches);
  document.documentElement.dataset.theme = light ? "light" : "dark";
  $("#theme").textContent = "Theme: " + pref;
  window.dispatchEvent(new CustomEvent("sfp:theme"));
}
$("#theme").addEventListener("click", () => {
  applyTheme(THEMES[(THEMES.indexOf(themePref()) + 1) % THEMES.length]);
});
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
  if (themePref() === "system") applyTheme("system");
});

// A read-only token: a badge in the header, and no New scan button.
function paintCaller() {
  const ro = readOnly();
  $$(".ro-badge").forEach((b) => {
    b.classList.toggle("hidden", !ro);
    b.title = READ_ONLY;
  });
  $(".side .btn.new")?.classList.toggle("hidden", ro);
}
window.addEventListener("sfp:caller", paintCaller);

window.addEventListener("sfp:auth", () => {
  if (!location.hash.startsWith("#/settings")) {
    toast("Sign in with the link spiderfootplus serve printed, or paste its token here.", "error");
    go("#/settings");
  }
});

// ---- new scan ---------------------------------------------------------------------

const MODES = [
  ["footprint", "Footprint", "Map the external surface: subdomains, DNS, web, TLS, ports and exposure checks."],
  ["passive", "Passive", "Only third-party sources. Nothing contacts the target directly."],
  ["investigate", "Investigate", "Threat intelligence, reputation, breach and infostealer exposure."],
  ["all", "Everything", "Every module. Slow, and some modules need API keys."],
  ["custom", "Choose modules", "Pick exactly which modules run."],
];
const draft = { mode: "footprint", picked: null, options: {} };
// An API key is set on the Settings page, never for one scan.
const perScan = (o) => !/api_key|password/.test(o.key);

// The "Options for this scan" block of the new-scan form: pick a module and
// one of its options, give a value. Kept in draft.options, sent with the scan.
async function renderScanOptions() {
  const box = $("#opt-body");
  let mods;
  try {
    mods = (await modules()).filter((m) => (m.options || []).some(perScan));
  } catch (e) {
    mount(box, html`<div class="banner warn">${e.message}</div>`);
    return;
  }
  mount(
    box,
    html`<p class="muted">Change a module's setting for this scan only. The configured value stays as it is for other scans.</p>
      <div class="row opt-row">
        <select class="input" id="opt-mod" aria-label="Module">${mods.map((m) => html`<option value="${m.name}">${m.name}</option>`)}</select>
        <select class="input" id="opt-key" aria-label="Option"></select>
        <input class="input grow" id="opt-val" aria-label="Value" spellcheck="false">
        <button type="button" class="btn" id="opt-add">Set</button>
      </div>
      <div class="muted" id="opt-help"></div>
      <ul class="opt-list" id="opt-list"></ul>`
  );
  const spec = () => {
    const m = mods.find((x) => x.name === $("#opt-mod").value);
    return [m, m?.options.find((o) => o.key === $("#opt-key").value)];
  };
  const showKey = () => {
    const [, o] = spec();
    $("#opt-help").textContent = o ? o.description : "";
    $("#opt-val").placeholder = o?.default ? "default: " + o.default : "";
  };
  const showModule = () => {
    const [m] = spec();
    mount($("#opt-key"), (m?.options || []).filter(perScan).map((o) => html`<option value="${o.key}">${o.key}</option>`));
    showKey();
  };
  const list = () => {
    const rows = Object.entries(draft.options).flatMap(([m, kv]) => Object.entries(kv).map(([k, v]) => [m, k, v]));
    $("#opt-n").textContent = rows.length ? `(${rows.length})` : "";
    mount(
      $("#opt-list"),
      rows.map(
        ([m, k, v]) => html`<li><code>${m}.${k}</code> = <code>${v}</code>
          <button type="button" class="btn sm" data-m="${m}" data-k="${k}" aria-label="Remove ${m}.${k}">Remove</button></li>`
      )
    );
  };
  $("#opt-mod").addEventListener("change", showModule);
  $("#opt-key").addEventListener("change", showKey);
  $("#opt-add").addEventListener("click", () => {
    const [m, o] = spec();
    if (!m || !o) return;
    (draft.options[m.name] ||= {})[o.key] = $("#opt-val").value.trim();
    $("#opt-val").value = "";
    list();
  });
  $("#opt-val").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    $("#opt-add").click();
  });
  $("#opt-list").addEventListener("click", (e) => {
    const b = e.target.closest("[data-m]");
    if (!b) return;
    delete draft.options[b.dataset.m][b.dataset.k];
    if (!Object.keys(draft.options[b.dataset.m]).length) delete draft.options[b.dataset.m];
    list();
  });
  showModule();
  list();
}

async function newScanPage() {
  document.title = "New scan · Spiderfootplus";
  if (readOnly()) {
    mount(
      main,
      html`<div class="page hero">
        <h1>Read-only access</h1>
        <p class="muted">This token is read-only: it can open scans, their findings, events and exports, but not start, change or delete anything. Pick a scan from the list, or ask whoever runs this server for a full-access token.</p>
      </div>`
    );
    return;
  }
  mount(
    main,
    html`<div class="page hero">
      <h1>New scan</h1>
      <p class="muted">Give it a domain, IP, netblock, ASN, email, phone number, name, username or bitcoin address.</p>
      <div id="first-run"></div>
      <form id="new-scan" class="stack" autocomplete="off">
        <div style="margin-top:20px" class="target-row">
          <label class="sr-only" for="target">Target</label>
          <input class="input lg grow" id="target" name="target" placeholder="example.com" required spellcheck="false" aria-describedby="kind-hint">
          <label class="sr-only" for="kind">Read the target as</label>
          <select class="input lg" id="kind" name="kind" title="Read the target as">
            ${KINDS.map(([k, l]) => html`<option value="${k}">${l}</option>`)}
          </select>
        </div>
        <div id="kind-hint" class="kind-hint muted" aria-live="polite"></div>
        <div>
          <div class="muted" style="margin:16px 0 8px">What to run</div>
          <div class="cards" id="modes">${MODES.map(
            ([k, t, d]) => html`<button type="button" class="card" data-mode="${k}" aria-pressed="${draft.mode === k}"><b>${t}</b><span>${d}</span></button>`
          )}</div>
        </div>
        <div id="picker-wrap" class="${draft.mode === "custom" ? "" : "hidden"}"></div>
        <details class="opts" id="opts"><summary>Options for this scan <span id="opt-n"></span></summary><div id="opt-body" class="stack"></div></details>
        <label class="field"><span>Name (optional)</span><input class="input" name="name" placeholder="Quarterly external review"></label>
        <label class="consent"><input type="checkbox" name="consent" required>
          <span>I own this target or have written permission to assess it. Spiderfootplus contacts the systems it finds (DNS, HTTP, TLS, port checks) unless the scan is passive.</span></label>
        <div class="row"><button class="btn primary" type="submit" id="start">Start scan</button><span class="muted" id="start-note"></span></div>
      </form>
    </div>`
  );
  $("#target").focus();
  paintFirstRun();
  const classify = debounce(() => showKind(), 250);
  $("#target").addEventListener("input", classify);
  $("#kind").addEventListener("change", () => showKind());
  $("#kind-hint").addEventListener("click", (e) => {
    const b = e.target.closest("[data-fill]");
    if (!b) return;
    $("#target").value = b.dataset.fill;
    $("#kind").value = b.dataset.kind || "";
    showKind();
    $("#target").focus();
  });
  showKind();

  $$("#modes .card").forEach((b) =>
    b.addEventListener("click", () => {
      draft.mode = b.dataset.mode;
      $$("#modes .card").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      $("#picker-wrap").classList.toggle("hidden", draft.mode !== "custom");
      if (draft.mode === "custom") renderPicker();
    })
  );
  if (draft.mode === "custom") renderPicker();
  $("#opts").addEventListener("toggle", (e) => e.target.open && !$("#opt-mod") && renderScanOptions());
  if (Object.keys(draft.options).length) $("#opts").open = true;

  $("#new-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = { target: targetSpec() };
    if (f.get("name")) body.name = String(f.get("name")).trim();
    if (draft.mode === "custom") {
      body.modules = [...(draft.picked || [])];
      if (!body.modules.length) return toast("Pick at least one module", "error");
    } else body.use_case = draft.mode;
    if (Object.keys(draft.options).length) body.options = draft.options;
    const btn = $("#start");
    btn.disabled = true;
    try {
      const r = await api("/scans", { method: "POST", body });
      draft.options = {};
      await refreshScans();
      poll();
      go("#/scan/" + r.id);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
}

// Kinds the target box can be read as; "" lets the server tell from its shape.
const KINDS = [
  ["", "Auto"],
  ["domain", "Domain"],
  ["ip", "IP address"],
  ["netblock", "Netblock"],
  ["asn", "ASN"],
  ["email", "Email"],
  ["phone", "Phone"],
  ["username", "Username"],
  ["name", "Person's name"],
  ["bitcoin", "Bitcoin"],
];
const KIND_LABEL = Object.fromEntries(
  KINDS.filter(([k]) => k).concat([["ipv6", "IPv6 address"], ["netblockv6", "IPv6 netblock"]])
);
const EXAMPLES = [
  ["example.com", ""],
  ["8.8.8.8", ""],
  ["AS15169", ""],
  ["jane@example.com", ""],
  ["jsmith", "username"],
  ["Jane Doe", "name"],
];

// What the server will scan: the box as typed, or kind:value when a kind is chosen.
function targetSpec() {
  const v = $("#target").value.trim();
  const k = $("#kind").value;
  return k && v ? `${k}:${v}` : v;
}

// Under the target box: examples while it is empty, then how the server reads
// what was typed, or what it probably is and a button that marks it as such.
let kindSeq = 0;
async function showKind() {
  const box = $("#kind-hint");
  if (!box) return;
  const typed = $("#target").value.trim();
  if (!typed) {
    mount(
      box,
      html`Examples: ${EXAMPLES.map(
        ([v, k]) => html`<button type="button" class="link" data-fill="${v}" data-kind="${k}">${k ? `${v} (${k})` : v}</button> `
      )}`
    );
    return;
  }
  const seq = ++kindSeq;
  try {
    const r = await api("/targets/classify?q=" + encodeURIComponent(targetSpec()));
    if (seq !== kindSeq) return;
    mount(box, html`Reads as <b>${KIND_LABEL[r.kind] || r.kind}</b>${r.value !== typed ? html`: <code>${r.value}</code>` : ""}`);
  } catch (e) {
    if (seq !== kindSeq) return;
    const s = e.body?.suggest;
    const chosen = $("#kind").value;
    if (s && !chosen) {
      mount(
        box,
        html`<span class="c-MEDIUM">Not recognised.</span> If it is a ${s.kind === "name" ? "person's name" : "username"}, <button type="button" class="link" data-fill="${typed}" data-kind="${s.kind}">read it as one</button>.`
      );
    } else if (e.status === 422) {
      mount(
        box,
        html`<span class="c-MEDIUM">Not recognised.</span> ${chosen ? `It is not a valid ${(KIND_LABEL[chosen] || chosen).toLowerCase()}.` : "Use a domain, IP, netblock, ASN, email, phone (+country code), username, name or bitcoin address."}`
      );
    } else {
      mount(box, "");
    }
  }
}

async function renderPicker() {
  const wrap = $("#picker-wrap");
  let mods, keys, health;
  try {
    [mods, keys, health] = await Promise.all([
      modules(),
      api("/keys").catch(() => []),
      api("/health").catch(() => null),
    ]);
  } catch (e) {
    mount(wrap, html`<div class="banner warn">${e.message}</div>`);
    return;
  }
  const keyed = new Map(keys.map((k) => [k.module, k.set]));
  const failing = new Map(
    (health?.report?.results || []).filter((x) => HEALTH_FAILED.has(x.status)).map((x) => [x.module, x.detail || x.status])
  );
  if (!draft.picked) draft.picked = new Set(mods.filter((m) => !keyed.has(m.name) || keyed.get(m.name)).filter((m) => !m.flags.includes("invasive")).map((m) => m.name));
  const groups = {};
  mods.forEach((m) => (groups[m.categories[0] || "Other"] ||= []).push(m));
  const draw = (q = "") => {
    const ql = q.toLowerCase();
    mount(
      $("#picker"),
      Object.entries(groups)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([g, ms]) => {
          const shown = ms.filter((m) => !ql || (m.name + " " + m.summary).toLowerCase().includes(ql));
          if (!shown.length) return "";
          const on = shown.filter((m) => draft.picked.has(m.name)).length;
          return html`<div class="grp">
            <div class="grp-h"><b>${g}</b><span class="faint">${on}/${shown.length}</span>
              <button type="button" class="btn sm ghost" data-all="${g}">All</button><button type="button" class="btn sm ghost" data-none="${g}">None</button></div>
            ${shown.map((m) => {
              const needsKey = keyed.has(m.name) && !keyed.get(m.name);
              return html`<label class="mod">
                <input type="checkbox" value="${m.name}" ${raw(draft.picked.has(m.name) ? "checked" : "")}>
                <span><b>${m.name}</b><span class="s"> · ${m.summary}</span></span>
                <span class="flags">${failing.has(m.name) ? html`<a class="tag c-HIGH" href="#/settings/health" title="${failing.get(m.name)}">source failing</a>` : ""}${needsKey ? html`<a class="tag" href="#/settings/keys" title="Add a key in Settings">needs key</a>` : keyed.has(m.name) ? html`<span class="tag">key set</span>` : ""}
                  ${m.flags.filter((f) => ["invasive", "slow", "rawtcp"].includes(f)).map((f) => html`<span class="tag" title="${flagHelp[f]}">${f}</span>`)}</span>
              </label>`;
            })}
          </div>`;
        })
    );
    $("#picker-count").textContent = draft.picked.size + " selected";
  };
  mount(
    wrap,
    html`<div class="row" style="margin-bottom:8px"><input class="input grow" id="mod-q" type="search" placeholder="Search modules" aria-label="Search modules" style="width:auto">
      <span class="muted" id="picker-count"></span></div><div class="picker" id="picker"></div>`
  );
  draw();
  $("#mod-q").addEventListener("input", debounce((e) => draw(e.target.value), 80));
  $("#picker").addEventListener("change", (e) => {
    if (e.target.type !== "checkbox") return;
    e.target.checked ? draft.picked.add(e.target.value) : draft.picked.delete(e.target.value);
    draw($("#mod-q").value);
  });
  $("#picker").addEventListener("click", (e) => {
    const g = e.target.dataset.all || e.target.dataset.none;
    if (!g) return;
    groups[g].forEach((m) => (e.target.dataset.all ? draft.picked.add(m.name) : draft.picked.delete(m.name)));
    draw($("#mod-q").value);
  });
}
const flagHelp = {
  invasive: "Actively probes the target (port scan, vulnerability templates)",
  slow: "Takes a while: many requests or rate-limited sources",
  rawtcp: "Opens raw TCP connections, which bypass --proxy and --tor",
};

// ---- settings -----------------------------------------------------------------------

async function settingsPage(section) {
  document.title = "Settings · Spiderfootplus";
  const ro = readOnly();
  mount(
    main,
    html`<div class="page settings">
      <h1 style="margin-bottom:20px">Settings</h1>
      <section id="sec-token" tabindex="-1">
        <h2>Server token</h2>
        <p>Open the <b>sign in</b> link <code>spiderfootplus serve</code> prints and this is filled in for you. Or paste the token it shows (or <code>SPIDERFOOTPLUS_API_TOKEN</code>). The server keeps the same token across restarts; it is kept in this browser only.</p>
        <form class="row" id="tok">
          <input class="input grow" style="width:auto;max-width:420px" type="password" name="t" value="${token()}" placeholder="Paste the API token" aria-label="API token" autocomplete="off" spellcheck="false">
          <button class="btn primary">Save and test</button><span id="tok-state" class="muted"></span>
        </form>
      </section>
      <section id="sec-server" tabindex="-1">
        <h2>Server</h2>
        <p>What this server runs with. Change it with the options of <code>spiderfootplus serve</code> or the config file.</p>
        <div class="panel" id="server"><div class="empty">Loading…</div></div>
      </section>
      <section id="sec-tokens" tabindex="-1">
        <h2>Access tokens</h2>
        <p>Named tokens for people and tools that should not hold the server's own token. Each can be revoked on its own, and a read-only one cannot start, change or delete anything.</p>
        <div id="tokens"></div>
      </section>
      <section id="sec-keys" tabindex="-1">
        <h2>API keys</h2>
        <p>Keys for the data sources that need one. They are encrypted in the same key store as <code>spiderfootplus keys set</code>, used by every scan started after you save, and never sent back to the browser: you only see the last four characters.</p>
        <div class="panel" id="keys"><div class="empty">Loading…</div></div>
      </section>
      <section id="sec-health" tabindex="-1">
        <h2>Data source health</h2>
        <p>Checks that each module's outside data source still answers, by running every module once on a known-good input (the same check as <code>spiderfootplus health</code>). It takes a minute or two. Failing sources are flagged when you pick modules for a scan.</p>
        <div class="row"><button class="btn" id="health-run" type="button" ${raw(ro ? "disabled" : "")} title="${ro ? READ_ONLY : ""}">Check now</button>${ro ? roNote("cannot start a check") : ""}<span class="muted" id="health-state"></span></div>
        <div class="panel" id="health" style="margin-top:12px"></div>
      </section>
      <section>
        <h2>Appearance</h2>
        <div class="seg" id="theme-seg">${THEMES.map((t) => html`<button type="button" data-t="${t}" aria-pressed="${themePref() === t}">${t}</button>`)}</div>
      </section>
    </div>`
  );
  $("#tok").addEventListener("submit", async (e) => {
    e.preventDefault();
    setToken(new FormData(e.target).get("t") || "");
    forget("modules");
    let said;
    try {
      const v = await api("/version");
      await loadServer();
      said = `Connected to ${v.name} ${v.version}${CALLER_WORDS[caller()] ? ` with ${CALLER_WORDS[caller()]}` : ""}`;
      refreshScans();
      // What the page offers depends on the token: draw it again.
      await settingsPage();
      $("#tok button")?.focus();
    } catch (err) {
      said = err.message;
    }
    $("#tok-state").textContent = said;
    announce(said);
  });
  $("#theme-seg").addEventListener("click", (e) => {
    const t = e.target.dataset.t;
    if (!t) return;
    applyTheme(t);
    $$("#theme-seg button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.t === t)));
  });
  const loaded = Promise.allSettled([loadServerPanel(), loadTokens(), loadKeys(), loadHealth()]);
  // #/settings/<section> jumps to a section once the panels above it are
  // drawn, so it does not land short of it.
  if (section) {
    loaded.then(() => {
      const sec = $("#sec-" + section);
      if (!sec || parseHash().parts[1] !== section) return;
      sec.scrollIntoView({ block: "start" });
      sec.focus({ preventScroll: true });
    });
  }
  $("#health-run").addEventListener("click", async () => {
    try {
      await api("/health", { method: "POST" });
      loadHealth();
    } catch (e) {
      toast(e.message, "error");
    }
  });
}

const HEALTH_FAILED = new Set(["empty", "error", "timeout"]);
const HEALTH_RANK = { error: 0, timeout: 1, empty: 2, degraded: 3, skipped: 4, ok: 5 };
let healthTimer;

async function loadHealth() {
  clearTimeout(healthTimer);
  const box = $("#health");
  if (!box) return;
  let h;
  try {
    h = await api("/health");
  } catch (e) {
    mount(box, html`<div class="empty">${e.message}</div>`);
    return;
  }
  const btn = $("#health-run");
  btn.disabled = h.running || readOnly();
  const r = h.report;
  // checked_at is kept across restarts (and set by `spiderfootplus health`).
  const at = h.checked_at || r?.checked_at;
  const state = $("#health-state");
  state.title = when(at);
  state.textContent = h.running
    ? `Checking… this takes a minute or two${at ? ` (last checked ${ago(at)})` : ""}`
    : r
      ? `Last checked ${ago(at)}: ${r.results.filter((x) => HEALTH_FAILED.has(x.status)).length} failing of ${r.results.length}`
      : "Never checked";
  if (r) {
    const rows = [...r.results].sort((a, b) => (HEALTH_RANK[a.status] ?? 9) - (HEALTH_RANK[b.status] ?? 9) || a.module.localeCompare(b.module));
    mount(
      box,
      html`<table><thead><tr><th>Status</th><th>Module</th><th class="num">Events</th><th class="num">Time</th><th>Detail</th></tr></thead><tbody>
        ${rows.map(
          (x) => html`<tr><td><span class="status"><i class="dot ${HEALTH_FAILED.has(x.status) ? "down" : x.status === "ok" ? "up" : ""}"></i>${x.status}</span></td>
            <td><b>${x.module}</b></td><td class="num">${x.events}</td><td class="num">${(x.millis / 1000).toFixed(1)}s</td>
            <td class="data faint">${x.detail || ""}</td></tr>`
        )}</tbody></table>`
    );
  } else {
    mount(box, html`<div class="empty">No check yet. Run one to see which sources answer.</div>`);
  }
  if (h.running) healthTimer = setTimeout(loadHealth, 4000);
}

async function loadKeys() {
  const box = $("#keys");
  if (!box) return;
  let rows;
  try {
    rows = await api("/keys");
  } catch (e) {
    mount(box, html`<div class="empty">${e.message}</div>`);
    return;
  }
  rows.sort((a, b) => a.module.localeCompare(b.module));
  const ro = readOnly();
  mount(
    box,
    html`${ro ? html`<div class="ph">${roNote("keys cannot be set or removed")}</div>` : ""}
      <table><thead><tr><th>Module</th><th>Source</th><th>Key</th><th></th></tr></thead><tbody>
      ${rows.map(
        (k) => html`<tr class="keyrow">
          <td><b>${k.module}</b><div class="faint">${k.source || k.summary}</div></td>
          <td>${k.set ? (k.from === "store" ? "key store" : "config file / env") : html`<span class="faint">not set</span>`}</td>
          <td>${k.set ? html`<span class="status"><i class="dot up"></i>${k.hint || "set"}</span>` : ""}</td>
          <td class="num">${ro ? "" : html`<form class="keyform" data-m="${k.module}">
            <input class="input" type="password" name="key" placeholder="${k.set ? "Replace key" : "Paste key"}" autocomplete="off" spellcheck="false" aria-label="API key for ${k.module}" style="width:200px">
            <button class="btn sm">Save</button>
            ${k.from === "store" ? html`<button class="btn sm danger" type="button" data-rm="${k.module}">Remove</button>` : ""}
          </form>`}</td></tr>`
      )}</tbody></table>`
  );
  $$(".keyform", box).forEach((f) =>
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      const key = new FormData(f).get("key");
      if (!key) return;
      try {
        await api("/keys/" + encodeURIComponent(f.dataset.m), { method: "PUT", body: { key } });
        toast("Key saved for " + f.dataset.m);
        loadKeys();
      } catch (err) {
        toast(err.message, "error");
      }
    })
  );
  $$("[data-rm]", box).forEach((b) =>
    b.addEventListener("click", async () => {
      const m = b.dataset.rm;
      const ok = await confirmDialog(`Remove the ${m} key?`, `Scans skip ${m} until you add a key again. The key itself cannot be shown again.`, "Remove");
      if (!ok) return;
      try {
        await api("/keys/" + encodeURIComponent(m), { method: "DELETE" });
        toast("Key removed for " + b.dataset.rm);
        loadKeys();
      } catch (err) {
        toast(err.message, "error");
      }
    })
  );
}

// ---- boot ---------------------------------------------------------------------------

// `spiderfootplus serve` prints a sign-in link, …/#token=<token>. The fragment
// never reaches the server; keep the token and take it out of the address bar
// (and so out of history and bookmarks).
{
  const m = location.hash.match(/^#token=([^&]+)/);
  if (m) {
    setToken(decodeURIComponent(m[1]));
    history.replaceState(null, "", location.pathname + location.search + "#/");
  }
}
applyTheme(themePref());
api("/version")
  .then((v) => ($("#version").textContent = "v" + v.version))
  .catch(() => {});
refreshScans().then(poll);
// Who the token belongs to decides which actions pages offer, so learn that
// before drawing the first page.
loadServer().then(route);
