// One scan: header with controls, and the Overview, Findings, Events, Graph,
// Changes and Log tabs.
import {
  $, $$, html, raw, mount, api, download, toast, copy, confirmDialog, debounce, showModal, perFrame,
  fmt, ago, duration, typeLabel, isLive, rules, eventTypes, sevRank, SEVERITIES, token, readOnly, roNote,
} from "./lib.js";
import { go, refreshScans, knownScans, poll } from "./app.js";
import { drawGraph, stopGraph, updateGraph } from "./graph.js";

const PAGE = 5000; // events per API request
const CAP = 50000; // most events the browser holds for one scan
const TABS = [
  ["overview", "Overview"],
  ["findings", "Findings"],
  ["events", "Events"],
  ["graph", "Graph"],
  ["changes", "Changes"],
  ["log", "Log"],
];

let S = null; // the open scan's state

export function leaveScan() {
  if (!S) return;
  S.closed = true;
  S.es?.close();
  S.es = null;
  clearTimeout(S.timer);
  clearTimeout(S.esRetry);
  stopGraph();
  closeDrawer({ restoreFocus: false });
  S = null;
}

export async function scanPage(main, id, tab, extra) {
  if (S && S.id !== id) leaveScan();
  closeDrawer({ restoreFocus: false });
  const same = S && S.id === id;
  const prev = same ? S : null;
  tab = TABS.some(([k]) => k === tab) ? tab : "overview";
  // Back or Forward between two filter states of the open view: apply them
  // in place, so the page is not rebuilt and focus stays where it was.
  if (prev && prev.tab === tab && prev.onParams && !prev.closed && $("#tab")) {
    prev.params = new URLSearchParams(extra || "");
    prev.onParams();
    return;
  }
  S = prev || { id, events: null, byId: new Map(), feed: [], liveQ: [], closed: false };
  S.flushLive ||= perFrame(flushLive);
  S.closed = false;
  S.main = main;
  S.tab = tab;
  S.params = new URLSearchParams(extra || "");
  if (!same) mount(main, html`<div class="page"><div class="empty">Loading scan…</div></div>`);
  try {
    await loadCore();
  } catch (e) {
    if (S?.id !== id) return;
    mount(main, html`<div class="page"><div class="empty"><b>Could not open this scan</b>${e.message}</div></div>`);
    return;
  }
  if (S?.id !== id) return;
  renderFrame();
  await renderTab();
  if (isLive(S.scan.status)) startLive();
}

async function loadCore() {
  const id = S.id;
  const [scan, summary, corr, grade] = await Promise.all([
    api("/scans/" + id),
    api("/scans/" + id + "/summary"),
    api("/scans/" + id + "/correlations"),
    api("/scans/" + id + "/grade"),
  ]);
  if (S?.id !== id) return;
  Object.assign(S, { scan, summary, corr, grade });
}

// The scan's events, fetched once (in pages of PAGE, up to CAP) and then kept
// up to date from the live stream. Concurrent callers share one fetch; a
// "#load-n" element, if the view shows one, counts the pages in.
function loadEvents(force = false) {
  if (S.events && !force) return Promise.resolve(S.events);
  if (S.loadingEvents && !force) return S.loadingEvents;
  const me = S;
  const id = S.id;
  me.early = []; // stream events that arrive while the pages load
  const p = (async () => {
    const all = [];
    for (let offset = 0; offset < CAP; offset += PAGE) {
      const page = await api(`/scans/${id}/events?limit=${PAGE}&offset=${offset}`);
      all.push(...page);
      const n = $("#load-n");
      if (n) n.textContent = fmt(all.length);
      if (page.length < PAGE) break;
    }
    if (S !== me) return [];
    me.events = all;
    me.byId = new Map(all.map((e) => [e.id, e]));
    me.children = new Map();
    for (const e of all) addChild(e);
    const early = me.early;
    me.early = null;
    addEvents(early);
    return all;
  })();
  me.loadingEvents = p;
  p.finally(() => {
    if (me.loadingEvents === p) me.loadingEvents = null;
  }).catch(() => {});
  return p;
}

function addChild(e) {
  if (!e.source_id) return;
  if (!S.children.has(e.source_id)) S.children.set(e.source_id, []);
  S.children.get(e.source_id).push(e);
}

/** Merge events into the loaded list; returns the ones that were new. */
function addEvents(list) {
  const added = [];
  for (const e of list) {
    if (S.events.length >= CAP) break;
    if (S.byId.has(e.id)) continue;
    S.events.push(e);
    S.byId.set(e.id, e);
    addChild(e);
    added.push(e);
  }
  return added;
}

/** Hand newly merged events to the open view. */
function deliver(added) {
  if (!added.length) return;
  S.onLive?.(added);
  // The graph's first events: it showed "No events", so draw it now.
  if (S.tab === "graph" && !updateGraph(added) && S.events.length === added.length) renderTab();
}

// ---- live batching ----
// Stream events are queued and handled once per animation frame, not one by
// one: the live feed is painted once, and the open view gets the new events
// as one batch (the events view and the graph throttle further). No frame
// runs while the browser tab is hidden, so a hidden tab only queues.
function queueLive(e) {
  S.liveQ.push(e);
  S.flushLive();
}

function flushLive() {
  if (!S || S.closed || !S.liveQ.length) return;
  const batch = S.liveQ;
  S.liveQ = [];
  for (const e of batch) S.feed.unshift(e);
  if (S.feed.length > 200) S.feed.length = 200;
  if (S.tab === "overview") paintFeed();
  if (S.events) {
    deliver(addEvents(batch));
  } else if (S.early) {
    // Pages are loading; merged (without duplicates) when they are in.
    S.early.push(...batch);
  }
}

const link = (tab, params) => {
  const q = params ? String(new URLSearchParams(params)) : "";
  return `#/scan/${S.id}/${tab}${q ? "?" + q : ""}`;
};

// A view's filters live in the address (#/scan/<id>/events?type=DNS_TEXT&q=spf),
// so the view can be bookmarked or shared and Back undoes a filter. A click,
// or the first letter of a new search, adds a history entry; further typing
// replaces it. Empty values are left out, true is written as 1.
function setParams(values, { push = false } = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(values)) {
    if (v === "" || v == null || v === false) continue;
    p.set(k, v === true ? "1" : String(v));
  }
  S.params = p;
  const hash = link(S.tab, p);
  if (location.hash === hash) return;
  history[push ? "pushState" : "replaceState"](null, "", hash);
}

// ---- frame ----------------------------------------------------------------------

function renderFrame() {
  const s = S.scan;
  const live = s.status === "RUNNING";
  const paused = s.status === "PAUSED";
  // Delete and Save to account only work once the scan has ended.
  const done = !isLive(s.status);
  // A read-only token sees the scan and its exports, and no controls.
  const rw = !readOnly();
  const counts = { findings: S.corr.length, events: s.event_count };
  document.title = s.target + " · Spiderfootplus";
  mount(
    S.main,
    html`<div class="page wide">
      <div class="page-head">
        <div class="title">
          <h1>${s.target}</h1>
          <div class="sub">
            <span class="status"><i class="dot ${s.status}"></i>${s.status.toLowerCase()}</span>
            ${s.name && s.name !== s.target ? html`<span>${s.name}</span>` : ""}
            <span>${s.target_kind}</span>
            <span>started ${ago(s.started || s.created)}</span>
            ${s.started ? html`<span>${duration(s.started, s.ended)}</span>` : ""}
            <span id="hdr-count">${fmt(s.event_count)} events</span>
            <span>${s.modules.length} modules</span>
          </div>
        </div>
        <div class="row">
          ${rw ? "" : roNote("view and export only")}
          ${rw && live ? html`<button class="btn" data-act="pause">Pause</button>` : ""}
          ${rw && paused ? html`<button class="btn" data-act="resume">Resume</button>` : ""}
          ${rw && (live || paused) ? html`<button class="btn danger" data-act="stop">Stop</button>` : ""}
          ${rw && done ? html`<button class="btn" data-act="again" title="Start a new scan of ${s.target} with the same modules">Scan again</button>` : ""}
          <button class="btn" data-cli title="${cliCommand(s)}">Copy CLI command</button>
          ${rw && done ? html`<button class="btn" data-push title="Upload this scan to your account on spiderfootplus.com">Save to account</button>` : ""}
          <button class="btn" data-export="json">JSON</button>
          <button class="btn" data-export="csv">CSV</button>
          <button class="btn" data-export="gexf">GEXF</button>
          <button class="btn" data-export="xlsx" title="An Excel workbook: summary, findings and events">Excel</button>
          ${rw && done ? html`<button class="btn danger" data-act="delete">Delete</button>` : ""}
        </div>
      </div>
      ${done ? "" : html`<div class="progress" aria-hidden="true"><i></i></div>`}
      <nav class="tabs" aria-label="Scan views">${TABS.map(
        ([k, l]) => html`<a href="#/scan/${S.id}/${k}" class="${S.tab === k ? "on" : ""}" aria-current="${S.tab === k ? "page" : "false"}">${l}${counts[k] != null ? html`<span class="n" data-count="${k}">${fmt(counts[k])}</span>` : ""}</a>`
      )}</nav>
      <div id="tab"></div>
    </div>`
  );
  $$("[data-act]", S.main).forEach((b) => b.addEventListener("click", () => act(b.dataset.act, b)));
  $("[data-cli]", S.main).addEventListener("click", () => copy(cliCommand(S.scan), "CLI command copied"));
  $("[data-push]", S.main)?.addEventListener("click", async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try {
      const r = await api(`/scans/${S.id}/push`, { method: "POST" });
      toast(r.replaced ? "Updated in your account" : "Saved to your account");
      window.open(r.url, "_blank", "noopener");
    } catch (err) {
      toast(err.status === 412 ? "Connect this server first: run spiderfootplus cloud login" : err.message, "error");
    } finally {
      b.disabled = false;
    }
  });
  $$("[data-export]", S.main).forEach((b) =>
    b.addEventListener("click", () => {
      const f = b.dataset.export;
      download(`/scans/${S.id}/export?format=${f}`, `spiderfootplus-${S.scan.target}-${S.id.slice(0, 8)}.${f}`).catch((e) =>
        toast(e.message, "error")
      );
    })
  );
}

// The target as the CLI and POST /scans read it. Usernames and people's names
// are stored bare with their kind ("jsmith", kind username) and so need the
// kind:value form; rows from older versions may still hold "quoted" values.
export function targetSpec(scan) {
  let t = String(scan.target || "").trim();
  if (t.length > 1 && t.startsWith('"') && t.endsWith('"')) t = t.slice(1, -1).trim();
  const kind = String(scan.target_kind || "").toLowerCase().replace(/[-_ ]/g, "");
  const prefix = { username: "username", user: "username", humanname: "name", name: "name", person: "name" }[kind];
  if (prefix && !/^(username|user|name|humanname|human_name|person):/i.test(t)) return `${prefix}:${t}`;
  return t;
}

// POSIX single quotes: everything inside is literal; a ' becomes '\''.
const shellQuote = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";

/** The command that runs this scan again from a terminal. */
export function cliCommand(scan) {
  const mods = scan.modules || [];
  return `spiderfootplus scan ${shellQuote(targetSpec(scan))}${mods.length ? " -m " + mods.join(",") : ""}`;
}

async function act(a, btn) {
  const id = S.id;
  if (a === "again") {
    btn.disabled = true;
    try {
      const r = await api("/scans", { method: "POST", body: { target: targetSpec(S.scan), modules: S.scan.modules } });
      toast("Scan started");
      await refreshScans();
      poll();
      go("#/scan/" + r.id);
    } catch (e) {
      toast(e.message, "error");
      btn.disabled = false;
    }
    return;
  }
  if (a === "delete") {
    const ok = await confirmDialog("Delete this scan?", `Every event, finding and log line for ${S.scan.target} is removed. This cannot be undone.`, "Delete");
    if (!ok) return;
    try {
      await api("/scans/" + id, { method: "DELETE" });
      toast("Scan deleted");
      await refreshScans();
      go("#/");
    } catch (e) {
      toast(e.message, "error");
    }
    return;
  }
  if (a === "stop" && !(await confirmDialog("Stop this scan?", "Modules finish what they are doing and the scan ends. What was found so far is kept.", "Stop"))) return;
  try {
    await api(`/scans/${id}/${a}`, { method: "POST" });
    setTimeout(() => S?.id === id && reload(), 500);
  } catch (e) {
    toast(e.message, "error");
  }
}

async function reload() {
  if (!S) return;
  const was = S.scan?.status;
  await loadCore();
  if (!S) return;
  if (S.scan.status !== was) {
    if (!isLive(S.scan.status)) {
      S.es?.close();
      S.es = null;
      clearTimeout(S.esRetry);
      await loadEvents(true);
      refreshScans();
    }
    renderFrame();
    await renderTab();
  } else {
    const c = $("#hdr-count");
    if (c) c.textContent = fmt(S.scan.event_count) + " events";
    const tc = $("[data-count=events]");
    if (tc) tc.textContent = fmt(S.scan.event_count);
    if (S.tab === "overview") renderOverview(true);
  }
}

// ---- live updates ---------------------------------------------------------------------

function startLive() {
  if (!isLive(S.scan.status)) return;
  if (!S.ticking) {
    S.ticking = true;
    const tick = async () => {
      if (!S || S.closed) return;
      try {
        await reload();
      } catch {
        /* transient: try again next tick */
      }
      if (S && !S.closed && isLive(S.scan.status)) S.timer = setTimeout(tick, 3000);
      else if (S) S.ticking = false;
    };
    S.timer = setTimeout(tick, 3000);
  }
  openStream();
}

// The event stream feeds the Overview's live panel. When it drops while the
// scan is still live, reconnect with a growing delay (1 s, 2 s, 4 s … 15 s);
// the panel says "reconnecting" meanwhile rather than "streaming".
function openStream() {
  if (!S || S.closed || S.es || !isLive(S.scan.status)) return;
  clearTimeout(S.esRetry);
  const t = token();
  const es = new EventSource(`/api/scans/${S.id}/stream${t ? "?token=" + encodeURIComponent(t) : ""}`);
  S.es = es;
  es.onopen = () => {
    if (S?.es !== es) return;
    S.esFails = 0;
    setStreamState("streaming");
  };
  es.addEventListener("event", (m) => {
    if (S?.es !== es) return;
    let e;
    try {
      e = JSON.parse(m.data);
    } catch {
      return; /* ignore a malformed frame */
    }
    queueLive(e);
  });
  // The server says the feed fell behind and dropped events: re-read them.
  es.addEventListener("resync", () => {
    reload().catch(() => {
      /* the 3-second refresh will catch up */
    });
    resyncEvents().catch(() => {
      /* the full re-read when the scan ends fills any gap */
    });
  });
  es.onerror = () => {
    es.close();
    if (!S || S.es !== es) return;
    S.es = null;
    if (S.closed || !isLive(S.scan.status)) return;
    S.esFails = (S.esFails || 0) + 1;
    setStreamState("reconnecting");
    S.esRetry = setTimeout(openStream, Math.min(15000, 1000 * 2 ** (S.esFails - 1)));
  };
}

// After dropped stream events, re-read the newest stored events and merge
// them (duplicates are skipped). Dropped events are recent, so starting a
// little before the end of what is loaded finds them.
async function resyncEvents() {
  if (!S?.events || S.resyncing) return;
  const me = S;
  me.resyncing = true;
  try {
    for (let offset = Math.max(0, me.events.length - 2000); offset < CAP; offset += PAGE) {
      const page = await api(`/scans/${me.id}/events?limit=${PAGE}&offset=${offset}`);
      if (S !== me || me.closed) return;
      deliver(addEvents(page));
      if (page.length < PAGE) break;
    }
  } finally {
    me.resyncing = false;
  }
}

function setStreamState(state) {
  if (!S) return;
  S.streamState = state;
  const el = $("#stream-state");
  if (el) el.textContent = streamLabel();
}

const streamLabel = () =>
  !isLive(S.scan.status) ? "stream ended" : S.streamState === "streaming" ? "streaming" : S.streamState === "reconnecting" ? "reconnecting…" : "connecting…";

// ---- tabs ------------------------------------------------------------------------------

async function renderTab() {
  const box = $("#tab");
  if (!box) return;
  stopGraph();
  S.onParams = null;
  S.onLive = null;
  try {
    switch (S.tab) {
      case "findings":
        return await renderFindings(box);
      case "events":
        return await renderEvents(box);
      case "graph":
        return await renderGraph(box);
      case "changes":
        return await renderChanges(box);
      case "log":
        return await renderLog(box);
      default:
        return await renderOverview();
    }
  } catch (e) {
    mount(box, html`<div class="empty"><b>Could not load this view</b>${e.message}</div>`);
  }
}

// ---- overview ------------------------------------------------------------------------------

const GRADE_WORD = { A: "strong", B: "good", C: "fair", D: "weak", F: "poor" };
const KPIS = [
  ["Hostnames", ["INTERNET_NAME", "DOMAIN_NAME"]],
  ["IP addresses", ["IP_ADDRESS", "IPV6_ADDRESS"]],
  ["Open ports", ["TCP_PORT_OPEN"]],
  ["Software", ["SOFTWARE_USED"]],
  ["URLs", ["LINKED_URL_INTERNAL"]],
  ["Emails", ["EMAILADDR"]],
];

async function renderOverview(soft = false) {
  const box = $("#tab");
  if (!box) return;
  const g = S.grade;
  const count = (types) => S.summary.filter((r) => types.includes(r.type)).reduce((a, r) => a + r.count, 0);
  const total = SEVERITIES.reduce((a, k) => a + (g.by_risk[k] || 0), 0);
  const top = [...S.corr].sort((a, b) => sevRank(a.risk) - sevRank(b.risk)).slice(0, 6);
  const types = [...S.summary].filter((r) => r.type !== "ROOT").sort((a, b) => b.count - a.count).slice(0, 14);
  const max = types[0]?.count || 1;
  const live = isLive(S.scan.status);
  mount(
    box,
    html`<div class="grid-ov">
        <div class="panel grade">
          <span class="muted">Posture</span>
          <span class="letter">${g.grade}</span>
          <span class="score">${g.score} / 100 · ${GRADE_WORD[g.grade] || ""}</span>
          <div class="meter"><i style="width:${g.score}%"></i></div>
          ${live ? html`<span class="faint" style="margin-top:8px">Provisional until the scan finishes.</span>` : ""}
        </div>
        <div class="stack">
          <div class="kpis">${KPIS.map(
            ([k, t]) => html`<a class="kpi" href="${link("events", { type: t[0] })}"><div class="n">${fmt(count(t))}</div><div class="k">${k}</div></a>`
          )}</div>
          <div class="panel"><div class="pb">
            <div class="row"><b>${fmt(g.findings)} findings</b><span class="grow"></span><a class="btn sm" href="${link("findings")}">View all</a></div>
            <div class="sevbar">${SEVERITIES.map((k) => (g.by_risk[k] ? html`<i class="${k}" style="width:${(100 * g.by_risk[k]) / Math.max(1, total)}%" title="${k}: ${g.by_risk[k]}"></i>` : ""))}</div>
            <div class="legend">${SEVERITIES.map((k) => html`<span><b class="c-${k}">${g.by_risk[k] || 0}</b> ${k.toLowerCase()}</span>`)}</div>
          </div></div>
        </div>
      </div>
      <div class="cols-2">
        <div class="panel"><div class="ph"><h2>Top findings</h2></div>
          ${top.length
            ? html`<div>${top.map(
                (f) => html`<a class="fr-link" href="${link("findings", { open: f.id })}" style="display:grid;grid-template-columns:84px 1fr;gap:12px;padding:8px 14px;border-bottom:1px solid var(--line);text-decoration:none">
                  <span><span class="sev ${f.risk}">${f.risk}</span></span><span class="mono-break">${f.title}</span></a>`
              )}</div>`
            : html`<div class="empty">${live ? "Findings appear when the scan finishes." : "No findings. Nothing the correlation rules flag."}</div>`}
        </div>
        <div class="panel"><div class="ph"><h2>What was found</h2><span class="grow"></span><span class="faint">${S.summary.length} types</span></div>
          <div class="pb bars">${types.length
            ? types.map(
                (r) => html`<a href="${link("events", { type: r.type })}"><span><span class="lbl">${typeLabel(r.type)}</span><div class="track"><i style="width:${(100 * r.count) / max}%"></i></div></span><span class="num">${fmt(r.count)}</span></a>`
              )
            : html`<div class="empty">Nothing yet.</div>`}</div>
        </div>
      </div>
      ${live || S.feed.length
        ? html`<div class="panel" style="margin-top:12px"><div class="ph"><h2>Live</h2><span class="grow"></span><span class="faint" id="stream-state">${streamLabel()}</span></div><div class="feed" id="feed"></div></div>`
        : ""}`
  );
  paintFeed();
}

function paintFeed() {
  const f = $("#feed");
  if (!f) return;
  mount(
    f,
    S.feed.length
      ? S.feed.slice(0, 120).map((e) => html`<div class="fr"><span class="ty">${typeLabel(e.event_type)}</span><span class="mono-break">${String(e.data).slice(0, 200)}</span><span class="mo">${e.module}</span></div>`)
      : html`<div class="empty">Waiting for events…</div>`
  );
}

// ---- findings ------------------------------------------------------------------------------

async function renderFindings(box) {
  const [rmap] = await Promise.all([rules(), loadEvents()]);
  const counts = {};
  S.corr.forEach((c) => (counts[c.risk] = (counts[c.risk] || 0) + 1));
  const want = new Set();
  const readParams = () => {
    const sev = (S.params.get("sev") || "").split(",").map((x) => x.toUpperCase()).filter((x) => SEVERITIES.includes(x));
    want.clear();
    (sev.length ? sev : SEVERITIES).forEach((k) => want.add(k));
  };
  readParams();
  const openId = S.params.get("open");
  mount(
    box,
    html`<div class="row" style="margin-bottom:12px">
        <div class="chips" id="sevs" role="group" aria-label="Severity">${SEVERITIES.map(
          (k) => html`<button class="chip" data-sev="${k}" aria-pressed="${want.size < SEVERITIES.length && want.has(k)}"><span class="c-${k}" aria-hidden="true">■</span>${k.toLowerCase()}<span class="n">${counts[k] || 0}</span></button>`
        )}</div>
        <span class="grow"></span>
        <input class="input" id="fq" type="search" placeholder="Search findings" aria-label="Search findings" style="width:260px" value="${S.params.get("q") || ""}">
      </div>
      <div id="flist"></div>`
  );
  const paintChips = () =>
    $$("#sevs .chip").forEach((c) => c.setAttribute("aria-pressed", String(want.size < SEVERITIES.length && want.has(c.dataset.sev))));
  const sync = (push) =>
    setParams({ sev: want.size < SEVERITIES.length ? SEVERITIES.filter((k) => want.has(k)).join(",") : "", q: $("#fq").value.trim() }, { push });
  const draw = () => {
    const q = $("#fq").value.toLowerCase();
    const list = S.corr
      .filter((c) => want.has(c.risk) && (!q || (c.title + " " + c.rule_name + " " + c.rule_id).toLowerCase().includes(q)))
      .sort((a, b) => sevRank(a.risk) - sevRank(b.risk) || a.title.localeCompare(b.title));
    if (!S.corr.length) {
      mount($("#flist"), html`<div class="empty"><b>No findings</b>${isLive(S.scan.status) ? "Correlation rules run when the scan finishes." : "None of the correlation rules matched this scan."}</div>`);
      return;
    }
    let last = null;
    mount(
      $("#flist"),
      list.length
        ? list.map((c) => {
            const head = c.risk !== last ? html`<div class="sevgroup"><span class="sev ${c.risk}">${c.risk}</span><span class="faint">${list.filter((x) => x.risk === c.risk).length}</span></div>` : "";
            last = c.risk;
            const rule = rmap.get(c.rule_id);
            const ev = c.event_ids.map((i) => S.byId.get(i)).filter(Boolean);
            return html`${head}<details class="finding ${c.risk}" data-id="${c.id}" ${raw(c.id === openId ? "open" : "")}>
              <summary><span><span class="sev ${c.risk}">${c.risk}</span></span><span class="ft">${c.title}</span><span class="fm">${c.event_ids.length} event${c.event_ids.length === 1 ? "" : "s"}</span></summary>
              <div class="fb">
                <p><b>${c.rule_name}</b>${rule?.description ? html` · ${rule.description}` : ""}</p>
                ${ev.length
                  ? html`<div class="ev-list">${ev.slice(0, 50).map(
                      (e) => html`<div><span class="ty">${typeLabel(e.event_type)}</span><span><a href="#" data-ev="${e.id}" class="mono-break">${String(e.data).slice(0, 300)}</a></span></div>`
                    )}</div>${ev.length > 50 ? html`<p class="faint">and ${ev.length - 50} more</p>` : ""}`
                  : html`<p class="faint">The evidence events are not loaded.</p>`}
                <div class="row" style="margin-top:10px">
                  ${ev[0] ? html`<a class="btn sm" href="${link("graph", { focus: ev[0].id })}">Show in graph</a>` : ""}
                  <span class="faint">rule ${c.rule_id}</span>
                </div>
              </div>
            </details>`;
          })
        : html`<div class="empty">No finding matches these filters.</div>`
    );
  };
  draw();
  $("#sevs").addEventListener("click", (e) => {
    const b = e.target.closest("[data-sev]");
    if (!b) return;
    const k = b.dataset.sev;
    // A click on one severity while all are on shows only that one.
    if (want.size === SEVERITIES.length) {
      want.clear();
      want.add(k);
    } else if (want.has(k)) {
      want.delete(k);
      if (!want.size) SEVERITIES.forEach((x) => want.add(x));
    } else want.add(k);
    paintChips();
    sync(true);
    draw();
  });
  $("#fq").addEventListener(
    "input",
    debounce(() => {
      sync(!S.params.get("q") && !!$("#fq").value.trim());
      draw();
    }, 100)
  );
  S.onParams = () => {
    readParams();
    paintChips();
    $("#fq").value = S.params.get("q") || "";
    draw();
  };
  $("#flist").addEventListener("click", (e) => {
    const a = e.target.closest("[data-ev]");
    if (!a) return;
    e.preventDefault();
    openEvent(a.dataset.ev);
  });
  if (openId) document.querySelector(`[data-id="${CSS.escape(openId)}"]`)?.scrollIntoView({ block: "center" });
}

// ---- events -------------------------------------------------------------------------------

// Lower-cased "data type module" per event, built once, for the search box.
const HAY = new WeakMap();
const hay = (e) => {
  let h = HAY.get(e);
  if (h === undefined) {
    h = (e.data + " " + e.event_type + " " + e.module).toLowerCase();
    HAY.set(e, h);
  }
  return h;
};

// The events view pages the list (100 rows a page), so the DOM holds one page
// however large the scan is. During a live scan new events arrive in batches
// (see flushLive); the counts and facets are redrawn at most twice a second,
// and the rows only when the page on screen actually changed.
async function renderEvents(box) {
  if (!S.events) mount(box, html`<div class="empty">Loading events… <span id="load-n">0</span></div>`);
  await loadEvents();
  // Filters, read from and written to the address: type, q, module, risky=1,
  // page (1-based).
  const fromParams = () => ({
    type: S.params.get("type") || "",
    q: S.params.get("q") || "",
    module: S.params.get("module") || "",
    risky: S.params.get("risky") === "1",
    page: Math.max(0, (parseInt(S.params.get("page"), 10) || 1) - 1),
  });
  const st = { ...fromParams(), facetQ: "" };
  const sync = (push) =>
    setParams({ type: st.type, q: st.q.trim(), module: st.module, risky: st.risky, page: st.page ? st.page + 1 : "" }, { push });
  const byType = new Map();
  const mods = new Set();
  S.events.forEach((e) => {
    byType.set(e.event_type, (byType.get(e.event_type) || 0) + 1);
    mods.add(e.module);
  });
  const per = 100;
  mount(
    box,
    html`${S.events.length >= CAP ? html`<div class="banner warn">This scan has more than ${fmt(CAP)} events; the browser shows the first ${fmt(CAP)}. Export it for the rest.</div>` : ""}
    <div class="ev-layout">
      <div class="panel facets">
        <div class="ph"><input class="input" id="facet-q" placeholder="Filter types" aria-label="Filter event types"></div>
        <div class="list" id="facets"></div>
      </div>
      <div class="panel">
        <div class="ph">
          <input class="input grow" id="eq" type="search" placeholder="Search data, type or module" aria-label="Search events" value="${st.q}" style="width:auto">
          <select class="select" id="emod" style="width:180px" aria-label="Module"><option value="">All modules</option>${[...mods].sort().map((m) => html`<option>${m}</option>`)}</select>
          <label class="check" style="padding:0 4px"><input type="checkbox" id="erisk" ${raw(st.risky ? "checked" : "")}>risky only</label>
        </div>
        <div class="tablewrap"><table><thead><tr><th>Type</th><th>Data</th><th>Module</th><th>Risk</th><th>Found</th></tr></thead><tbody id="erows"></tbody></table></div>
        <div class="pager" id="pager"></div>
      </div>
    </div>`
  );
  // Redraw a list without losing keyboard focus: put it back on the element
  // with the same data attribute, if there still is one.
  const keepFocus = (el, attr, paint) => {
    const at = document.activeElement;
    const key = el.contains(at) ? at.getAttribute(attr) : null;
    paint();
    if (key != null) el.querySelector(`[${attr}="${CSS.escape(key)}"]`)?.focus();
  };
  const drawFacets = () => {
    const fq = st.facetQ.toLowerCase();
    const types = [...byType].sort((a, b) => b[1] - a[1]);
    keepFocus($("#facets"), "data-t", () =>
      mount(
        $("#facets"),
        html`<button class="facet" data-t="" aria-pressed="${!st.type}"><span class="l">All types</span><span class="n">${fmt(S.events.length)}</span></button>
        ${types
          .filter(([t]) => !fq || t.toLowerCase().includes(fq) || typeLabel(t).includes(fq))
          .map(([t, n]) => html`<button class="facet" data-t="${t}" aria-pressed="${st.type === t}" title="${t}"><span class="l">${typeLabel(t)}</span><span class="n">${fmt(n)}</span></button>`)}`
      )
    );
  };
  const filtered = () => {
    const q = st.q.toLowerCase();
    return S.events.filter(
      (e) =>
        (!st.type || e.event_type === st.type) &&
        (!st.module || e.module === st.module) &&
        (!st.risky || e.risk > 0) &&
        (!q || hay(e).includes(q))
    );
  };
  let shown = null; // ids on screen, to skip redrawing an unchanged page
  let pagerShown = null;
  const drawRows = () => {
    const rows = filtered();
    const pages = Math.max(1, Math.ceil(rows.length / per));
    st.page = Math.min(st.page, pages - 1);
    const slice = rows.slice(st.page * per, st.page * per + per);
    const ids = slice.map((e) => e.id + (e.false_positive ? "!" : "")).join(",");
    if (ids !== shown) {
      shown = ids;
      keepFocus($("#erows"), "data-ev", () => paintRows(slice));
    }
    const pager = `${rows.length}|${st.page}|${pages}`;
    if (pager !== pagerShown) {
      pagerShown = pager;
      keepFocus($("#pager"), "data-p", () => paintPager(rows.length, pages));
    }
  };
  const paintRows = (slice) =>
    mount(
      $("#erows"),
      slice.length
        ? slice.map(
            (e) => html`<tr class="click ${e.false_positive ? "fp" : ""}" data-ev="${e.id}" tabindex="0">
              <td class="type">${typeLabel(e.event_type)}</td>
              <td class="data">${e.false_positive ? html`<span class="tag fp">false positive</span> ` : ""}${String(e.data).slice(0, 400)}${String(e.data).length > 400 ? "…" : ""}</td>
              <td class="type">${e.module}</td>
              <td>${e.risk ? html`<div class="riskbar" title="risk ${e.risk}"><i style="width:${e.risk}%"></i></div>` : ""}</td>
              <td class="type">${new Date(e.generated).toLocaleTimeString()}</td></tr>`
          )
        : html`<tr><td colspan="5"><div class="empty">No event matches.</div></td></tr>`
    );
  const paintPager = (total, pages) =>
    mount(
      $("#pager"),
      html`<span>${fmt(total)} events</span><span class="grow"></span>
        <button class="btn sm" data-p="-1" ${raw(st.page ? "" : "disabled")}>Previous</button>
        <span>page ${st.page + 1} of ${pages}</span>
        <button class="btn sm" data-p="1" ${raw(st.page < pages - 1 ? "" : "disabled")}>Next</button>`
    );
  // A module named in a shared link but absent here still gets an option, so
  // the select shows what the list is filtered by.
  const showModule = () => {
    const sel = $("#emod");
    if (st.module && ![...sel.options].some((o) => o.value === st.module)) sel.append(new Option(st.module, st.module));
    sel.value = st.module;
  };
  showModule();
  drawFacets();
  drawRows();
  $("#facets").addEventListener("click", (e) => {
    const b = e.target.closest("[data-t]");
    if (!b) return;
    st.type = b.dataset.t;
    st.page = 0;
    sync(true);
    drawFacets();
    drawRows();
  });
  $("#facet-q").addEventListener("input", debounce((e) => {
    st.facetQ = e.target.value;
    drawFacets();
  }, 80));
  $("#eq").addEventListener("input", debounce((e) => {
    st.q = e.target.value;
    st.page = 0;
    // A new search gets its own history entry; refining it does not.
    sync(!S.params.get("q") && !!st.q.trim());
    drawRows();
  }, 120));
  $("#emod").addEventListener("change", (e) => {
    st.module = e.target.value;
    st.page = 0;
    sync(true);
    drawRows();
  });
  $("#erisk").addEventListener("change", (e) => {
    st.risky = e.target.checked;
    st.page = 0;
    sync(true);
    drawRows();
  });
  $("#pager").addEventListener("click", (e) => {
    const p = e.target.dataset.p;
    if (!p) return;
    st.page += Number(p);
    sync(true);
    drawRows();
  });
  S.onParams = () => {
    Object.assign(st, fromParams());
    $("#eq").value = st.q;
    $("#erisk").checked = st.risky;
    showModule();
    drawFacets();
    drawRows();
  };
  // New events from the live stream: count them now, redraw soon.
  const rowsEl = $("#erows");
  let liveTimer = 0;
  S.onLive = (added) => {
    for (const e of added) {
      byType.set(e.event_type, (byType.get(e.event_type) || 0) + 1);
      if (!mods.has(e.module)) {
        mods.add(e.module);
        $("#emod").append(new Option(e.module, e.module));
      }
    }
    if (liveTimer) return;
    liveTimer = setTimeout(() => {
      liveTimer = 0;
      if (!rowsEl.isConnected) return;
      drawFacets();
      drawRows();
    }, 500);
  };
  const rowOpen = (e) => {
    const tr = e.target.closest("tr[data-ev]");
    if (!tr) return;
    if (e.type === "keydown") {
      if (e.key !== "Enter" && e.key !== " ") return;
      // Otherwise the same key press reaches the drawer's Close button,
      // which has focus by then, and shuts it at once.
      e.preventDefault();
    }
    $$("#erows tr.on").forEach((x) => x.classList.remove("on"));
    tr.classList.add("on");
    openEvent(tr.dataset.ev);
  };
  $("#erows").addEventListener("click", rowOpen);
  $("#erows").addEventListener("keydown", rowOpen);
}

// ---- event drawer -----------------------------------------------------------------------------

// The drawer is a modal dialog (lib.js showModal): focus moves into it, Tab
// stays inside, Escape or a click outside closes it, and focus returns to the
// row, node or button that opened it, even after stepping through the chain.
let drawer = null; // { close, opener }
function closeDrawer(opts) {
  const d = drawer;
  drawer = null;
  d?.close(opts);
}

export function openEvent(id) {
  if (!S) return;
  const e = S.byId.get(id);
  if (!e) return toast("That event is not loaded", "error");
  const opener = drawer ? drawer.opener : document.activeElement;
  closeDrawer({ restoreFocus: false });
  const chain = [];
  let cur = e.source_id && S.byId.get(e.source_id);
  while (cur && chain.length < 30) {
    chain.push(cur);
    cur = cur.source_id && S.byId.get(cur.source_id);
  }
  const kids = S.children?.get(e.id) || [];
  const canMark = !readOnly() && e.event_type !== "ROOT";
  const d = document.createElement("dialog");
  d.className = "drawer";
  mount(
    d,
    html`<div class="dh"><h2 class="grow" data-title>${typeLabel(e.event_type)}<span class="sr-only"> event details</span></h2>
      <button class="btn sm" data-copy title="Copy the event's data">Copy</button>
      ${canMark
        ? html`<button class="btn sm" data-fp title="${e.false_positive ? "Count this event again when findings are worked out" : "This is not true of the target: leave it, and what was found from it, out of the findings"}">${e.false_positive ? "Not a false positive" : "False positive"}</button>`
        : ""}
      <a class="btn sm" href="${link("graph", { focus: e.id })}">Graph</a>
      <button class="btn sm icon" data-close aria-label="Close the event details">✕</button></div>
    <div class="db stack">
      ${e.false_positive ? html`<div class="banner warn">Marked as a false positive. Findings leave out this event and the ${kids.length} found from it.</div>` : ""}
      <pre>${e.data}</pre>
      <dl class="kv">
        <dt>type</dt><dd>${e.event_type}</dd>
        <dt>module</dt><dd>${e.module}</dd>
        <dt>risk</dt><dd>${e.risk}</dd>
        <dt>confidence</dt><dd>${e.confidence}</dd>
        <dt>visibility</dt><dd>${e.visibility}</dd>
        <dt>on target</dt><dd>${e.on_target ? "yes" : "no"}</dd>
        <dt>found</dt><dd>${new Date(e.generated).toLocaleString()}</dd>
        <dt>id</dt><dd class="faint">${e.id}</dd>
      </dl>
      <div><h3 style="margin:8px 0">How it was found</h3>
        ${chain.length
          ? html`<div class="chain">${chain.map((c) => html`<button data-ev="${c.id}"><span class="ty">${typeLabel(c.event_type)} · ${c.module}</span><span class="d">${String(c.data).slice(0, 160)}</span></button>`)}</div>`
          : html`<p class="faint">This is the scan's starting point.</p>`}
      </div>
      <div><h3 style="margin:8px 0">Led to ${kids.length} event${kids.length === 1 ? "" : "s"}</h3>
        ${kids.length ? html`<div class="chain">${kids.slice(0, 80).map((c) => html`<button data-ev="${c.id}"><span class="ty">${typeLabel(c.event_type)} · ${c.module}</span><span class="d">${String(c.data).slice(0, 160)}</span></button>`)}</div>` : ""}
        ${kids.length > 80 ? html`<p class="faint">and ${kids.length - 80} more</p>` : ""}
      </div>
    </div>`
  );
  d.addEventListener("click", (ev) => {
    if (ev.target.closest("[data-close]")) return closeDrawer();
    if (ev.target.closest("[data-copy]")) return copy(e.data);
    const fp = ev.target.closest("[data-fp]");
    if (fp) return markFalsePositive(e, fp);
    if (ev.target.closest("a")) return closeDrawer({ restoreFocus: false });
    const b = ev.target.closest("[data-ev]");
    if (b) openEvent(b.dataset.ev);
  });
  const me = {
    opener,
    close: showModal(d, {
      opener,
      onClose: () => {
        if (drawer === me) drawer = null;
      },
    }),
  };
  drawer = me;
  $("[data-close]", d).focus();
}

// Mark an event as a false positive, or clear the mark. The server works the
// findings out again, so they and the grade are read back.
async function markFalsePositive(e, btn) {
  const id = S.id;
  const value = !e.false_positive;
  btn.disabled = true;
  try {
    const r = await api(`/scans/${id}/false-positives`, { method: "PUT", body: { events: [e.id], false_positive: value } });
    if (S?.id !== id) return;
    e.false_positive = value;
    await loadCore();
    if (S?.id !== id) return;
    toast(
      isLive(S.scan.status)
        ? value ? "Marked. Findings leave it out when the scan ends." : "Mark cleared."
        : `${value ? "Marked as a false positive" : "Mark cleared"}. The scan now has ${fmt(r.findings)} finding${r.findings === 1 ? "" : "s"}.`
    );
    renderFrame();
    await renderTab();
    openEvent(e.id);
  } catch (err) {
    toast(err.message, "error");
    btn.disabled = false;
  }
}

// ---- graph ------------------------------------------------------------------------------------

async function renderGraph(box) {
  mount(box, html`<div class="empty">Loading events…</div>`);
  const [events, types] = await Promise.all([loadEvents(), eventTypes()]);
  if (!S || S.tab !== "graph") return;
  drawGraph(box, { events, types, focus: S.params.get("focus"), corr: S.corr, onOpen: openEvent });
}

// ---- changes --------------------------------------------------------------------------------

async function renderChanges(box) {
  const all = knownScans().length ? knownScans() : await refreshScans();
  const me = S.scan;
  const earlier = all
    .filter((s) => s.target === me.target && s.id !== me.id && new Date(s.created) < new Date(me.created))
    .sort((a, b) => new Date(b.created) - new Date(a.created));
  if (!earlier.length) {
    mount(
      box,
      html`<div class="empty"><b>Nothing to compare with yet</b>Scan ${me.target} again to see what changed: new hosts, open ports, software and findings, and what disappeared.<br><br>
        To do it on a schedule: <code>spiderfootplus watch ${me.target} --every 1d</code></div>`
    );
    return;
  }
  const against = S.params.get("against") || earlier[0].id;
  mount(
    box,
    html`<div class="row" style="margin-bottom:16px"><label class="muted" for="against">Compared with</label>
      <select class="select" id="against" style="width:auto">${earlier.map(
        (s) => html`<option value="${s.id}" ${raw(s.id === against ? "selected" : "")}>${new Date(s.created).toLocaleString()} · ${fmt(s.event_count)} events · ${s.status.toLowerCase()}</option>`
      )}</select></div><div id="diff"><div class="empty">Comparing…</div></div>`
  );
  $("#against").addEventListener("change", (e) => go(link("changes", { against: e.target.value })));
  const d = await api(`/scans/${S.id}/diff?against=${encodeURIComponent(against)}`);
  const sevOf = (f) => f.split("  ")[0];
  const titleOf = (f) => f.split("  ").slice(1).join("  ") || f;
  const added = d.deltas.reduce((a, x) => a + x.added.length, 0);
  const removed = d.deltas.reduce((a, x) => a + x.removed.length, 0);
  if (!d.deltas.length && !d.findings_new.length && !d.findings_gone.length) {
    mount($("#diff"), html`<div class="empty"><b>No change</b>The hosts, addresses, ports, software, URLs, emails and findings are the same as in that scan.</div>`);
    return;
  }
  mount(
    $("#diff"),
    html`<div class="kpis" style="margin-bottom:12px;--cols:4">
        <div class="kpi"><div class="n add">+${fmt(added)}</div><div class="k">new assets</div></div>
        <div class="kpi"><div class="n del">−${fmt(removed)}</div><div class="k">gone</div></div>
        <div class="kpi"><div class="n">${fmt(d.findings_new.length)}</div><div class="k">new findings</div></div>
        <div class="kpi"><div class="n">${fmt(d.findings_gone.length)}</div><div class="k">resolved findings</div></div>
      </div>
      ${d.findings_new.length
        ? html`<details class="delta" open><summary><b>New findings</b><span class="add">+${d.findings_new.length}</span></summary><div class="items">${d.findings_new.map(
            (f) => html`<div><span class="sev ${sevOf(f)}">${sevOf(f)}</span> ${titleOf(f)}</div>`
          )}</div></details>`
        : ""}
      ${d.findings_gone.length
        ? html`<details class="delta"><summary><b>Resolved findings</b><span class="del">−${d.findings_gone.length}</span></summary><div class="items">${d.findings_gone.map(
            (f) => html`<div class="del">${sevOf(f)}  ${titleOf(f)}</div>`
          )}</div></details>`
        : ""}
      ${d.deltas.map(
        (x) => html`<details class="delta" ${raw(x.added.length ? "open" : "")}><summary><b>${x.label}</b><span class="add">+${x.added.length}</span><span class="del">−${x.removed.length}</span></summary>
          <div class="items">${x.added.map((a) => html`<div class="add">+ ${a}</div>`)}${x.removed.map((r) => html`<div class="del">− ${r}</div>`)}</div></details>`
      )}`
  );
}

// ---- log ---------------------------------------------------------------------------------

async function renderLog(box) {
  const lines = await api(`/scans/${S.id}/logs`);
  const levels = [...new Set(lines.map((l) => l.level))];
  const want = new Set(levels);
  mount(
    box,
    html`<div class="row" style="margin-bottom:12px"><div class="chips" id="lv" role="group" aria-label="Log levels">${levels.map((l) => html`<button class="chip" data-l="${l}" aria-pressed="true">${l.toLowerCase()}<span class="n">${lines.filter((x) => x.level === l).length}</span></button>`)}</div>
      <span class="grow"></span><input class="input" id="lq" type="search" placeholder="Search the log" aria-label="Search the log" style="width:260px"></div>
      <div class="panel"><div class="tablewrap"><table><thead><tr><th>Time</th><th>Level</th><th>Module</th><th>Message</th></tr></thead><tbody id="lrows"></tbody></table></div></div>`
  );
  const draw = () => {
    const q = $("#lq").value.toLowerCase();
    const rows = lines.filter((l) => want.has(l.level) && (!q || (l.module + " " + l.message).toLowerCase().includes(q)));
    mount(
      $("#lrows"),
      rows.length
        ? rows.map((l) => html`<tr><td class="type">${new Date(l.at).toLocaleTimeString()}</td><td class="type">${l.level.toLowerCase()}</td><td class="type">${l.module}</td><td class="data">${l.message}</td></tr>`)
        : html`<tr><td colspan="4"><div class="empty">No log lines.</div></td></tr>`
    );
  };
  draw();
  $("#lv").addEventListener("click", (e) => {
    const b = e.target.closest("[data-l]");
    if (!b) return;
    want.has(b.dataset.l) ? want.delete(b.dataset.l) : want.add(b.dataset.l);
    b.setAttribute("aria-pressed", String(want.has(b.dataset.l)));
    draw();
  });
  $("#lq").addEventListener("input", debounce(draw, 100));
}
