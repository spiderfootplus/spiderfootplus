// Monitoring: targets the server re-scans on a schedule, with change alerts.
import {
  $, $$, html, raw, mount, api, toast, ago, when, duration, confirmDialog, showModal, noSettings, roNote,
} from "./lib.js";

const EVERY = [
  [3600, "every hour"],
  [6 * 3600, "every 6 hours"],
  [12 * 3600, "every 12 hours"],
  [86400, "every day"],
  [7 * 86400, "every week"],
];
const ALERT_ON = [
  ["any", "any change"],
  ["findings", "new findings"],
  ["high", "new high or critical findings"],
  ["critical", "new critical findings"],
];
// The edit dialog also shows the levels only the CLI and API offer, so a
// monitor made with them keeps its setting.
const ALERT_ON_ALL = [
  ...ALERT_ON.slice(0, 2),
  ["low", "new low or worse findings"],
  ["medium", "new medium or worse findings"],
  ...ALERT_ON.slice(2),
];
const MODES = [
  ["passive", "Passive"],
  ["footprint", "Footprint"],
  ["investigate", "Investigate"],
];
const NO_WEBHOOK = "This monitor has no webhook. Add one with Edit, then send a test.";

const everyLabel = (s) => (EVERY.find(([v]) => v === s) || [0, `every ${Math.round(s / 3600)}h`])[1];
const inFuture = (iso) => {
  const s = (new Date(iso) - Date.now()) / 1000;
  if (s <= 60) return "within a minute";
  if (s < 3600) return `in ${Math.round(s / 60)}m`;
  if (s < 86400) return `in ${Math.round(s / 3600)}h`;
  return `in ${Math.round(s / 86400)}d`;
};

let timer = null;
export function leaveMonitors() {
  clearTimeout(timer);
  timer = null;
}

export async function monitorsPage(main) {
  document.title = "Monitoring · Spiderfootplus";
  const ro = noSettings();
  mount(
    main,
    html`<div class="page">
      <div class="page-head"><div class="title"><h1>Monitoring</h1>
        <div class="sub"><span>Targets this server re-scans on a schedule. Each run is compared with the last one; a webhook tells you when something changes.</span></div></div></div>
      ${ro
        ? html`<div class="banner">${roNote()}<span>This token can see monitors and their history, but not create, change, run or test them.</span></div>`
        : html`<div class="panel" style="margin-bottom:16px"><div class="ph"><h2>New monitor</h2></div>
        <form class="pb" id="mon-new" autocomplete="off">
          <div class="row" style="align-items:flex-end">
            <label class="field grow" style="min-width:220px"><span>Target</span><input class="input" name="target" placeholder="example.com" required spellcheck="false"></label>
            <label class="field"><span>Scan</span><select class="select" name="use_case" style="width:150px">${MODES.map(([v, l]) => html`<option value="${v}" ${raw(v === "footprint" ? "selected" : "")}>${l}</option>`)}</select></label>
            <label class="field"><span>Schedule</span><select class="select" name="every_secs" style="width:160px">${EVERY.map(([v, l]) => html`<option value="${v}" ${raw(v === 86400 ? "selected" : "")}>${l}</option>`)}</select></label>
          </div>
          <div class="row" style="align-items:flex-end;margin-top:10px">
            <label class="field grow" style="min-width:260px"><span>Webhook (optional: Slack, Discord or any URL)</span><input class="input" name="webhook" type="url" placeholder="https://hooks.slack.com/services/…" spellcheck="false"></label>
            <label class="field"><span>Alert on</span><select class="select" name="alert_on" style="width:220px">${ALERT_ON.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</select></label>
            <label class="field"><span>Signing secret (optional)</span><input class="input" name="webhook_secret" type="password" placeholder="HMAC secret" style="width:180px" autocomplete="off"></label>
          </div>
          <label class="consent" style="margin-top:12px"><input type="checkbox" required><span>I own this target or have written permission to assess it on an ongoing schedule.</span></label>
          <div class="row" style="margin-top:12px"><button class="btn primary">Create monitor</button><span class="muted">The first scan starts within 30 seconds and becomes the baseline.</span></div>
        </form>
      </div>`}
      <div class="panel" id="mon-list"><div class="empty">Loading…</div></div>
    </div>`
  );
  $("#mon-new")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = {
      target: String(f.get("target")).trim(),
      use_case: f.get("use_case"),
      every_secs: Number(f.get("every_secs")),
      alert_on: f.get("alert_on"),
    };
    if (f.get("webhook")) body.webhook = String(f.get("webhook")).trim();
    if (f.get("webhook_secret")) body.webhook_secret = String(f.get("webhook_secret"));
    try {
      await api("/monitors", { method: "POST", body });
      toast("Monitor created");
      e.target.reset();
      load();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  load();
}

/**
 * Draw the list. `focus` ({id, act}) puts focus back on a row's button after
 * the table is drawn again, so acting on a row does not lose your place.
 */
async function load({ focus } = {}) {
  clearTimeout(timer);
  const box = $("#mon-list");
  if (!box) return;
  // Leave the table alone while a dialog opened from it is up: drawing it
  // again would take away the button focus returns to.
  if (!focus && document.querySelector("dialog[open]")) {
    timer = setTimeout(load, 4000);
    return;
  }
  let list;
  try {
    list = await api("/monitors");
  } catch (e) {
    mount(box, html`<div class="empty">${e.message}</div>`);
    return;
  }
  if (!$("#mon-list")) return;
  const rw = !noSettings();
  if (!list.length) {
    mount(box, html`<div class="empty"><b>No monitors yet</b>${rw ? html`Create one above, or run <code>spiderfootplus watch example.com --every 1d</code> from a terminal.` : "Whoever runs this server has not set any up."}</div>`);
  } else {
    mount(
      box,
      html`<table><thead><tr><th>Target</th><th>Schedule</th><th>Last run</th><th>What changed</th><th>Next</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>
      ${list.map(
        (m) => html`<tr class="keyrow" data-id="${m.id}">
          <td><b>${m.target}</b>${m.name && m.name !== m.target ? html` <span class="muted">${m.name}</span>` : ""}<div class="faint">${m.modules.length ? `${m.modules.length} modules` : m.use_case}${m.webhook ? html` · alerts on ${m.alert_on}${m.has_secret ? ", signed" : ""}` : " · no webhook"}</div></td>
          <td>${everyLabel(m.every_secs)}</td>
          <td>${m.running ? html`<span class="status"><i class="dot RUNNING"></i>running</span>` : m.last_run ? html`<span title="${when(m.last_run)}">${ago(m.last_run)}</span>` : html`<span class="faint">not yet</span>`}</td>
          <td class="data">${m.last_scan ? html`<a href="#/scan/${m.last_scan}/changes">${m.last_summary || "view scan"}</a>` : html`<span class="faint">—</span>`}
            ${m.last_error ? html`<div class="c-HIGH" style="font-size:12px">${m.last_error}</div>` : ""}</td>
          <td>${m.enabled ? inFuture(m.next_run) : html`<span class="faint">paused</span>`}</td>
          <td class="num"><div class="row end mon-acts">
            <button class="btn sm" data-act="history" aria-label="History of ${m.target}">History</button>
            ${rw
              ? html`<button class="btn sm" data-act="test" ${raw(m.webhook ? "" : "disabled")} title="${m.webhook ? "Send a sample alert to the webhook" : NO_WEBHOOK}" aria-label="Send a test alert for ${m.target}">Test alert</button>
            <button class="btn sm" data-act="edit" aria-label="Edit ${m.target}">Edit</button>
            <button class="btn sm" data-act="run" ${raw(m.running ? "disabled" : "")} aria-label="Run ${m.target} now">Run now</button>
            <button class="btn sm" data-act="${m.enabled ? "pause" : "resume"}" aria-label="${m.enabled ? "Pause" : "Resume"} ${m.target}">${m.enabled ? "Pause" : "Resume"}</button>
            <button class="btn sm danger" data-act="delete" aria-label="Delete ${m.target}">Delete</button>`
              : ""}</div></td>
        </tr>`
      )}</tbody></table>`
    );
    $$("[data-act]", box).forEach((b) =>
      b.addEventListener("click", async () => {
        const id = b.closest("tr").dataset.id;
        const m = list.find((x) => x.id === id);
        const act = b.dataset.act;
        if (act === "history") return showHistory(m, b);
        if (act === "edit") return editMonitor(m, b);
        let back = { id, act };
        try {
          if (act === "test") {
            b.disabled = true;
            await api(`/monitors/${id}/test`, { method: "POST" });
            toast(`Test alert sent for ${m.target}`);
          } else if (act === "run") {
            await api(`/monitors/${id}/run`, { method: "POST" });
            toast("Scan started");
            back = { id, act: "history" };
          } else if (act === "pause" || act === "resume") {
            await api(`/monitors/${id}`, { method: "PATCH", body: { enabled: act === "resume" } });
            back = { id, act: act === "pause" ? "resume" : "pause" };
          } else if (act === "delete") {
            if (!(await confirmDialog(`Stop monitoring ${m.target}?`, "The monitor is deleted. Its scans stay in the scan list.", "Delete"))) return;
            await api(`/monitors/${id}`, { method: "DELETE" });
            toast("Monitor deleted");
            back = null;
          }
        } catch (e) {
          toast(e.message, "error");
        }
        load({ focus: back || { id: null } });
      })
    );
  }
  if (focus) {
    const row = focus.id && $(`tr[data-id="${CSS.escape(focus.id)}"]`, box);
    const btn = row && $(`[data-act="${focus.act}"]`, row);
    (btn && !btn.disabled ? btn : $("#main"))?.focus();
  }
  const busy = list.some((m) => m.running);
  timer = setTimeout(() => $("#mon-list") && load(), busy ? 4000 : 30000);
}

// ---- history ----------------------------------------------------------------------

const RUN_DOT = { finished: "FINISHED", aborted: "ABORTED", failed: "FAILED", error: "down" };

async function showHistory(m, opener) {
  const d = document.createElement("dialog");
  d.className = "dialog wide";
  mount(
    d,
    html`<form method="dialog">
      <div class="row"><h2 class="grow">History of ${m.target}</h2><button class="btn sm icon ghost" value="close" aria-label="Close the history">✕</button></div>
      <p>Each run, newest first: the scan, what changed since the run before, and whether an alert went out. The last 100 runs are kept.</p>
      <div class="panel runs" id="mon-runs"><div class="empty">Loading…</div></div>
      <div class="row end" style="margin-top:14px"><button class="btn" value="close">Close</button></div>
    </form>`
  );
  const close = showModal(d, { opener });
  // A link to a scan leaves the page: close the dialog on the way.
  d.addEventListener("click", (e) => {
    const a = e.target.closest("a[href^='#/']");
    if (!a) return;
    e.preventDefault();
    close({ restoreFocus: false });
    location.hash = a.getAttribute("href");
  });
  let runs;
  try {
    runs = await api(`/monitors/${m.id}/runs`);
  } catch (e) {
    mount($("#mon-runs", d), html`<div class="empty">${e.message}</div>`);
    return;
  }
  mount(
    $("#mon-runs", d),
    runs.length
      ? html`<table><thead><tr><th>When</th><th>Status</th><th>What changed</th><th>Alert</th><th><span class="sr-only">Scan</span></th></tr></thead><tbody>
        ${runs.map(
          (r) => html`<tr>
            <td><span title="${when(r.started)}">${ago(r.started)}</span>${r.ended ? html`<div class="faint">${duration(r.started, r.ended)}</div>` : ""}</td>
            <td><span class="status"><i class="dot ${RUN_DOT[r.status] || ""}"></i>${r.status}</span></td>
            <td class="data">${r.summary || (r.error ? "" : html`<span class="faint">—</span>`)}${r.error ? html`<div class="c-HIGH" style="font-size:12px">${r.error}</div>` : ""}</td>
            <td>${r.alerted ? "sent" : html`<span class="faint">none</span>`}</td>
            <td class="num">${r.scan_id ? html`<a href="#/scan/${r.scan_id}/changes">View scan</a>` : ""}</td>
          </tr>`
        )}</tbody></table>`
      : html`<div class="empty"><b>No runs yet</b>${m.enabled ? `The first run starts ${inFuture(m.next_run)} and becomes the baseline.` : readOnly() ? "This monitor is paused." : "This monitor is paused. Resume it or use Run now."}</div>`
  );
}

// ---- edit ---------------------------------------------------------------------------

function editMonitor(m, opener) {
  const every = EVERY.some(([v]) => v === m.every_secs)
    ? EVERY
    : [...EVERY, [m.every_secs, everyLabel(m.every_secs)]].sort((a, b) => a[0] - b[0]);
  const d = document.createElement("dialog");
  d.className = "dialog";
  mount(
    d,
    html`<form method="dialog" class="stack" autocomplete="off">
      <h2>Edit monitor</h2>
      <p style="margin-bottom:0">${m.target}. The target cannot change; make a new monitor for another one.</p>
      <label class="field"><span>Name</span><input class="input" name="name" value="${m.name || ""}" maxlength="200" placeholder="${m.target}"></label>
      <label class="field"><span>Schedule</span><select class="select" name="every_secs">${every.map(([v, l]) => html`<option value="${v}" ${raw(v === m.every_secs ? "selected" : "")}>${l}</option>`)}</select></label>
      <label class="field"><span>Webhook (Slack, Discord or any URL; empty for none)</span><input class="input" name="webhook" type="url" value="${m.webhook || ""}" placeholder="https://hooks.slack.com/services/…" spellcheck="false"></label>
      <label class="field"><span>Alert on</span><select class="select" name="alert_on">${ALERT_ON_ALL.map(([v, l]) => html`<option value="${v}" ${raw(v === m.alert_on ? "selected" : "")}>${l}</option>`)}</select></label>
      <label class="field"><span>Signing secret${m.has_secret ? " (set; never shown)" : " (optional)"}</span><input class="input" name="webhook_secret" type="password" autocomplete="new-password" placeholder="${m.has_secret ? "Leave empty to keep it" : "HMAC secret"}"></label>
      ${m.has_secret ? html`<label class="consent"><input type="checkbox" name="clear_secret"><span>Remove the signing secret: alerts go out unsigned</span></label>` : ""}
      <label class="consent"><input type="checkbox" name="enabled" ${raw(m.enabled ? "checked" : "")}><span>Run on schedule (untick to pause)</span></label>
      <div class="row end"><button class="btn" value="cancel" formnovalidate>Cancel</button><button class="btn primary" value="save">Save</button></div>
    </form>`
  );
  const form = $("form", d);
  const secret = $("[name=webhook_secret]", d);
  $("[name=clear_secret]", d)?.addEventListener("change", (e) => {
    secret.disabled = e.target.checked;
    if (e.target.checked) secret.value = "";
  });
  const close = showModal(d, { opener });
  $("[name=name]", d).focus();
  form.addEventListener("submit", async (e) => {
    if (e.submitter?.value !== "save") return; // Cancel closes the dialog
    e.preventDefault();
    const f = new FormData(form);
    const body = {
      name: String(f.get("name") || "").trim() || m.target,
      every_secs: Number(f.get("every_secs")),
      // An empty webhook removes it.
      webhook: String(f.get("webhook") || "").trim(),
      alert_on: f.get("alert_on"),
      enabled: f.get("enabled") === "on",
    };
    // The secret is write-only: send it only to set or clear it.
    if (f.get("webhook_secret")) body.webhook_secret = String(f.get("webhook_secret"));
    else if (f.get("clear_secret") === "on") body.webhook_secret = "";
    e.submitter.disabled = true;
    try {
      await api(`/monitors/${m.id}`, { method: "PATCH", body });
      close({ restoreFocus: false });
      toast("Monitor saved");
      load({ focus: { id: m.id, act: "edit" } });
    } catch (err) {
      toast(err.message, "error");
      e.submitter.disabled = false;
    }
  });
}
