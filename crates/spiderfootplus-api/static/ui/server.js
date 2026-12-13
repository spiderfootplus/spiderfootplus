// Settings for whoever runs the server: what it runs with (GET /api/server)
// and named access tokens (/api/tokens).
import {
  $, $$, html, mount, api, toast, ago, when, span, fmt, copy, confirmDialog, showModal, announce, loadServer, caller,
} from "./lib.js";

/** How the Server panel and the sign-in line name each kind of caller. */
/** What a named token may do, as the tokens table and the new-token dialog say it. */
const ROLE_WORDS = { read_only: "Read-only", operator: "Operator", full: "Full access" };
const roleOf = (t) => t.role || (t.read_only ? "read_only" : "full");

export const CALLER_WORDS = {
  admin: "the server's own token",
  full: "a full-access token",
  operator: "an operator's token",
  read_only: "a read-only token",
  open: "no token (the server runs with --no-auth)",
};

// ---- Server panel -------------------------------------------------------------------

export async function loadServerPanel() {
  const box = $("#server");
  if (!box) return;
  const s = await loadServer(); // fresh numbers each time the page opens
  if (!$("#server")) return;
  if (!s) {
    mount(box, html`<div class="empty">Could not read the server's details. Check the token above.</div>`);
    return;
  }
  const keyed = s.keyed_modules
    ? html` · <a href="#/settings/keys">${s.keys_set} of ${s.keyed_modules}</a> keyed modules have a key`
    : "";
  mount(
    box,
    html`<dl class="kv srv">
      <dt>Version</dt><dd>${s.version} · up ${span(s.uptime_secs)}</dd>
      <dt>Web UI</dt><dd>${s.url || location.origin}</dd>
      <dt>Sign-in</dt><dd>${
        s.auth === "token"
          ? "A token is required"
          : html`<span class="c-MEDIUM">No token required</span> (--no-auth): anyone who can reach this address can use it`
      }</dd>
      <dt>You</dt><dd>${CALLER_WORDS[s.caller] ? `Using ${CALLER_WORDS[s.caller]}` : "unknown"}</dd>
      <dt>Database</dt><dd><code>${s.database}</code></dd>
      <dt>Proxy</dt><dd>${s.proxy ? html`<code>${s.proxy}</code>` : "none"}</dd>
      <dt>Modules</dt><dd>${fmt(s.modules)}${keyed}</dd>
      <dt>Scans</dt><dd>${fmt(s.scans)}</dd>
      <dt>Monitors</dt><dd>${s.monitors.total ? html`<a href="#/monitors">${s.monitors.enabled} enabled of ${s.monitors.total}</a>` : "none"}</dd>
      <dt>Tokens</dt><dd>${s.tokens.total ? `${s.tokens.total} named, ${s.tokens.read_only} of them read-only` : "no named tokens"}</dd>
      <dt>Data sources</dt><dd>${
        s.health_checked ? html`last checked <span title="${when(s.health_checked)}">${ago(s.health_checked)}</span>` : "never checked"
      } · <a href="#/settings/health">Health</a></dd>
    </dl>`
  );
}

// ---- Access tokens ------------------------------------------------------------------

export async function loadTokens() {
  const box = $("#tokens");
  if (!box) return;
  const who = caller();
  if (who === "open") {
    mount(
      box,
      html`<div class="banner">Tokens need a server that checks them. This one runs with <code>--no-auth</code>, so anyone who can reach it is let in; restart <code>spiderfootplus serve</code> without <code>--no-auth</code> to use tokens.</div>`
    );
    return;
  }
  if (who === "full" || who === "operator" || who === "read_only") {
    mount(
      box,
      html`<div class="banner">You are signed in with a named token. Only the server's own token (the one <code>spiderfootplus serve</code> prints) can make or revoke tokens.</div>`
    );
    return;
  }
  if (who !== "admin") {
    mount(box, html`<div class="banner">Sign in with the server's own token to manage tokens.</div>`);
    return;
  }
  let list;
  try {
    list = await api("/tokens");
  } catch (e) {
    mount(box, html`<div class="banner warn">${e.message}</div>`);
    return;
  }
  if (!$("#tokens")) return;
  list.sort((a, b) => new Date(b.created) - new Date(a.created));
  mount(
    box,
    html`<div class="panel"><form class="pb" id="tok-new" autocomplete="off">
        <div class="row" style="align-items:flex-end">
          <label class="field grow" style="min-width:200px"><span>Name</span>
            <input class="input" name="name" required maxlength="60" placeholder="ci, dashboard, alice" spellcheck="false"></label>
          <label class="field"><span>Role</span>
            <select class="input" name="role" aria-describedby="tok-access-help">
              <option value="read_only" selected>Read-only</option>
              <option value="operator">Operator</option>
              <option value="full">Full access</option>
            </select></label>
          <button class="btn primary">Make token</button>
        </div>
        <p class="faint tok-help" id="tok-access-help">Read-only tokens can look at scans, findings, events and exports. An operator can also start, pause, stop and delete scans and mark false positives. Full access can also set API keys, change monitors, run health checks and push scans to the Cloud. None of them can manage tokens.</p>
      </form></div>
      <div class="panel" style="margin-top:12px">${
        list.length
          ? html`<table><thead><tr><th>Name</th><th>Token</th><th>Access</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>
            ${list.map(
              (t) => html`<tr class="keyrow" data-id="${t.id}">
                <td><b>${t.name}</b></td>
                <td><code>${t.prefix}…</code></td>
                <td>${ROLE_WORDS[roleOf(t)] || roleOf(t)}</td>
                <td title="${when(t.created)}">${ago(t.created)}</td>
                <td title="${when(t.last_used)}">${t.last_used ? ago(t.last_used) : html`<span class="faint">never</span>`}</td>
                <td class="num"><button class="btn sm danger" type="button" data-revoke aria-label="Revoke ${t.name}">Revoke</button></td>
              </tr>`
            )}</tbody></table>`
          : html`<div class="empty"><b>No named tokens</b>Make one above for a teammate, a dashboard or CI.</div>`
      }</div>`
  );
  $("#tok-new").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = { name: String(f.get("name") || "").trim(), role: String(f.get("role") || "read_only") };
    const btn = $("button", e.target);
    btn.disabled = true;
    try {
      const made = await api("/tokens", { method: "POST", body });
      await loadTokens();
      loadServerPanel();
      showToken(made, $("#tok-new input[name=name]"));
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
  $$("[data-revoke]", box).forEach((b) =>
    b.addEventListener("click", async () => {
      const t = list.find((x) => x.id === b.closest("tr").dataset.id);
      const ok = await confirmDialog(
        `Revoke ${t.name}?`,
        `Anything that uses this token (${t.prefix}…) is refused from now on. This cannot be undone.`,
        "Revoke"
      );
      if (!ok) return;
      try {
        await api("/tokens/" + encodeURIComponent(t.id), { method: "DELETE" });
        toast(`Token ${t.name} revoked`);
        await loadTokens();
        loadServerPanel();
        $("#tok-new input[name=name]")?.focus();
      } catch (err) {
        toast(err.message, "error");
      }
    })
  );
}

/** The new token, shown once, with how to use it. */
function showToken(t, opener) {
  const origin = location.origin;
  const d = document.createElement("dialog");
  d.className = "dialog tok-dialog";
  mount(
    d,
    html`<form method="dialog">
      <h2>Token for ${t.name}</h2>
      <p><b class="c-MEDIUM">Copy it now: it is not shown again.</b> The server keeps only a hash of it. If it is lost, revoke it and make another.</p>
      <label class="field-label" for="tok-value">${ROLE_WORDS[roleOf(t)] || roleOf(t)} token</label>
      <div class="row"><input class="input grow tok-value" id="tok-value" readonly value="${t.token}" spellcheck="false" autocomplete="off">
        <button type="button" class="btn" data-copy>Copy</button></div>
      <h3 style="margin:16px 0 6px">Use it</h3>
      <p class="tok-use">Send it in a header, <code>Authorization: Bearer ${t.token}</code>, or give it to the CLI:</p>
      <pre class="tok-cmd">spiderfootplus --server ${origin} --token ${t.token} scans</pre>
      <p class="tok-use">In a browser, paste it under Settings → Server token.</p>
      <div class="row end" style="margin-top:14px"><button class="btn" type="button" data-copy-cmd>Copy CLI command</button><button class="btn primary" value="done">Done</button></div>
    </form>`
  );
  // A stray click outside must not lose a token that is shown only once.
  showModal(d, { outsideCloses: false, opener });
  const box = $("#tok-value", d);
  box.focus();
  box.select();
  $("[data-copy]", d).addEventListener("click", () => copy(t.token, "Token copied"));
  $("[data-copy-cmd]", d).addEventListener("click", () =>
    copy(`spiderfootplus --server ${origin} --token ${t.token} scans`, "CLI command copied")
  );
  announce(`Token ${t.name} made. Copy it now: it is not shown again.`);
}
