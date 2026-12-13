// Shared helpers: DOM, safe templating, the API client and formatting.
// Every value interpolated with `html` is escaped unless wrapped in raw().

export const $ = (s, root = document) => root.querySelector(s);
export const $$ = (s, root = document) => [...root.querySelectorAll(s)];

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

class Raw {
  constructor(s) {
    this.s = s;
  }
  toString() {
    return this.s;
  }
}
export const raw = (s) => new Raw(String(s));

function part(v) {
  if (v == null || v === false) return "";
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(part).join("");
  return esc(v);
}

/** Tagged template that escapes interpolations. Returns a Raw. */
export function html(strings, ...vals) {
  let out = strings[0];
  vals.forEach((v, i) => {
    out += part(v) + strings[i + 1];
  });
  return new Raw(out);
}

export function mount(el, tpl) {
  el.innerHTML = part(tpl);
  return el;
}

// ---- token ---------------------------------------------------------------

const TOKEN_KEY = "sfp_token";
export function getToken() {
  try {
    return localStorage.getItem(TOKEN_KEY) || localStorage.getItem("bs_token") || "";
  } catch {
    return "";
  }
}
export function setToken(t) {
  try {
    localStorage.setItem(TOKEN_KEY, t.trim());
    localStorage.removeItem("bs_token");
  } catch {
    /* storage blocked: the token lasts for this page only */
  }
  memToken = t.trim();
}
let memToken = getToken();
export const token = () => memToken;

// ---- API -----------------------------------------------------------------

export class ApiError extends Error {
  constructor(status, message, body = null) {
    super(message);
    this.status = status;
    // The JSON error body, for fields beyond `error` (e.g. `suggest`).
    this.body = body;
  }
}

export async function api(path, { method = "GET", body, raw: wantRaw = false } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (memToken) headers.Authorization = "Bearer " + memToken;
  let res;
  try {
    res = await fetch("/api" + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The server is not reachable. Is `spiderfootplus serve` running?");
  }
  if (res.status === 401) {
    window.dispatchEvent(new CustomEvent("sfp:auth"));
    throw new ApiError(401, "This server needs its API token. Add it in Settings.");
  }
  if (!res.ok) {
    let msg = "HTTP " + res.status;
    let errBody = null;
    try {
      errBody = await res.json();
      msg = errBody.error || msg;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg, errBody);
  }
  if (wantRaw) return res;
  return res.status === 204 ? null : res.json();
}

/** Download an export through fetch, so the bearer token is sent. */
export async function download(path, filename) {
  const res = await api(path, { raw: true });
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// ---- who is asking ----------------------------------------------------------
// GET /api/server says what the server runs with and who the token belongs
// to: "admin" (the server's own token), "full", "operator" or "read_only" (a named
// token), or "open" (--no-auth). Pages hide what the caller may not do; the
// server refuses it either way.

let server = null;
/** Fetch /api/server again (after sign-in, say) and tell the page. */
export async function loadServer() {
  try {
    server = await api("/server");
  } catch {
    server = null; // signed out, or an older server: assume nothing
  }
  window.dispatchEvent(new CustomEvent("sfp:caller"));
  return server;
}
export const serverInfo = () => server;
export const caller = () => server?.caller || null;
export const readOnly = () => caller() === "read_only";
export const READ_ONLY = "This token is read-only: it can look at scans but not start, change or delete anything.";
/** An operator's token runs scans; the server's settings are not its to change. */
export const operator = () => caller() === "operator";
export const OPERATOR = "This token is an operator's: it can run scans, but not change API keys, monitors or other settings of the server.";
/** The caller may look at the server's settings and not change them. */
export const noSettings = () => readOnly() || operator();
/** Why, for a tooltip. */
export const whyNot = () => (operator() ? OPERATOR : READ_ONLY);

/** A small note that stands in for write actions the caller's token cannot use. */
export const roNote = (what = "view only") =>
  html`<span class="tag ro" title="${whyNot()}">${operator() ? "Operator" : "Read-only"} · ${what}</span>`;

// ---- cached reference data --------------------------------------------------

const cache = new Map();
export function once(key, fn) {
  if (!cache.has(key)) {
    cache.set(
      key,
      fn().catch((e) => {
        cache.delete(key);
        throw e;
      })
    );
  }
  return cache.get(key);
}
export const forget = (key) => cache.delete(key);

export const modules = () => once("modules", () => api("/modules"));
export const rules = () =>
  once("rules", async () => new Map((await api("/rules")).map((r) => [r.id, r])));
export const eventTypes = () =>
  once("types", async () => new Map((await api("/event-types")).map((t) => [t.name, t])));

// ---- formatting --------------------------------------------------------------

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const sevRank = (s) => {
  const i = SEVERITIES.indexOf(String(s).toUpperCase());
  return i < 0 ? SEVERITIES.length : i;
};

export const fmt = (n) => Number(n || 0).toLocaleString();

/** A local date and time, for a title next to ago(). */
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");

/** "3d 4h", "2h 5m", "4m 10s": a span of seconds. */
export function span(secs) {
  const s = Math.max(0, Math.round(secs || 0));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
  if (s < 86400) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
  return Math.floor(s / 86400) + "d " + Math.floor((s % 86400) / 3600) + "h";
}

export function ago(iso) {
  if (!iso) return "";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 45) return "just now";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  if (s < 86400 * 30) return Math.round(s / 86400) + "d ago";
  return new Date(iso).toLocaleDateString();
}

export function duration(a, b) {
  if (!a) return "";
  const s = Math.max(0, ((b ? new Date(b) : new Date()) - new Date(a)) / 1000);
  if (s < 60) return Math.round(s) + "s";
  if (s < 3600) return Math.floor(s / 60) + "m " + Math.round(s % 60) + "s";
  return Math.floor(s / 3600) + "h " + Math.round((s % 3600) / 60) + "m";
}

export const typeLabel = (t) => String(t).toLowerCase().replace(/_/g, " ");

// A scan is live until it reaches FINISHED, ABORTED or FAILED; STOPPING is
// still live (modules are winding down and the server refuses delete and push).
export const isLive = (status) =>
  status === "RUNNING" || status === "PAUSED" || status === "CREATED" || status === "STOPPING";

// ---- small UI pieces ------------------------------------------------------------

export function toast(message, kind = "info") {
  const el = document.createElement("div");
  el.className = "toast " + kind;
  // #toasts is a polite live region; errors interrupt.
  if (kind === "error") el.setAttribute("role", "alert");
  el.textContent = message;
  $("#toasts").append(el);
  setTimeout(() => el.classList.add("out"), 3600);
  setTimeout(() => el.remove(), 4000);
}

/** Say something to screen readers through the page's polite status line. */
export function announce(message) {
  const el = $("#sr-status");
  if (!el) return;
  // Clear first, so the same words said twice are announced twice.
  el.textContent = "";
  setTimeout(() => (el.textContent = message), 60);
}

export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/**
 * Copy text to the clipboard. The Clipboard API needs a secure context
 * (https or localhost); elsewhere fall back to a selected text box the user
 * copies from, so the text is never lost.
 */
export async function copy(text, what = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    toast(what);
    return true;
  } catch {
    /* blocked or not a secure context */
  }
  const d = document.createElement("dialog");
  d.className = "dialog";
  mount(
    d,
    html`<form method="dialog">
      <h2>Copy this</h2>
      <p>The browser did not allow clipboard access. The text is selected: press Ctrl+C (⌘C on a Mac).</p>
      <textarea class="input copybox" readonly rows="3" spellcheck="false" aria-label="Text to copy">${text}</textarea>
      <div class="row end" style="margin-top:14px"><button class="btn">Done</button></div>
    </form>`
  );
  showModal(d);
  const box = $("textarea", d);
  box.focus();
  box.select();
  return false;
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

let dialogSeq = 0;

/**
 * Open a <dialog> as a modal. The page behind it is inert, focus moves into
 * it, Tab and Shift+Tab cycle inside it, Escape or a click outside closes it,
 * and focus goes back to `opener` (by default whatever had focus). Every
 * overlay in the UI goes through here. Returns a function that closes it.
 */
export function showModal(d, { opener = document.activeElement, onClose, outsideCloses = true } = {}) {
  d.setAttribute("role", "dialog");
  d.setAttribute("aria-modal", "true");
  const title = d.querySelector("[data-title], h1, h2, h3");
  if (title) {
    title.id ||= "dialog-title-" + ++dialogSeq;
    d.setAttribute("aria-labelledby", title.id);
  }
  d.addEventListener("keydown", (e) => {
    if (e.key !== "Tab") return;
    const items = $$(FOCUSABLE, d).filter((x) => x.getClientRects().length);
    if (!items.length) return e.preventDefault();
    const first = items[0];
    const last = items[items.length - 1];
    const at = document.activeElement;
    if (e.shiftKey && (at === first || !d.contains(at))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (at === last || !d.contains(at))) {
      e.preventDefault();
      first.focus();
    }
  });
  if (outsideCloses) {
    // A click on the backdrop lands on the <dialog> itself, outside its box.
    d.addEventListener("click", (e) => {
      if (e.target !== d) return;
      const r = d.getBoundingClientRect();
      const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
      if (!inside) d.close();
    });
  }
  let restore = true;
  d.addEventListener(
    "close",
    () => {
      onClose?.(d.returnValue);
      d.remove();
      if (restore) (opener?.isConnected ? opener : $("#main"))?.focus();
    },
    { once: true }
  );
  if (!d.isConnected) document.body.append(d);
  d.showModal();
  return ({ restoreFocus = true } = {}) => {
    restore = restoreFocus;
    if (d.open) d.close();
    else d.remove();
  };
}

/** A confirm dialog that resolves true/false. */
export function confirmDialog(title, body, action = "Confirm") {
  return new Promise((resolve) => {
    const d = document.createElement("dialog");
    d.className = "dialog";
    mount(
      d,
      html`<form method="dialog">
        <h2>${title}</h2>
        <p>${body}</p>
        <div class="row end">
          <button value="no" class="btn">Cancel</button>
          <button value="yes" class="btn danger">${action}</button>
        </div>
      </form>`
    );
    showModal(d, { onClose: (v) => resolve(v === "yes") });
  });
}

/** Run fn at most once per animation frame; calls in between are merged. */
export function perFrame(fn) {
  let queued = false;
  return () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      fn();
    });
  };
}

export const debounce = (fn, ms = 150) => {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
};
