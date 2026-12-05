// Unit tests for the web UI's shared helpers (static/ui/lib.js): the
// escaping template every page is built with, and the small formatters.
//
//   node --test crates/spiderfootplus-api/tests/ui/
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

// lib.js is written for the browser and served as a module by the server.
// Here it is loaded from its source text, with the few browser globals it
// touches at load stubbed out.
const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "..", "static", "ui", "lib.js"), "utf8");
const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};
const lib = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
const { html, raw, esc, mount, span, ago, duration, typeLabel, isLive, sevRank, SEVERITIES, debounce } = lib;

const text = (tpl) => mount({}, tpl).innerHTML;

test("interpolated values are escaped", () => {
  const evil = `<img src=x onerror="alert(1)">&'`;
  assert.equal(text(html`<p>${evil}</p>`), "<p>&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;</p>");
  // In an attribute too: the value cannot close the quote.
  const attr = text(html`<a title="${'" onmouseover="x'}">t</a>`);
  assert.ok(!attr.includes('" onmouseover="'), attr);
  assert.equal(esc(`a<b>"c"&'d'`), "a&lt;b&gt;&quot;c&quot;&amp;&#39;d&#39;");
});

test("nested templates and lists are not escaped twice", () => {
  const rows = ["a<b", "c&d"].map((v) => html`<li>${v}</li>`);
  assert.equal(text(html`<ul>${rows}</ul>`), "<ul><li>a&lt;b</li><li>c&amp;d</li></ul>");
  // A list inside a list, and plain strings in a list, which are escaped.
  assert.equal(text(html`<p>${[["<i>", html`<b>x</b>`], "&"]}</p>`), "<p>&lt;i&gt;<b>x</b>&amp;</p>");
});

test("nothing is written for null, undefined and false; 0 is written", () => {
  assert.equal(text(html`<p>${null}${undefined}${false}${0}${""}</p>`), "<p>0</p>");
  assert.equal(text(html`${true}`), "true");
  assert.equal(esc(null), "");
  assert.equal(esc(undefined), "");
});

test("raw() is the only way to pass markup through, and a plain string is never markup", () => {
  assert.equal(text(html`<p>${raw("<b>bold</b>")}</p>`), "<p><b>bold</b></p>");
  assert.equal(text("<b>plain</b>"), "&lt;b&gt;plain&lt;/b&gt;");
  // An object that merely looks like the template's result is still escaped.
  const fake = { s: "<script>alert(1)</script>", toString: () => "<script>alert(1)</script>" };
  assert.ok(!text(html`${fake}`).includes("<script>"));
});

test("spans of time read naturally", () => {
  assert.equal(span(0), "0s");
  assert.equal(span(59), "59s");
  assert.equal(span(60), "1m 0s");
  assert.equal(span(3725), "1h 2m");
  assert.equal(span(90000), "1d 1h");
  assert.equal(span(-5), "0s");
  assert.equal(span(undefined), "0s");
});

test("ago() and duration() cover each unit", () => {
  const back = (secs) => new Date(Date.now() - secs * 1000).toISOString();
  assert.equal(ago(""), "");
  assert.equal(ago(back(5)), "just now");
  assert.equal(ago(back(600)), "10m ago");
  assert.equal(ago(back(7200)), "2h ago");
  assert.equal(ago(back(86400 * 3)), "3d ago");
  assert.doesNotMatch(ago(back(86400 * 90)), /ago/);

  assert.equal(duration("", "2026-01-01T00:00:00Z"), "");
  assert.equal(duration("2026-01-01T00:00:00Z", "2026-01-01T00:00:42Z"), "42s");
  assert.equal(duration("2026-01-01T00:00:00Z", "2026-01-01T00:01:28Z"), "1m 28s");
  assert.equal(duration("2026-01-01T00:00:00Z", "2026-01-01T02:30:00Z"), "2h 30m");
  // An end before the start is not a negative time.
  assert.equal(duration("2026-01-01T00:01:00Z", "2026-01-01T00:00:00Z"), "0s");
});

test("statuses, severities and labels", () => {
  for (const s of ["RUNNING", "PAUSED", "CREATED", "STOPPING"]) assert.ok(isLive(s), s);
  for (const s of ["FINISHED", "ABORTED", "FAILED", "", undefined]) assert.ok(!isLive(s), String(s));
  assert.equal(typeLabel("AFFILIATE_INTERNET_NAME"), "affiliate internet name");
  const ranks = SEVERITIES.map(sevRank);
  assert.deepEqual([...ranks].sort((a, b) => a - b), ranks, "severities rank from the worst down");
  assert.equal(sevRank("critical"), sevRank("CRITICAL"));
  assert.ok(sevRank("NO SUCH") >= ranks.at(-1), "an unknown severity sorts last");
});

test("debounce runs once, with the last arguments", async () => {
  const calls = [];
  const f = debounce((v) => calls.push(v), 10);
  f(1);
  f(2);
  f(3);
  assert.deepEqual(calls, []);
  await new Promise((r) => setTimeout(r, 40));
  assert.deepEqual(calls, [3]);
});
