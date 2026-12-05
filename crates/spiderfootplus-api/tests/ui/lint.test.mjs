// Static checks on the web UI's source. The UI has no build step and no
// dependencies, so these are plain reads of the files:
//
//   node --test crates/spiderfootplus-api/tests/ui/
//
// They hold the rules the page relies on: every script parses and imports
// only what exists, markup is built with the escaping `html` template, and
// nothing needs more than the page's content security policy allows.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const STATIC = join(here, "..", "..", "static");
const UI = join(STATIC, "ui");
const scripts = readdirSync(UI).filter((f) => f.endsWith(".js")).sort();
const read = (name) => readFileSync(join(UI, name), "utf8");
const index = readFileSync(join(STATIC, "index.html"), "utf8");

/** Source with comments and the contents of quoted strings blanked, so a
 *  rule about code does not trip on prose. Template literals are kept (they
 *  hold markup), and the code inside their `${…}` is read as code. */
function code(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  // What encloses the current position: "`" inside a template's text, or the
  // number of open braces of a `${…}` expression.
  const stack = [];
  const inText = () => stack.at(-1) === "`";
  while (i < n) {
    const c = src[i];
    const two = src.slice(i, i + 2);
    if (inText()) {
      if (c === "\\") {
        out += two;
        i += 2;
      } else if (c === "`") {
        stack.pop();
        out += c;
        i++;
      } else if (two === "${") {
        stack.push(0);
        out += two;
        i += 2;
      } else {
        out += c;
        i++;
      }
    } else if (two === "//") {
      while (i < n && src[i] !== "\n") i++;
    } else if (two === "/*") {
      const close = src.indexOf("*/", i + 2);
      const stop = close < 0 ? n : close + 2;
      out += src.slice(i, stop).replace(/[^\n]/g, " ");
      i = stop;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      out += c + " ".repeat(Math.max(0, j - i - 1)) + c;
      i = j + 1;
    } else if (c === "`") {
      stack.push("`");
      out += c;
      i++;
    } else {
      if (stack.length && c === "{") stack[stack.length - 1]++;
      if (stack.length && c === "}") {
        if (stack.at(-1) === 0) stack.pop();
        else stack[stack.length - 1]--;
      }
      out += c;
      i++;
    }
  }
  return out;
}

/** Names a module exports. */
function exportsOf(src) {
  const names = new Set();
  for (const m of src.matchAll(/^export\s+(?:async\s+)?(?:function\*?|const|let|class)\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(m[1]);
  }
  for (const m of src.matchAll(/^export\s*\{([^}]*)\}/gm)) {
    for (const part of m[1].split(",")) {
      const name = part.trim().split(/\s+as\s+/).pop();
      if (name) names.add(name);
    }
  }
  return names;
}

/** Static imports of a module: [{ from, names }]. */
function importsOf(src) {
  const found = [];
  for (const m of src.matchAll(/^import\s*\{([^}]*)\}\s*from\s*"([^"]+)";?/gm)) {
    const names = m[1]
      .split(",")
      .map((p) => p.trim().split(/\s+as\s+/)[0])
      .filter(Boolean);
    found.push({ from: m[2], names });
  }
  return found;
}

test("every script parses", () => {
  assert.ok(scripts.length >= 5, "found the UI's scripts");
  for (const name of scripts) {
    // theme.js is a classic script (it runs before first paint); the rest
    // are modules. --check reads .js as a module only inside a package that
    // says so, so the module files are checked as .mjs through stdin.
    const args = name === "theme.js" ? ["--check", join(UI, name)] : ["--input-type=module", "--check"];
    const input = name === "theme.js" ? undefined : read(name);
    try {
      execFileSync(process.execPath, args, { input, stdio: ["pipe", "pipe", "pipe"] });
    } catch (e) {
      assert.fail(`${name}: ${String(e.stderr || e.message).trim()}`);
    }
  }
});

test("imports name files and exports that exist", () => {
  for (const name of scripts) {
    const src = read(name);
    for (const { from, names } of importsOf(src)) {
      assert.match(from, /^\.\/[\w.-]+\.js$/, `${name}: import "${from}" must be a sibling file`);
      const file = from.slice(2);
      assert.ok(existsSync(join(UI, file)), `${name}: ${from} does not exist`);
      const offered = exportsOf(read(file));
      for (const n of names) {
        assert.ok(offered.has(n), `${name}: ${from} does not export ${n}`);
      }
    }
    // Nothing is loaded from another origin, and nothing by a bare name.
    assert.doesNotMatch(src, /^import\s+[^;]*from\s*"(?!\.\/)/m, `${name}: import from outside the UI`);
    assert.doesNotMatch(code(src), /\bimport\s*\(/, `${name}: dynamic import`);
  }
});

test("imported names are used", () => {
  for (const name of scripts) {
    const src = read(name);
    const body = code(src.replace(/^import\s*\{[^}]*\}\s*from\s*"[^"]+";?/gm, ""));
    for (const { from, names } of importsOf(src)) {
      for (const n of names) {
        const local = n.replace(/[$]/g, "\\$&");
        const used = new RegExp(`(^|[^\\w$.])${local}(?![\\w$])`).test(body);
        assert.ok(used, `${name}: ${n} is imported from ${from} and never used`);
      }
    }
  }
});

test("markup is only written through the escaping template", () => {
  const SINKS = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write(ln)?|srcdoc)\b/g;
  for (const name of scripts) {
    const src = code(read(name));
    const hits = [...src.matchAll(SINKS)].map((m) => m[0]);
    // The one place markup reaches the page: mount() in lib.js, which takes
    // what the `html` template produced.
    const allowed = name === "lib.js" ? ["innerHTML"] : [];
    assert.deepEqual(hits, allowed, `${name}: writes markup directly`);
    assert.doesNotMatch(src, /\beval\s*\(|\bnew\s+Function\b/, `${name}: runs text as code`);
    assert.doesNotMatch(src, /\bset(Timeout|Interval)\s*\(\s*[`"']/, `${name}: timer given a string`);
    // A template literal that starts with a tag is markup, so it must be
    // tagged `html` (which escapes what is interpolated).
    for (const m of src.matchAll(/([\w$]*)`\s*<[a-zA-Z!/]/g)) {
      const line = src.slice(0, m.index).split("\n").length;
      assert.equal(m[1], "html", `${name}:${line}: markup in a template that is not html\`…\``);
    }
  }
  const lib = read("lib.js");
  assert.match(lib, /el\.innerHTML = part\(tpl\)/, "mount() escapes through part()");
  assert.match(lib, /return esc\(v\);/, "part() escapes plain values");
});

test("nothing needs more than the content security policy allows", () => {
  // The policy: scripts and styles from this origin only, no inline script.
  for (const name of scripts) {
    const src = read(name);
    // Inline handlers (onclick="…") are inline script.
    assert.doesNotMatch(src, /\son[a-z]+\s*=\s*["'$]/, `${name}: inline event handler in markup`);
    assert.doesNotMatch(src, /javascript:/i, `${name}: javascript: URL`);
    // Scripts, styles, images, frames and fonts come from this origin.
    assert.doesNotMatch(
      src,
      /<(script|link|img|iframe|video|audio|source)\b[^>]*\b(src|href)\s*=\s*["']?(https?:)?\/\//i,
      `${name}: loads a resource from another origin`,
    );
    // The API is called through api(), which adds the token and the /api prefix.
    if (name !== "lib.js") {
      assert.doesNotMatch(code(src), /\bfetch\s*\(/, `${name}: calls fetch() directly instead of api()`);
      assert.doesNotMatch(code(src), /\bXMLHttpRequest\b/, `${name}: uses XMLHttpRequest`);
    }
  }
  for (const m of index.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
    assert.match(m[1], /\bsrc="\/ui\/[\w.-]+"/, "index.html: a script without a same-origin src");
    assert.equal(m[2].trim(), "", "index.html: inline script");
  }
  assert.doesNotMatch(index, /\son[a-z]+\s*=/, "index.html: inline event handler");
  assert.doesNotMatch(index, /(src|href)="(https?:)?\/\//, "index.html: resource from another origin");
});

test("index.html loads files that exist, and has the elements the scripts look up", () => {
  for (const m of index.matchAll(/(?:src|href)="\/ui\/([^"]+)"/g)) {
    assert.ok(existsSync(join(UI, m[1])), `index.html: /ui/${m[1]} does not exist`);
  }
  // Elements app.js reaches by id at load, before any page is drawn.
  const app = read("app.js");
  const ids = new Set([...index.matchAll(/\bid="([\w-]+)"/g)].map((m) => m[1]));
  const atLoad = [...app.matchAll(/^\$\("#([\w-]+)"\)\.addEventListener/gm)].map((m) => m[1]);
  assert.ok(atLoad.length > 0);
  for (const id of ["main", ...atLoad]) {
    assert.ok(ids.has(id), `app.js uses #${id} at load, which index.html does not have`);
  }
  assert.match(index, /<html lang="en"/, "the page states its language");
  assert.match(index, /<main\b[^>]*id="main"/, "the page has a main landmark");
});

test("every stylesheet rule set closes", () => {
  const css = readFileSync(join(UI, "app.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  let depth = 0;
  for (const ch of css) {
    if (ch === "{") depth++;
    if (ch === "}") depth--;
    assert.ok(depth >= 0, "app.css: a } without its {");
  }
  assert.equal(depth, 0, "app.css: a { is never closed");
  assert.doesNotMatch(css, /@import|url\(\s*["']?(https?:)?\/\//, "app.css: loads from another origin");
});
