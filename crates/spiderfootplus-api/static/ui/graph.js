// Relationship graph on a canvas: each event is a node, linked to the event it
// was derived from. Filters by type, search, grouping of repeated leaves into
// one node, a findings-only view, and focus on one event. The same graph can
// be read as a list (a table in tree order) with a text summary, for screen
// readers and keyboard use.
//
// The canvas is drawn only when something changed (layout moving, pointer,
// camera, filters), never while the browser tab is hidden. During a live scan
// new events are folded in at most every LIVE_EVERY ms (longer when a
// rebuild is slow); nodes already placed stay still while the new ones find
// their place, and a large graph is redrawn at most ten times a second while
// that settles. With reduced motion the layout settles before it is shown
// instead of animating.
import { $, html, mount, typeLabel, debounce, fmt, reducedMotion } from "./lib.js";

const MAX_NODES = 2500;
const GROUP_MIN = 5; // leaves of one type under one parent before they are grouped
const LIST_PAGE = 500; // rows the list view adds at a time
const LIVE_EVERY = 2000; // ms between rebuilds while a scan streams events
const LIVE_SHARE = 25; // ...and at least this many times the last rebuild took
const BIG = 300; // nodes above which live settling draws at most every DRAW_EVERY ms
const DRAW_EVERY = 100;
const CROWD = 32; // a crowded grid cell repels through a sample of this many nodes
const PRESETTLE_MS = 150; // layout work done before the first frame is shown
const PALETTE = [
  "#7aa2ff", "#4cc38a", "#f5c542", "#c084fc", "#38bdf8", "#f472b6",
  "#a3e635", "#fb923c", "#2dd4bf", "#e879f9", "#94a3b8", "#facc15",
];

let G = null; // the live graph instance

export function stopGraph() {
  if (!G) return;
  G.alive = false;
  cancelAnimationFrame(G.raf);
  G.cleanup.forEach((f) => f());
  G = null;
}

/**
 * New events from a live scan (already appended to the events array).
 * Returns false when no graph is drawn yet (it had no events), so the caller
 * can draw one.
 */
export function updateGraph(added) {
  if (!G) return false;
  G.update(added);
  return true;
}

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const riskColor = (r) => (r >= 75 ? css("--critical") : r >= 50 ? css("--high") : r >= 25 ? css("--medium") : css("--low"));

export function drawGraph(box, { events, types, focus, onOpen }) {
  stopGraph();
  if (!events.length) {
    mount(box, html`<div class="empty"><b>No events</b>The graph fills in as the scan finds things.</div>`);
    return;
  }

  // ---- static data ----
  const byId = new Map(events.map((e) => [e.id, e]));
  const counts = new Map();
  events.forEach((e) => counts.set(e.event_type, (counts.get(e.event_type) || 0) + 1));
  // ROOT (the target) is always drawn, so it is not a filter option.
  const typeList = [...counts].sort((a, b) => b[1] - a[1]).map(([t]) => t).filter((t) => t !== "ROOT");
  const colorOf = new Map(typeList.map((t, i) => [t, PALETTE[i % PALETTE.length]]));
  const isRaw = (t) => types.get(t)?.raw === true;

  // ---- view state ----
  const st = {
    hidden: new Set(typeList.filter(isRaw)),
    group: true,
    findingsOnly: false,
    expanded: new Set(), // group keys the user opened
    q: "",
    selected: null,
    hover: null,
    list: false, // the list view instead of the canvas
    listShown: LIST_PAGE,
  };

  mount(
    box,
    html`<div class="graph-layout">
      <div class="panel graph-side">
        <div class="ph"><input class="input" id="gq" type="search" placeholder="Search nodes" aria-label="Search nodes"></div>
        <label class="check"><input type="checkbox" id="g-group" checked><span class="l">Group repeated leaves</span></label>
        <label class="check"><input type="checkbox" id="g-find"><span class="l">Only paths to risky events</span></label>
        <div class="ph" style="border-top:1px solid var(--line)"><b class="grow" id="g-types-h">Types</b>
          <button class="btn sm ghost" id="g-all" aria-label="Show all types">All</button><button class="btn sm ghost" id="g-none" aria-label="Hide all types">None</button></div>
        <div class="list" id="g-types" role="group" aria-labelledby="g-types-h"></div>
      </div>
      <div class="graph-stage" id="g-stage">
        <canvas id="g-canvas" role="img" tabindex="0" aria-label="Relationship graph" aria-describedby="g-summary g-keys"></canvas>
        <p class="sr-only" id="g-summary"></p>
        <p class="sr-only" id="g-keys">Arrow keys pan, plus and minus zoom, F fits the graph to the view. Show as list reads the same graph as a table.</p>
        <div class="graph-list hidden" id="g-list"></div>
        <div class="graph-tools">
          <button class="btn sm" id="g-view" aria-pressed="false">Show as list</button>
          <button class="btn sm" id="g-fit" title="Fit to view">Fit</button>
          <button class="btn sm" id="g-in" aria-label="Zoom in">+</button>
          <button class="btn sm" id="g-out" aria-label="Zoom out">−</button>
          <button class="btn sm" id="g-run">Pause layout</button>
        </div>
        <div class="graph-info hidden" id="g-info"></div>
        <div class="graph-tip hidden" id="g-tip" aria-hidden="true"></div>
        <div class="graph-note" id="g-note"></div>
      </div>
    </div>`
  );

  // Redraw something without losing keyboard focus inside it.
  const keepFocus = (el, attr, paint) => {
    const at = document.activeElement;
    const key = el.contains(at) ? at.getAttribute(attr) : null;
    paint();
    if (key != null) el.querySelector(`[${attr}="${CSS.escape(key)}"]`)?.focus();
  };
  const drawTypes = () =>
    keepFocus($("#g-types"), "data-t", () =>
      mount(
        $("#g-types"),
        typeList.map(
          (t) => html`<label class="check" title="${t}${isRaw(t) ? " (raw data, hidden by default)" : ""}"><input type="checkbox" data-t="${t}" ${st.hidden.has(t) ? "" : "checked"}>
            <span class="swatch" style="background:${colorOf.get(t)}"></span><span class="l">${typeLabel(t)}</span><span class="n">${fmt(counts.get(t))}</span></label>`
        )
      )
    );
  drawTypes();

  const canvas = $("#g-canvas");
  const ctx = canvas.getContext("2d");
  const stage = $("#g-stage");
  let W = 0;
  let H = 0;
  const dpr = () => window.devicePixelRatio || 1;
  const resize = () => {
    W = stage.clientWidth;
    H = stage.clientHeight;
    canvas.width = W * dpr();
    canvas.height = H * dpr();
  };
  resize();

  const cam = { x: W / 2, y: H / 2, s: 1 };
  const pos = new Map(); // node key -> {x,y,vx,vy,pin}
  let nodes = [];
  let edges = [];
  let adj = new Map();
  let alpha = 1;
  let running = true;
  let truncated = 0;
  const reduce = reducedMotion();
  // After a live rebuild only the new nodes move ("still" marks the others)
  // until the user drags a node, restarts the layout or the graph is rebuilt.
  let settlingLive = false;
  function thaw() {
    if (!settlingLive) return;
    settlingLive = false;
    for (const p of pos.values()) p.still = false;
  }

  // ---- build the visible graph ----
  let lastBuild = 0;
  let buildCost = 0;
  function build({ soft = false } = {}) {
    lastBuild = performance.now();
    const visible = (e) => !st.hidden.has(e.event_type) || e.event_type === "ROOT";
    let keep = events.filter(visible);
    if (st.findingsOnly) {
      const want = new Set();
      for (const e of events) {
        if (e.risk > 0) {
          let c = e;
          while (c && !want.has(c.id)) {
            want.add(c.id);
            c = c.source_id && byId.get(c.source_id);
          }
        }
      }
      keep = keep.filter((e) => want.has(e.id));
    }
    const keepSet = new Set(keep.map((e) => e.id));
    // Nearest visible ancestor, so hiding a type does not break the tree.
    const parentOf = (e) => {
      let p = e.source_id && byId.get(e.source_id);
      let guard = 0;
      while (p && !keepSet.has(p.id) && guard++ < 64) p = p.source_id && byId.get(p.source_id);
      return p && keepSet.has(p.id) ? p.id : null;
    };
    const parent = new Map(keep.map((e) => [e.id, parentOf(e)]));
    const hasKid = new Set([...parent.values()].filter(Boolean));

    // Group leaves of one type under one parent.
    const groups = new Map();
    if (st.group) {
      for (const e of keep) {
        if (hasKid.has(e.id) || !parent.get(e.id)) continue;
        const k = parent.get(e.id) + "|" + e.event_type;
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(e);
      }
      for (const [k, list] of groups) if (list.length < GROUP_MIN || st.expanded.has(k)) groups.delete(k);
    }
    const grouped = new Map();
    for (const [k, list] of groups) list.forEach((e) => grouped.set(e.id, k));

    let list = [];
    for (const e of keep) {
      if (grouped.has(e.id)) continue;
      list.push({ key: e.id, ev: e, type: e.event_type, risk: e.risk, label: String(e.data), parent: parent.get(e.id) });
    }
    for (const [k, members] of groups) {
      const [pid, type] = k.split("|");
      list.push({
        key: "g:" + k,
        group: k,
        members,
        type,
        risk: members.reduce((r, m) => Math.max(r, m.risk), 0),
        label: members.length + " × " + typeLabel(type),
        parent: pid,
      });
    }
    // Cap: keep the root, risky events and inner nodes first.
    truncated = 0;
    if (list.length > MAX_NODES) {
      for (const n of list) n.score = (n.ev && !n.ev.source_id ? 4 : 0) + (n.risk > 0 ? 3 : 0) + (hasKid.has(n.key) ? 2 : 0) + (n.group ? 1 : 0);
      list.sort((a, b) => b.score - a.score);
      truncated = list.length - MAX_NODES;
      list = list.slice(0, MAX_NODES);
    }
    const index = new Map(list.map((n, i) => [n.key, i]));
    edges = [];
    adj = new Map(list.map((n) => [n.key, new Set()]));
    list.forEach((n, i) => {
      if (n.parent && index.has(n.parent)) {
        edges.push([index.get(n.parent), i]);
        adj.get(n.key).add(n.parent);
        adj.get(n.parent).add(n.key);
      }
    });
    // Keep positions; new nodes start next to their parent. A live rebuild
    // holds the nodes already placed still; any other rebuild frees them all.
    if (!soft) thaw();
    settlingLive = soft || settlingLive;
    list.forEach((n) => {
      if (!pos.has(n.key)) {
        const p = n.parent && pos.get(n.parent);
        const a = Math.random() * Math.PI * 2;
        const r = p ? 30 : 200 * Math.random();
        pos.set(n.key, { x: (p ? p.x : 0) + Math.cos(a) * r, y: (p ? p.y : 0) + Math.sin(a) * r, vx: 0, vy: 0, pin: false, still: false });
      } else if (soft) pos.get(n.key).still = true;
      n.p = pos.get(n.key);
      n.deg = adj.get(n.key).size;
    });
    nodes = list;
    // A live rebuild nudges the layout so new nodes find a place without
    // shaking the ones already settled.
    alpha = Math.max(alpha, soft ? 0.3 : 0.6);
    running = true;
    $("#g-run").textContent = "Pause layout";
    $("#g-note").textContent =
      `${fmt(nodes.length)} nodes · ${fmt(edges.length)} links · ${fmt(events.length)} events` +
      (truncated ? ` · ${fmt(truncated)} not drawn (hide types to see them)` : "");
    describe();
    if (st.list) renderList();
    buildCost = performance.now() - lastBuild;
    kick();
  }

  // ---- text alternative ----
  // Node and link counts by type, for the canvas's description and the top of
  // the list view.
  function summary() {
    const byType = new Map();
    for (const n of nodes) byType.set(n.type, (byType.get(n.type) || 0) + (n.group ? n.members.length : 1));
    const linkTypes = new Map();
    for (const [a, b] of edges) {
      const k = typeLabel(nodes[a].type) + " to " + typeLabel(nodes[b].type);
      linkTypes.set(k, (linkTypes.get(k) || 0) + 1);
    }
    const top = (m, n = 8) => {
      const all = [...m].sort((a, b) => b[1] - a[1]);
      const shown = all.slice(0, n).map(([k, c]) => `${k} ${fmt(c)}`);
      if (all.length > n) shown.push(`${all.length - n} more`);
      return shown.join(", ");
    };
    return {
      byType,
      linkTypes,
      text:
        `${fmt(nodes.length)} nodes and ${fmt(edges.length)} links, drawn from ${fmt(events.length)} events.` +
        (truncated ? ` ${fmt(truncated)} more are not drawn.` : "") +
        (byType.size ? ` Events by type: ${top(new Map([...byType].map(([t, c]) => [typeLabel(t), c])))}.` : "") +
        (linkTypes.size ? ` Links by type: ${top(linkTypes)}.` : ""),
    };
  }
  function describe() {
    $("#g-summary").textContent = summary().text;
  }

  // The graph as a table in tree order: each row is a drawn node, indented
  // under the node it was found from.
  function renderList() {
    const box = $("#g-list");
    const { text } = summary();
    const kidsOf = new Map();
    const keys = new Set(nodes.map((n) => n.key));
    const roots = [];
    for (const n of nodes) {
      if (n.parent && keys.has(n.parent)) {
        if (!kidsOf.has(n.parent)) kidsOf.set(n.parent, []);
        kidsOf.get(n.parent).push(n);
      } else roots.push(n);
    }
    const order = [];
    const seen = new Set();
    const walk = (n, depth) => {
      // Iterative, so a deep chain cannot overflow the stack.
      const stack = [[n, depth]];
      while (stack.length) {
        const [m, d] = stack.pop();
        if (seen.has(m.key)) continue;
        seen.add(m.key);
        order.push([m, d]);
        const ks = kidsOf.get(m.key) || [];
        for (let i = ks.length - 1; i >= 0; i--) stack.push([ks[i], d + 1]);
      }
    };
    roots.forEach((r) => walk(r, 0));
    const byKey = new Map(nodes.map((n) => [n.key, n]));
    const rows = order.slice(0, st.listShown);
    keepFocus(box, "data-ev", () => mount(
      box,
      html`<p class="graph-sum">${text}</p>
      <table class="graph-table"><caption class="sr-only">Graph nodes in tree order</caption>
        <thead><tr><th>Type</th><th>Data</th><th>Found from</th><th>Module</th><th class="num">Risk</th></tr></thead>
        <tbody>${rows.map(([n, d]) => {
          const p = n.parent && byKey.get(n.parent);
          const data = n.group ? n.members.slice(0, 3).map((m) => String(m.data).slice(0, 60)).join(", ") + (n.members.length > 3 ? ", …" : "") : n.label.slice(0, 300);
          return html`<tr class="${n.ev ? "click" : ""}" ${n.ev ? html`data-ev="${n.ev.id}" tabindex="0"` : ""}>
            <td class="type"><span class="swatch" style="background:${colorOf.get(n.type) || "var(--fg)"}"></span> ${n.group ? `${n.members.length} × ${typeLabel(n.type)}` : typeLabel(n.type)}</td>
            <td class="data" style="padding-left:${10 + Math.min(d, 12) * 14}px">${data}</td>
            <td class="data faint">${p ? `${typeLabel(p.type)}: ${p.label.slice(0, 80)}` : "—"}</td>
            <td class="type">${n.ev ? n.ev.module : ""}</td>
            <td class="num">${n.risk || ""}</td></tr>`;
        })}</tbody></table>
      ${order.length > rows.length ? html`<div class="row" style="padding:10px"><button class="btn sm" id="g-more">Show ${fmt(Math.min(LIST_PAGE, order.length - rows.length))} more</button><span class="faint">${fmt(order.length - rows.length)} not shown</span></div>` : ""}`
    ));
  }
  $("#g-list").addEventListener("click", (e) => {
    if (e.target.closest("#g-more")) {
      st.listShown += LIST_PAGE;
      renderList();
      return;
    }
    const tr = e.target.closest("tr[data-ev]");
    if (tr) onOpen(tr.dataset.ev);
  });
  $("#g-list").addEventListener("keydown", (e) => {
    const tr = e.target.closest("tr[data-ev]");
    if (!tr || (e.key !== "Enter" && e.key !== " ")) return;
    e.preventDefault(); // so the key does not also press the drawer's Close button
    onOpen(tr.dataset.ev);
  });
  function setList(on) {
    st.list = on;
    st.listShown = LIST_PAGE;
    $("#g-view").setAttribute("aria-pressed", String(on));
    $("#g-view").textContent = on ? "Show as graph" : "Show as list";
    $("#g-list").classList.toggle("hidden", !on);
    canvas.classList.toggle("hidden", on);
    // The canvas's own description would repeat the list's summary.
    for (const id of ["#g-fit", "#g-in", "#g-out", "#g-run", "#g-note", "#g-summary", "#g-keys"]) $(id).classList.toggle("hidden", on);
    if (on) {
      st.selected = null;
      showInfo();
      renderList();
    } else kick();
  }

  // ---- layout: springs plus grid-bucketed repulsion ----
  // A crowded cell (a fresh graph starts packed around its root) would make a
  // step quadratic, so it repels through an evenly spaced sample of CROWD
  // nodes, weighted to the same total; the sample shifts every step.
  let ticks = 0;
  function step() {
    const K = 46;
    const cell = 140;
    const grid = new Map();
    for (const n of nodes) {
      const k = Math.floor(n.p.x / cell) + "," + Math.floor(n.p.y / cell);
      if (!grid.has(k)) grid.set(k, []);
      grid.get(k).push(n);
    }
    ticks++;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.p.still) continue; // still nodes push others away but do not move
      const cx = Math.floor(n.p.x / cell);
      const cy = Math.floor(n.p.y / cell);
      let fx = 0;
      let fy = 0;
      for (let dx = -1; dx <= 1; dx++)
        for (let dy = -1; dy <= 1; dy++) {
          const b = grid.get(cx + dx + "," + (cy + dy));
          if (!b) continue;
          const stride = b.length > CROWD ? Math.ceil(b.length / CROWD) : 1;
          for (let j = (i + ticks) % stride; j < b.length; j += stride) {
            const m = b[j];
            if (m === n) continue;
            let ddx = n.p.x - m.p.x;
            let ddy = n.p.y - m.p.y;
            let d2 = ddx * ddx + ddy * ddy;
            if (d2 < 0.01) {
              ddx = Math.random() - 0.5;
              ddy = Math.random() - 0.5;
              d2 = 0.25;
            }
            if (d2 > cell * cell) continue;
            const f = (K * K * stride) / d2;
            const d = Math.sqrt(d2);
            fx += (ddx / d) * f;
            fy += (ddy / d) * f;
          }
        }
      n.p.vx += fx * 0.06 * alpha;
      n.p.vy += fy * 0.06 * alpha;
      n.p.vx -= n.p.x * 0.002 * alpha;
      n.p.vy -= n.p.y * 0.002 * alpha;
    }
    for (const [a, b] of edges) {
      const A = nodes[a].p;
      const B = nodes[b].p;
      const dx = B.x - A.x;
      const dy = B.y - A.y;
      const d = Math.hypot(dx, dy) || 0.01;
      const rest = nodes[b].group ? K * 1.6 : K;
      const f = (d - rest) * 0.05 * alpha;
      const ux = (dx / d) * f;
      const uy = (dy / d) * f;
      A.vx += ux;
      A.vy += uy;
      B.vx -= ux;
      B.vy -= uy;
    }
    for (const n of nodes) {
      if (n.p.pin || n.p.still) {
        n.p.vx = n.p.vy = 0;
        continue;
      }
      n.p.vx *= 0.6;
      n.p.vy *= 0.6;
      const sp = Math.hypot(n.p.vx, n.p.vy);
      if (sp > 30) {
        n.p.vx *= 30 / sp;
        n.p.vy *= 30 / sp;
      }
      n.p.x += n.p.vx;
      n.p.y += n.p.vy;
    }
    alpha *= 0.985;
  }

  // ---- drawing ----
  const radius = (n) => (n.group ? 6 + Math.min(10, Math.sqrt(n.members.length)) : n.ev && !n.ev.source_id ? 9 : Math.min(9, 3.2 + Math.sqrt(n.deg)));
  const matches = (n) => {
    if (!st.q) return false;
    const q = st.q;
    if (n.group) return n.members.some((m) => String(m.data).toLowerCase().includes(q));
    return n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q);
  };

  function draw() {
    const fg = css("--fg");
    const line = css("--line-strong");
    const bg = css("--bg");
    const mono = css("--mono");
    const r = dpr();
    ctx.setTransform(r, 0, 0, r, 0, 0);
    ctx.clearRect(0, 0, W, H);
    ctx.save();
    ctx.translate(cam.x, cam.y);
    ctx.scale(cam.s, cam.s);
    const focusKey = st.selected || st.hover;
    const near = focusKey ? new Set([focusKey, ...(adj.get(focusKey) || [])]) : null;
    const searching = !!st.q;
    const hits = searching ? new Set(nodes.filter(matches).map((n) => n.key)) : null;
    const dim = (n) => (near ? !near.has(n.key) : searching ? !hits.has(n.key) : false);

    ctx.lineWidth = 1 / cam.s;
    for (const [a, b] of edges) {
      const A = nodes[a];
      const B = nodes[b];
      const on = near && near.has(A.key) && near.has(B.key);
      ctx.strokeStyle = line;
      ctx.globalAlpha = on ? 0.95 : near || searching ? 0.12 : 0.5;
      ctx.beginPath();
      ctx.moveTo(A.p.x, A.p.y);
      ctx.lineTo(B.p.x, B.p.y);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    for (const n of nodes) {
      const rr = radius(n);
      ctx.globalAlpha = dim(n) ? 0.15 : 1;
      const isRoot = n.ev && !n.ev.source_id;
      ctx.fillStyle = isRoot ? fg : colorOf.get(n.type) || fg;
      ctx.beginPath();
      if (n.group) ctx.rect(n.p.x - rr, n.p.y - rr, rr * 2, rr * 2);
      else ctx.arc(n.p.x, n.p.y, rr, 0, Math.PI * 2);
      ctx.fill();
      if (n.risk > 0) {
        ctx.strokeStyle = riskColor(n.risk);
        ctx.lineWidth = 2 / cam.s;
        ctx.beginPath();
        ctx.arc(n.p.x, n.p.y, rr + 3, 0, Math.PI * 2);
        ctx.stroke();
      }
      if (n.key === st.selected) {
        ctx.strokeStyle = fg;
        ctx.lineWidth = 1.5 / cam.s;
        ctx.strokeRect(n.p.x - rr - 5, n.p.y - rr - 5, (rr + 5) * 2, (rr + 5) * 2);
      }
    }
    // labels
    ctx.textBaseline = "middle";
    ctx.font = `${11 / cam.s}px ${mono}`;
    for (const n of nodes) {
      const show =
        n.key === st.selected || n.key === st.hover || (near && near.has(n.key)) || (hits && hits.has(n.key)) || n.group || (n.ev && !n.ev.source_id) || (cam.s > 1.8 && n.deg > 2);
      if (!show) continue;
      ctx.globalAlpha = dim(n) ? 0.3 : 1;
      const text = n.label.length > 40 ? n.label.slice(0, 39) + "…" : n.label;
      const x = n.p.x + radius(n) + 5;
      ctx.lineWidth = 3 / cam.s;
      ctx.strokeStyle = bg;
      ctx.strokeText(text, x, n.p.y);
      ctx.fillStyle = fg;
      ctx.fillText(text, x, n.p.y);
    }
    ctx.restore();
    ctx.globalAlpha = 1;
  }

  // One frame: advance the layout if it is moving, draw if anything changed,
  // and ask for another frame only while the layout still moves.
  let dirty = true;
  let lastDraw = 0;
  function kick() {
    dirty = true;
    if (!inst.raf && inst.alive && !document.hidden && !st.list) inst.raf = requestAnimationFrame(frame);
  }
  function frame() {
    inst.raf = 0;
    if (!inst.alive || document.hidden || st.list) return;
    let moving = false;
    if (running && alpha > 0.015) {
      if (reduce) {
        // Settle off-screen in slices of ~12 ms; draw once it is still.
        const t0 = performance.now();
        while (alpha > 0.015 && performance.now() - t0 < 12) step();
      } else {
        step();
        if (nodes.length < 800) step();
        dirty = true;
      }
      moving = alpha > 0.015;
    }
    if (running && alpha <= 0.015) {
      running = false;
      $("#g-run").textContent = "Run layout";
      dirty = true;
    }
    // While a big graph settles after a live rebuild, draw ~10 times a second.
    const now = performance.now();
    if (dirty && (!moving || !settlingLive || nodes.length <= BIG || now - lastDraw >= DRAW_EVERY)) {
      draw();
      dirty = false;
      lastDraw = now;
    }
    if (moving) inst.raf = requestAnimationFrame(frame);
  }

  // ---- camera ----
  const toWorld = (mx, my) => ({ x: (mx - cam.x) / cam.s, y: (my - cam.y) / cam.s });
  function fit(pad = 40) {
    if (!nodes.length) return;
    let x0 = Infinity;
    let y0 = Infinity;
    let x1 = -Infinity;
    let y1 = -Infinity;
    for (const n of nodes) {
      x0 = Math.min(x0, n.p.x);
      y0 = Math.min(y0, n.p.y);
      x1 = Math.max(x1, n.p.x);
      y1 = Math.max(y1, n.p.y);
    }
    const s = Math.min(3, Math.max(0.05, Math.min((W - pad * 2) / Math.max(1, x1 - x0), (H - pad * 2) / Math.max(1, y1 - y0))));
    cam.s = s;
    cam.x = W / 2 - ((x0 + x1) / 2) * s;
    cam.y = H / 2 - ((y0 + y1) / 2) * s;
    kick();
  }
  function centerOn(n, s = Math.max(cam.s, 1.4)) {
    cam.s = s;
    cam.x = W / 2 - n.p.x * s;
    cam.y = H / 2 - n.p.y * s;
    kick();
  }
  function zoom(f, mx = W / 2, my = H / 2) {
    const ns = Math.max(0.05, Math.min(6, cam.s * f));
    cam.x = mx - ((mx - cam.x) * ns) / cam.s;
    cam.y = my - ((my - cam.y) * ns) / cam.s;
    cam.s = ns;
    kick();
  }
  const pick = (mx, my) => {
    const w = toWorld(mx, my);
    let best = null;
    let bd = 12 / cam.s;
    for (const n of nodes) {
      const d = Math.hypot(n.p.x - w.x, n.p.y - w.y) - radius(n);
      if (d < bd) {
        bd = d;
        best = n;
      }
    }
    return best;
  };

  // ---- info panel ----
  function showInfo() {
    const box = $("#g-info");
    const n = nodes.find((x) => x.key === st.selected);
    kick();
    if (!n) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    if (n.group) {
      mount(
        box,
        html`<div class="row"><span class="swatch" style="background:${colorOf.get(n.type)}"></span><b class="grow">${n.members.length} × ${typeLabel(n.type)}</b><button class="btn sm icon" data-x aria-label="Close the node details">✕</button></div>
        <div class="chain" style="margin:10px 0;max-height:200px;overflow:auto">${n.members.slice(0, 60).map((m) => html`<button data-ev="${m.id}"><span class="d">${String(m.data).slice(0, 120)}</span></button>`)}</div>
        <button class="btn sm" data-expand>Expand group</button>`
      );
    } else {
      const e = n.ev;
      mount(
        box,
        html`<div class="row"><span class="swatch" style="background:${colorOf.get(n.type)}"></span><b class="grow">${typeLabel(n.type)}</b><button class="btn sm icon" data-x aria-label="Close the node details">✕</button></div>
        <p class="mono-break" style="margin:8px 0">${String(e.data).slice(0, 400)}</p>
        <dl class="kv"><dt>module</dt><dd>${e.module}</dd><dt>links</dt><dd>${n.deg}</dd><dt>risk</dt><dd>${e.risk}</dd></dl>
        <div class="row" style="margin-top:10px"><button class="btn sm" data-open>Details</button></div>`
      );
    }
  }
  $("#g-info").addEventListener("click", (e) => {
    const n = nodes.find((x) => x.key === st.selected);
    if (e.target.closest("[data-x]")) {
      st.selected = null;
      showInfo();
      canvas.focus();
    } else if (e.target.closest("[data-open]") && n?.ev) onOpen(n.ev.id);
    else if (e.target.closest("[data-expand]") && n?.group) {
      st.expanded.add(n.group);
      st.selected = null;
      build();
      showInfo();
    } else {
      const b = e.target.closest("[data-ev]");
      if (b) onOpen(b.dataset.ev);
    }
  });

  // ---- pointer ----
  let drag = null;
  let pan = null;
  let moved = false;
  const local = (e) => {
    const r = canvas.getBoundingClientRect();
    return [e.clientX - r.left, e.clientY - r.top];
  };
  canvas.addEventListener("pointerdown", (e) => {
    const [mx, my] = local(e);
    moved = false;
    canvas.setPointerCapture(e.pointerId);
    const n = pick(mx, my);
    if (n) {
      thaw();
      drag = n;
      n.p.pin = true;
    } else pan = [mx, my];
    canvas.classList.add("dragging");
  });
  canvas.addEventListener("pointermove", (e) => {
    const [mx, my] = local(e);
    if (drag) {
      const w = toWorld(mx, my);
      drag.p.x = w.x;
      drag.p.y = w.y;
      moved = true;
      if (!running) {
        running = true;
        alpha = Math.max(alpha, 0.2);
      }
      kick();
      return;
    }
    if (pan) {
      cam.x += mx - pan[0];
      cam.y += my - pan[1];
      pan = [mx, my];
      moved = true;
      kick();
      return;
    }
    const n = pick(mx, my);
    const key = n ? n.key : null;
    if (key !== st.hover) {
      st.hover = key;
      kick();
    }
    const tip = $("#g-tip");
    if (n) {
      tip.classList.remove("hidden");
      tip.style.left = mx + 14 + "px";
      tip.style.top = my + 10 + "px";
      tip.textContent = typeLabel(n.type) + " · " + n.label;
    } else tip.classList.add("hidden");
  });
  const up = (e) => {
    const [mx, my] = local(e);
    if (!moved) {
      const n = pick(mx, my);
      st.selected = n && n.key !== st.selected ? n.key : null;
      showInfo();
    }
    if (drag && !moved) drag.p.pin = false;
    drag = null;
    pan = null;
    canvas.classList.remove("dragging");
  };
  canvas.addEventListener("pointerup", up);
  canvas.addEventListener("pointerleave", () => {
    if (st.hover) {
      st.hover = null;
      kick();
    }
    $("#g-tip").classList.add("hidden");
  });
  canvas.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const [mx, my] = local(e);
      zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, mx, my);
    },
    { passive: false }
  );
  canvas.addEventListener("dblclick", (e) => {
    const [mx, my] = local(e);
    const n = pick(mx, my);
    if (n?.group) {
      st.expanded.add(n.group);
      build();
    } else if (n?.ev) onOpen(n.ev.id);
    else fit();
  });
  // Keyboard: arrows pan, + and - zoom, F fits.
  canvas.addEventListener("keydown", (e) => {
    const PAN = 60;
    const moves = { ArrowLeft: [PAN, 0], ArrowRight: [-PAN, 0], ArrowUp: [0, PAN], ArrowDown: [0, -PAN] };
    if (moves[e.key]) {
      cam.x += moves[e.key][0];
      cam.y += moves[e.key][1];
      kick();
    } else if (e.key === "+" || e.key === "=") zoom(1.3);
    else if (e.key === "-" || e.key === "_") zoom(1 / 1.3);
    else if (e.key === "f" || e.key === "F" || e.key === "0") fit();
    else return;
    e.preventDefault();
  });

  // ---- controls ----
  $("#g-view").onclick = () => setList(!st.list);
  $("#g-fit").onclick = () => fit();
  $("#g-in").onclick = () => zoom(1.3);
  $("#g-out").onclick = () => zoom(1 / 1.3);
  $("#g-run").onclick = () => {
    running = !running;
    if (running) {
      thaw();
      alpha = Math.max(alpha, 0.4);
    }
    $("#g-run").textContent = running ? "Pause layout" : "Run layout";
    kick();
  };
  $("#g-group").onchange = (e) => {
    st.group = e.target.checked;
    build();
  };
  $("#g-find").onchange = (e) => {
    st.findingsOnly = e.target.checked;
    build();
    setTimeout(fit, 400);
  };
  $("#g-types").addEventListener("change", (e) => {
    const t = e.target.dataset.t;
    if (!t) return;
    e.target.checked ? st.hidden.delete(t) : st.hidden.add(t);
    build();
  });
  $("#g-all").onclick = () => {
    st.hidden.clear();
    drawTypes();
    build();
  };
  $("#g-none").onclick = () => {
    typeList.forEach((t) => t !== "ROOT" && st.hidden.add(t));
    drawTypes();
    build();
  };
  $("#gq").addEventListener(
    "input",
    debounce((e) => {
      st.q = e.target.value.trim().toLowerCase();
      kick();
    }, 100)
  );
  $("#gq").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    st.q = e.target.value.trim().toLowerCase();
    const n = nodes.find(matches);
    if (n) {
      st.selected = n.key;
      centerOn(n);
      showInfo();
    } else kick();
  });

  const onResize = () => {
    resize();
    kick();
  };
  // Nothing is drawn while the tab is hidden; catch up when it is shown.
  const onVisible = () => {
    if (document.hidden) {
      cancelAnimationFrame(inst.raf);
      inst.raf = 0;
    } else if (livePending) scheduleLive();
    else kick();
  };
  const onTheme = () => kick();
  window.addEventListener("resize", onResize);
  document.addEventListener("visibilitychange", onVisible);
  window.addEventListener("sfp:theme", onTheme);

  // ---- live updates ----
  // Count new events at once; rebuild at most every LIVE_EVERY ms, and not at
  // all while the tab is hidden (once, when it is shown again).
  let livePending = false;
  let liveTimer = 0;
  let typesChanged = false;
  function addLive(added) {
    for (const e of added) {
      if (byId.has(e.id)) continue;
      byId.set(e.id, e);
      counts.set(e.event_type, (counts.get(e.event_type) || 0) + 1);
      typesChanged = true;
      if (e.event_type !== "ROOT" && !colorOf.has(e.event_type)) {
        // New types go to the end, so existing colours never change.
        typeList.push(e.event_type);
        colorOf.set(e.event_type, PALETTE[(typeList.length - 1) % PALETTE.length]);
        if (isRaw(e.event_type)) st.hidden.add(e.event_type);
      }
    }
    livePending = true;
    scheduleLive();
  }
  function scheduleLive() {
    if (!inst.alive || !livePending || liveTimer || document.hidden) return;
    const wait = Math.max(0, lastBuild + Math.max(LIVE_EVERY, buildCost * LIVE_SHARE) - performance.now());
    liveTimer = setTimeout(() => {
      liveTimer = 0;
      if (!inst.alive || document.hidden) return;
      livePending = false;
      if (typesChanged) {
        typesChanged = false;
        drawTypes();
      }
      build({ soft: true });
    }, wait);
  }

  // A few layout steps before the first frame, within a time budget so a big
  // graph still opens at once; the rest of the settling is animated.
  function presettle(max) {
    const t0 = performance.now();
    for (let i = 0; i < max && performance.now() - t0 < PRESETTLE_MS; i++) step();
  }

  const inst = {
    alive: true,
    raf: 0,
    update: addLive,
    cleanup: [
      () => window.removeEventListener("resize", onResize),
      () => document.removeEventListener("visibilitychange", onVisible),
      () => window.removeEventListener("sfp:theme", onTheme),
      () => clearTimeout(liveTimer),
    ],
  };
  G = inst;
  build();

  // Focus one event: make it visible, select it and centre on it.
  if (focus && byId.has(focus)) {
    const ev = byId.get(focus);
    st.hidden.delete(ev.event_type);
    drawTypes();
    build();
    let n = nodes.find((x) => x.key === focus);
    if (!n) {
      const g = nodes.find((x) => x.group && x.members.some((m) => m.id === focus));
      if (g) {
        st.expanded.add(g.group);
        build();
        n = nodes.find((x) => x.key === focus);
      }
    }
    // Let the layout settle a little before centring.
    presettle(160);
    if (n) {
      st.selected = n.key;
      centerOn(n, 1.6);
      showInfo();
    }
  } else {
    presettle(120);
    fit();
  }
  kick();
}
