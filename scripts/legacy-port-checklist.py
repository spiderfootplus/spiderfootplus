#!/usr/bin/env python3
"""Print the port checklist for the legacy modules, as Markdown.

One line for each `sfp_*` module in `modules/legacy`: its data source,
whether it needs a key, and whether a native module already covers it. The
list is for the tracking issue of the port drive; it is worked out from the
repository, so it cannot drift from it:

- the legacy modules, their sources and options: `modules/legacy/sfp_*.py`
  (read as text, never imported or run)
- the native modules: the `module_meta!` blocks in
  `crates/spiderfootplus-modules/src`
- which native module answers a legacy module's question under another
  name: the table in `docs/guides/migrating-from-spiderfoot.md`

usage: python -I scripts/legacy-port-checklist.py [--summary] [--good-first]
"""
import argparse
import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEGACY = os.path.join(ROOT, "modules", "legacy")
NATIVE = os.path.join(ROOT, "crates", "spiderfootplus-modules", "src")
GUIDE = os.path.join(ROOT, "docs", "guides", "migrating-from-spiderfoot.md")


def terms(info):
    """What a port has to deal with: cost from SpiderFoot's `dataSource.model`,
    the key from the module's own options (the two do not always agree)."""
    model = info["model"]
    if not model:
        return "with a key" if info["key"] else ""
    if model == "COMMERCIAL_ONLY":
        cost = "paid"
    elif model == "PRIVATE_ONLY":
        cost = "invitation only"
    elif model.endswith("_LIMITED"):
        cost = "free, rate-limited"
    else:
        cost = "free"
    return cost + (", with a key" if info["key"] else ", no key")


def literal(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError):
        return None


def legacy_modules():
    """name -> {title, website, model, key, watched, produced}."""
    out = {}
    for fname in sorted(os.listdir(LEGACY)):
        if not (fname.startswith("sfp_") and fname.endswith(".py")) or fname.startswith("sfp__"):
            continue
        with open(os.path.join(LEGACY, fname), encoding="utf-8") as f:
            source = f.read()
        info = {"title": "", "website": "", "model": "", "key": False, "tool": False,
                "watched": 0, "produced": 0}
        tree = ast.parse(source)
        for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
            for item in cls.body:
                if isinstance(item, ast.Assign) and len(item.targets) == 1:
                    target = item.targets[0]
                    name = target.id if isinstance(target, ast.Name) else ""
                    value = literal(item.value)
                    if name == "meta" and isinstance(value, dict):
                        info["title"] = str(value.get("name", ""))
                        source_info = value.get("dataSource") or {}
                        info["website"] = str(source_info.get("website", ""))
                        info["model"] = str(source_info.get("model", ""))
                        info["tool"] = "tool" in (value.get("flags") or []) or bool(value.get("toolDetails"))
                    elif name == "opts" and isinstance(value, dict):
                        info["key"] = any("api_key" in k or k in ("password", "login") for k in value)
                elif isinstance(item, ast.FunctionDef) and item.name in ("watchedEvents", "producedEvents"):
                    for ret in (n for n in ast.walk(item) if isinstance(n, ast.Return)):
                        value = literal(ret.value) if ret.value is not None else None
                        if isinstance(value, (list, tuple)):
                            key = "watched" if item.name == "watchedEvents" else "produced"
                            info[key] = max(info[key], len(value))
        out[fname[:-3]] = info
    return out


def native_modules():
    names = set()
    for fname in os.listdir(NATIVE):
        if not fname.endswith(".rs"):
            continue
        with open(os.path.join(NATIVE, fname), encoding="utf-8") as f:
            text = f.read()
        for block in re.finditer(r"module_meta!\s*\{\s*name:\s*\"([a-z0-9_]+)\"", text):
            names.add(block.group(1))
    return names


def guide_map(native):
    """legacy name -> the native modules the migration guide names for it."""
    with open(GUIDE, encoding="utf-8") as f:
        text = f.read()
    start = text.index("## Modules")
    end = text.index("\n## ", start + 1)
    out = {}
    for line in text[start:end].splitlines():
        if not line.startswith("| `sfp_"):
            continue
        left, right = [c.strip() for c in line.strip().strip("|").split("|")[:2]]
        legacy = re.findall(r"`(sfp_[a-z0-9_]+)`", left)
        named = [n for n in re.findall(r"`([a-z0-9_]+)`", right) if n in native]
        for name in legacy:
            # "the same name without `sfp_`" names no module; the name itself does.
            out[name] = named or ([name[4:]] if name[4:] in native else [])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--summary", action="store_true", help="print only the counts")
    ap.add_argument("--good-first", action="store_true",
                    help="print only the unported modules that make a good first port")
    args = ap.parse_args()

    legacy = legacy_modules()
    native = native_modules()
    mapped = guide_map(native)

    rows = []
    for name, info in legacy.items():
        ports = mapped.get(name) or ([name[4:]] if name[4:] in native else [])
        rows.append((name, info, ports))
    done = [r for r in rows if r[2]]
    todo = [r for r in rows if not r[2]]
    # No key, no outside program, and little to map: one source, few event types.
    easy = [r for r in todo
            if not r[1]["key"] and not r[1]["tool"]
            and r[1]["model"].startswith("FREE_NOAUTH")
            and 0 < r[1]["watched"] <= 2 and 0 < r[1]["produced"] <= 3]

    if args.summary:
        print(f"legacy modules: {len(rows)}")
        print(f"covered by a native module: {len(done)}")
        print(f"not yet ported: {len(todo)}")
        print(f"good first ports: {len(easy)}")
        return 0

    def line(row, box):
        name, info, ports = row
        parts = []
        if info["title"] and info["website"]:
            parts.append(f"[{info['title']}]({info['website']})")
        elif info["title"]:
            parts.append(info["title"])
        if info["tool"]:
            parts.append("runs an outside program")
        elif terms(info):
            parts.append(terms(info))
        if ports:
            parts.append("covered by " + ", ".join(f"`{p}`" for p in ports))
        return f"- [{box}] `{name}`: " + "; ".join(parts)

    if args.good_first:
        for row in easy:
            print(line(row, " "))
        return 0

    print(f"{len(done)} of {len(rows)} legacy modules are covered by a native module; "
          f"{len(todo)} are not yet ported.\n")
    print("### Not yet ported\n")
    for row in todo:
        print(line(row, " "))
    print("\n### Covered by a native module\n")
    for row in done:
        print(line(row, "x"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
