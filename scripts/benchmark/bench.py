"""Run Spiderfootplus, and optionally SpiderFoot, on a list of targets and
write the comparison as JSON and Markdown.

    python -I scripts/benchmark/bench.py run example.com example.org --out bench-out
    python -I scripts/benchmark/bench.py run -f targets.txt --out bench-out --spiderfoot ../spiderfoot
    python -I scripts/benchmark/bench.py compare spiderfoot.json spiderfootplus.json example.com
    python -I scripts/benchmark/bench.py report bench-out

`run` keeps each tool's output and log under OUT/<target>/, so `report`
can rebuild the tables without scanning again, and a run that was
interrupted continues with `--resume`.

Only scan targets you are authorised to assess. The default profile is
passive: both tools then query third-party sources and send nothing to the
target's own servers. Standard library only; Python 3.9 or later.
See docs/benchmarks/spiderfoot.md.
"""
import argparse
import collections
import datetime
import json
import os
import platform
import re
import subprocess
import sys
import time

# SpiderFoot's JSON export uses display names; Spiderfootplus uses codes.
SF_HOST = {"Internet Name", "Domain Name", "Internet Name - Unresolved"}
SF_IP = {"IP Address", "IPv6 Address"}
SFP_HOST = {"INTERNET_NAME", "DOMAIN_NAME", "INTERNET_NAME_UNRESOLVED"}
SFP_IP = {"IP_ADDRESS", "IPV6_ADDRESS"}


def load_spiderfoot(path):
    """Events of a SpiderFoot `-o json` export, and the number of lines that
    are not valid JSON. It writes one object per line, comma-terminated, and
    does not escape every value, so the file is read line by line."""
    events, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(row, dict) and "type" in row and "data" in row:
                events.append(row)
            else:
                bad += 1
    return events, bad


def load_spiderfootplus(path):
    """Events of a Spiderfootplus export: `scan -o json` (one event per line)
    or `export` / `--out x.json` (one array)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        raw = f.read().strip()
    if raw.startswith("["):
        rows = json.loads(raw)
    else:
        rows = []
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    return [r for r in rows if isinstance(r, dict) and "event_type" in r and "data" in r]


def norm(host):
    return str(host).strip().rstrip(".").lower()


def under(domain):
    """A test for names that are the domain or below it."""
    pat = re.compile(r"(^|\.)" + re.escape(norm(domain)) + r"$")
    return lambda host: bool(pat.search(norm(host)))


def measure_spiderfoot(events, bad, domain):
    on = under(domain)
    names = {norm(e["data"]) for e in events if e["type"] in SF_HOST}
    return {
        "events": len(events),
        "unparseable_lines": bad,
        "modules": len({e.get("module", "") for e in events}),
        "hosts": sorted(n for n in names if on(n)),
        "hosts_elsewhere": len([n for n in names if not on(n)]),
        "addresses": sorted({str(e["data"]).strip() for e in events if e["type"] in SF_IP}),
        "about_other_sites": len(
            [e for e in events if e["type"].startswith("Affiliate") or "Co-Hosted" in e["type"]]
        ),
        "malicious": len([e for e in events if e["type"].startswith("Malicious")]),
        "types": collections.Counter(e["type"] for e in events).most_common(15),
    }


def measure_spiderfootplus(events, domain):
    on = under(domain)
    names = {norm(e["data"]) for e in events if e["event_type"] in SFP_HOST}
    return {
        "events": len(events),
        "unparseable_lines": 0,
        "modules": len({e.get("module", "") for e in events}),
        "hosts": sorted(n for n in names if on(n)),
        "hosts_elsewhere": len([n for n in names if not on(n)]),
        "addresses": sorted({str(e["data"]).strip() for e in events if e["event_type"] in SFP_IP}),
        "about_other_sites": len(
            [
                e
                for e in events
                if e["event_type"].startswith("AFFILIATE") or e["event_type"].startswith("CO_HOSTED")
            ]
        ),
        "malicious": len([e for e in events if e["event_type"].startswith("MALICIOUS")]),
        "types": collections.Counter(e["event_type"] for e in events).most_common(15),
    }


def overlap(sf, sfp):
    """What each tool found that the other did not."""
    return {
        "hosts_only_spiderfoot": sorted(set(sf["hosts"]) - set(sfp["hosts"])),
        "hosts_only_spiderfootplus": sorted(set(sfp["hosts"]) - set(sf["hosts"])),
        "addresses_only_spiderfoot": sorted(set(sf["addresses"]) - set(sfp["addresses"])),
        "addresses_only_spiderfootplus": sorted(set(sfp["addresses"]) - set(sf["addresses"])),
    }


def log_errors(path):
    """`ERROR` lines and Python tracebacks in a tool's log."""
    errors = tracebacks = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "Traceback (most recent call last)" in line:
                    tracebacks += 1
                elif re.search(r"\bERROR\b", line):
                    errors += 1
    except OSError:
        pass
    return errors, tracebacks


def folder_name(target):
    """A target as a folder name: nothing that could leave the output folder."""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", target).strip("._")
    return name or "target"


def timed(cmd, out_path, log_path, env=None, cwd=None, timeout=None):
    """Run a command with its output and log written to files. Returns the
    seconds it took, its exit code (None when it ran out of time) and
    whether it could be started."""
    start = time.monotonic()
    code = None
    try:
        with open(out_path, "wb") as out, open(log_path, "wb") as log:
            proc = subprocess.Popen(cmd, stdout=out, stderr=log, stdin=subprocess.DEVNULL, env=env, cwd=cwd)
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    except OSError as e:
        with open(log_path, "ab") as log:
            log.write(f"could not start {cmd[0]}: {e}\n".encode())
        return 0.0, None, False
    return round(time.monotonic() - start, 1), code, True


def version_of(cmd, cwd=None):
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, cwd=cwd, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (out.stdout or out.stderr).strip().splitlines()
    return text[0].strip() if text else ""


def run_spiderfootplus(args, target, folder, env):
    out = os.path.join(folder, "spiderfootplus.json")
    log = os.path.join(folder, "spiderfootplus.log")
    # The target goes last, after `--`: a line of a targets file is never
    # read as an option.
    cmd = [args.bin, "--quiet", "scan", "-p", args.profile, "-o", "json", "--", target]
    secs, code, started = timed(cmd, out, log, env=env, timeout=args.timeout)
    health = {}
    if started:
        # Module health of the scan just stored: which modules failed.
        try:
            shown = subprocess.run(
                [args.bin, "--quiet", "show", "last", "--json"],
                capture_output=True,
                text=True,
                timeout=120,
                env=env,
                stdin=subprocess.DEVNULL,
            )
            health = json.loads(shown.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            health = {}
    modules = health.get("modules") or []
    return {
        "seconds": secs,
        "exit_code": code,
        "started": started,
        "timed_out": started and code is None,
        "module_errors": sum(int(m.get("errors") or 0) for m in modules),
        "modules_with_errors": sorted(m.get("module", "") for m in modules if m.get("errors")),
        "findings": len(health.get("findings") or []),
        "status": str((health.get("scan") or {}).get("status", "")),
    }


def run_spiderfoot(args, target, folder):
    out = os.path.join(folder, "spiderfoot.json")
    log = os.path.join(folder, "spiderfoot.log")
    cmd = [args.spiderfoot_python, "sf.py", "-u", args.use_case, "-o", "json", "-s", target]
    secs, code, started = timed(cmd, out, log, cwd=args.spiderfoot, timeout=args.timeout)
    errors, tracebacks = log_errors(log)
    return {
        "seconds": secs,
        "exit_code": code,
        "started": started,
        "timed_out": started and code is None,
        "log_errors": errors,
        "log_tracebacks": tracebacks,
    }


def summarise(folder, target, run):
    """Measure what is on disk for one target."""
    row = dict(run)
    row["target"] = target
    sfp_path = os.path.join(folder, "spiderfootplus.json")
    sf_path = os.path.join(folder, "spiderfoot.json")
    sfp = sf = None
    if os.path.isfile(sfp_path):
        sfp = measure_spiderfootplus(load_spiderfootplus(sfp_path), target)
        row.setdefault("spiderfootplus", {}).update(sfp)
    if os.path.isfile(sf_path) and "spiderfoot" in row:
        events, bad = load_spiderfoot(sf_path)
        sf = measure_spiderfoot(events, bad, target)
        row["spiderfoot"].update(sf)
    if sf and sfp:
        row["difference"] = overlap(sf, sfp)
    return row


def cmd_run(args):
    targets = list(args.targets)
    if args.targets_file:
        with open(args.targets_file, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    targets.append(line)
    targets = list(dict.fromkeys(targets))
    for t in targets:
        if t.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:-]+", t):
            sys.exit(f"`{t}` is not a domain or an address")
    if not targets:
        sys.exit("no targets: name them, or give a file with -f")
    if args.spiderfoot and not os.path.isfile(os.path.join(args.spiderfoot, "sf.py")):
        sys.exit(f"{args.spiderfoot} has no sf.py: --spiderfoot takes a SpiderFoot source folder")
    if args.profile != "passive" or args.use_case != "passive":
        print(
            "note: a profile other than passive contacts the targets' own servers; "
            "scan only what you own or are authorised to assess",
            file=sys.stderr,
        )
    os.makedirs(args.out, exist_ok=True)
    out_dir = os.path.abspath(args.out)

    # A database of its own, so the benchmark neither reads nor adds to the
    # scans already stored on this machine.
    env = dict(os.environ)
    env["SPIDERFOOTPLUS_DATABASE"] = os.path.join(out_dir, "benchmark.db")

    setup = {
        "date": datetime.date.today().isoformat(),
        "machine": f"{platform.system()} {platform.release()}, {os.cpu_count()} cores",
        "profile": args.profile,
        "use_case": args.use_case,
        "spiderfootplus": version_of([args.bin, "--version"]),
        "spiderfoot": "",
    }
    if args.spiderfoot:
        commit = version_of(["git", "log", "-1", "--format=%h (%cs)"], cwd=args.spiderfoot)
        setup["spiderfoot"] = (commit or "unknown commit") + ", " + version_of(
            [args.spiderfoot_python, "--version"]
        )
    try:
        keys = subprocess.run(
            [args.bin, "--quiet", "keys", "list", "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
        )
        setup["spiderfootplus_keys"] = len(json.loads(keys.stdout))
    except (OSError, ValueError, subprocess.SubprocessError):
        setup["spiderfootplus_keys"] = None

    rows = []
    for n, target in enumerate(targets, 1):
        folder = os.path.join(out_dir, folder_name(target))
        os.makedirs(folder, exist_ok=True)
        saved = os.path.join(folder, "run.json")
        if args.resume and os.path.isfile(saved):
            print(f"[{n}/{len(targets)}] {target}: already run", file=sys.stderr)
            with open(saved, encoding="utf-8") as f:
                run = json.load(f)
        else:
            run = {}
            # One after the other, never at once: they share the network.
            print(f"[{n}/{len(targets)}] {target}: Spiderfootplus", file=sys.stderr)
            run["spiderfootplus"] = run_spiderfootplus(args, target, folder, env)
            if args.spiderfoot:
                print(f"[{n}/{len(targets)}] {target}: SpiderFoot", file=sys.stderr)
                run["spiderfoot"] = run_spiderfoot(args, target, folder)
            with open(saved, "w", encoding="utf-8") as f:
                json.dump(run, f, indent=1)
        rows.append(summarise(folder, target, run))

    write_results(out_dir, {"setup": setup, "targets": rows})
    failed = [r["target"] for r in rows if not r.get("spiderfootplus", {}).get("started", True)]
    if failed:
        sys.exit(f"could not start {args.bin} (is it on PATH? --bin names it)")


def cmd_report(args):
    out_dir = os.path.abspath(args.out)
    path = os.path.join(out_dir, "results.json")
    if not os.path.isfile(path):
        sys.exit(f"{path} not found: `run` writes it")
    with open(path, encoding="utf-8") as f:
        old = json.load(f)
    rows = []
    for row in old.get("targets", []):
        folder = os.path.join(out_dir, folder_name(row["target"]))
        run = {k: row[k] for k in ("spiderfootplus", "spiderfoot") if k in row}
        rows.append(summarise(folder, row["target"], run))
    write_results(out_dir, {"setup": old.get("setup", {}), "targets": rows})


def write_results(out_dir, results):
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
    text = markdown(results)
    with open(os.path.join(out_dir, "results.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(text)


def cell(text):
    """A value in a Markdown table cell: target names and tool output are
    not ours, so nothing in them may start markup."""
    return re.sub(r"[|`<>\[\]\r\n]", " ", str(text)).strip()


def seconds(tool):
    if not tool or not tool.get("started", True):
        return "did not start"
    if tool.get("timed_out"):
        return f"stopped at {tool.get('seconds', 0):,.0f} s"
    return f"{tool.get('seconds', 0):,.0f} s"


def markdown(results):
    setup = results.get("setup", {})
    rows = results.get("targets", [])
    both = any("spiderfoot" in r for r in rows)
    lines = ["## Setup", "", "| | |", "| --- | --- |"]
    lines.append(f"| Date | {cell(setup.get('date', ''))} |")
    lines.append(f"| Machine | {cell(setup.get('machine', ''))} |")
    lines.append(f"| Spiderfootplus | {cell(setup.get('spiderfootplus', ''))}, profile `{cell(setup.get('profile', ''))}` |")
    keys = setup.get("spiderfootplus_keys")
    lines.append(f"| API keys stored for Spiderfootplus | {'not known' if keys is None else keys} |")
    if both:
        lines.append(f"| SpiderFoot | {cell(setup.get('spiderfoot', ''))}, use case `{cell(setup.get('use_case', ''))}` |")
    lines += ["", "## Results", ""]

    def tool_cells(t):
        if not t:
            return ["-"] * 6
        return [
            seconds(t),
            str(len(t.get("hosts", []))),
            str(len(t.get("addresses", []))),
            f"{t.get('events', 0):,}",
            f"{t.get('about_other_sites', 0):,}",
            f"{t.get('malicious', 0):,}",
        ]

    head = ["Time", "Hostnames under the target", "Addresses", "Events", "About other sites", "Malicious"]
    if both:
        lines.append("| Target | Tool | " + " | ".join(head) + " | Errors |")
        lines.append("| --- | --- |" + " ---: |" * (len(head) + 1))
        for r in rows:
            sf, sfp = r.get("spiderfoot"), r.get("spiderfootplus")
            sf_err = "-"
            if sf:
                sf_err = f"{sf.get('log_errors', 0):,} log lines, {sf.get('log_tracebacks', 0):,} tracebacks"
                if sf.get("unparseable_lines"):
                    sf_err += f", {sf['unparseable_lines']:,} export lines not valid JSON"
            lines.append(f"| {cell(r['target'])} | SpiderFoot | " + " | ".join(tool_cells(sf)) + f" | {sf_err} |")
            sfp_err = "-" if not sfp else f"{sfp.get('module_errors', 0):,} in {len(sfp.get('modules_with_errors', []))} modules"
            lines.append(f"| | Spiderfootplus | " + " | ".join(tool_cells(sfp)) + f" | {sfp_err} |")
    else:
        lines.append("| Target | " + " | ".join(head) + " | Module errors |")
        lines.append("| --- |" + " ---: |" * (len(head) + 1))
        for r in rows:
            sfp = r.get("spiderfootplus")
            err = "-" if not sfp else f"{sfp.get('module_errors', 0):,}"
            lines.append(f"| {cell(r['target'])} | " + " | ".join(tool_cells(sfp)) + f" | {err} |")

    if both:
        lines += ["", "## What only one tool found", ""]
        lines.append("| Target | Hostnames only SpiderFoot | Hostnames only Spiderfootplus | Addresses only SpiderFoot | Addresses only Spiderfootplus |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        for r in rows:
            d = r.get("difference")
            if not d:
                continue
            lines.append(
                f"| {cell(r['target'])} | {len(d['hosts_only_spiderfoot'])} | {len(d['hosts_only_spiderfootplus'])} "
                f"| {len(d['addresses_only_spiderfoot'])} | {len(d['addresses_only_spiderfootplus'])} |"
            )
        lines += ["", "The names and addresses themselves are in `results.json`."]
    return "\n".join(lines) + "\n"


def cmd_compare(args):
    events, bad = load_spiderfoot(args.spiderfoot_json)
    sf = measure_spiderfoot(events, bad, args.domain)
    sfp = measure_spiderfootplus(load_spiderfootplus(args.spiderfootplus_json), args.domain)
    d = overlap(sf, sfp)
    print(f"events: SpiderFoot {sf['events']} (+{bad} unparseable lines), Spiderfootplus {sfp['events']}")
    print(f"modules producing events: SpiderFoot {sf['modules']}, Spiderfootplus {sfp['modules']}")
    print(f"hostnames under {args.domain}: SpiderFoot {len(sf['hosts'])}, Spiderfootplus {len(sfp['hosts'])}")
    print(f"  only SpiderFoot: {d['hosts_only_spiderfoot']}")
    print(f"  only Spiderfootplus: {d['hosts_only_spiderfootplus']}")
    print(
        f"IP addresses: SpiderFoot {len(sf['addresses'])}, Spiderfootplus {len(sfp['addresses'])}; "
        f"only SpiderFoot: {d['addresses_only_spiderfoot'][:10]}; "
        f"only Spiderfootplus: {d['addresses_only_spiderfootplus'][:10]}"
    )
    print(f"hostnames outside {args.domain} reported as names: SpiderFoot {sf['hosts_elsewhere']}, Spiderfootplus {sfp['hosts_elsewhere']}")
    print(f"affiliate / co-hosted events: SpiderFoot {sf['about_other_sites']}, Spiderfootplus {sfp['about_other_sites']}")
    print(f"'malicious' events: SpiderFoot {sf['malicious']}, Spiderfootplus {sfp['malicious']}")
    print("SpiderFoot top types:", sf["types"])
    print("Spiderfootplus top types:", sfp["types"])


def main(argv=None):
    p = argparse.ArgumentParser(description="Benchmark Spiderfootplus, alone or next to SpiderFoot.")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="scan each target with each tool and write the comparison")
    r.add_argument("targets", nargs="*", help="domains to scan")
    r.add_argument("-f", "--targets-file", help="a file of targets, one per line, # for comments")
    r.add_argument("--out", required=True, help="folder for the outputs, logs and results")
    r.add_argument("--bin", default="spiderfootplus", help="the Spiderfootplus binary (default: on PATH)")
    r.add_argument("--profile", default="passive", help="Spiderfootplus profile (default: passive)")
    r.add_argument("--spiderfoot", help="a SpiderFoot source folder (with sf.py); left out, only Spiderfootplus runs")
    r.add_argument("--spiderfoot-python", default=sys.executable, help="the Python that has SpiderFoot's requirements")
    r.add_argument("--use-case", default="passive", choices=["passive", "footprint", "investigate", "all"], help="SpiderFoot use case (default: passive)")
    r.add_argument("--timeout", type=float, default=None, help="stop a tool after this many seconds")
    r.add_argument("--resume", action="store_true", help="skip targets this folder already has a run for")
    r.set_defaults(fn=cmd_run)

    c = sub.add_parser("compare", help="compare two exports of the same target")
    c.add_argument("spiderfoot_json")
    c.add_argument("spiderfootplus_json")
    c.add_argument("domain")
    c.set_defaults(fn=cmd_compare)

    t = sub.add_parser("report", help="rebuild results.json and results.md from a folder `run` wrote")
    t.add_argument("out")
    t.set_defaults(fn=cmd_report)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
