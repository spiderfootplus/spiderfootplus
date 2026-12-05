"""Tests for bench.py. No network and no scanner: the tools are stand-ins.

    python -I scripts/benchmark/test_bench.py
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bench  # noqa: E402

SPIDERFOOT_EXPORT = """[
{"generated": 1, "type": "Internet Name", "data": "example.com", "module": "sfp_dnsresolve", "source": "ROOT"},
{"generated": 2, "type": "Internet Name", "data": "WWW.Example.com.", "module": "sfp_crt", "source": "example.com"},
{"generated": 3, "type": "Internet Name", "data": "notexample.com", "module": "sfp_crt", "source": "example.com"},
{"generated": 4, "type": "IP Address", "data": "192.0.2.10", "module": "sfp_dnsresolve", "source": "example.com"},
{"generated": 5, "type": "IPv6 Address", "data": "2001:db8::10", "module": "sfp_dnsresolve", "source": "example.com"},
{"generated": 6, "type": "Co-Hosted Site", "data": "other.test", "module": "sfp_robtex", "source": "192.0.2.10"},
{"generated": 7, "type": "Affiliate - Internet Name", "data": "partner.test", "module": "sfp_robtex", "source": "192.0.2.10"},
{"generated": 8, "type": "Malicious IP Address", "data": "PhishStats [192.0.2.10]", "module": "sfp_phishstats", "source": "192.0.2.10"},
{"generated": 9, "type": "Raw Data", "data": "an unescaped "quote" breaks this line", "module": "sfp_x", "source": "ROOT"},
["not", "an", "event"]
]
"""

SPIDERFOOTPLUS_EXPORT = "\n".join(
    json.dumps(e)
    for e in [
        {"event_type": "DOMAIN_NAME", "data": "example.com", "module": "seed"},
        {"event_type": "INTERNET_NAME", "data": "www.example.com", "module": "crtsh"},
        {"event_type": "INTERNET_NAME", "data": "api.example.com", "module": "crtsh"},
        {"event_type": "IP_ADDRESS", "data": "192.0.2.10", "module": "dns_resolve"},
        {"event_type": "IPV6_ADDRESS", "data": "2001:db8::10", "module": "dns_resolve"},
        {"event_type": "IP_ADDRESS", "data": "192.0.2.11", "module": "dns_resolve"},
        {"event_type": "AFFILIATE_INTERNET_NAME", "data": "partner.test", "module": "internetdb"},
        {"event_type": "PROVIDER_HOSTING", "data": "Example Hosting", "module": "cdn"},
    ]
) + "\nthis line is a log message, not an event\n"


def write(folder, name, text):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class Measures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sf_path = write(self.tmp.name, "spiderfoot.json", SPIDERFOOT_EXPORT)
        self.sfp_path = write(self.tmp.name, "spiderfootplus.json", SPIDERFOOTPLUS_EXPORT)

    def test_spiderfoot_export_is_read_line_by_line(self):
        events, bad = bench.load_spiderfoot(self.sf_path)
        self.assertEqual(len(events), 8)
        # The line with an unescaped quote, and the row that is not an event.
        self.assertEqual(bad, 2)

    def test_spiderfootplus_export_as_lines_or_one_array(self):
        lines = bench.load_spiderfootplus(self.sfp_path)
        self.assertEqual(len(lines), 8)
        array = write(self.tmp.name, "array.json", json.dumps(lines))
        self.assertEqual(bench.load_spiderfootplus(array), lines)

    def test_what_each_tool_found(self):
        events, bad = bench.load_spiderfoot(self.sf_path)
        sf = bench.measure_spiderfoot(events, bad, "example.com")
        sfp = bench.measure_spiderfootplus(bench.load_spiderfootplus(self.sfp_path), "Example.COM.")
        # Case and a trailing dot do not make a second host; a name that only
        # ends with the domain's letters is not under it.
        self.assertEqual(sf["hosts"], ["example.com", "www.example.com"])
        self.assertEqual(sf["hosts_elsewhere"], 1)
        self.assertEqual(sf["addresses"], ["192.0.2.10", "2001:db8::10"])
        self.assertEqual(sf["about_other_sites"], 2)
        self.assertEqual(sf["malicious"], 1)
        self.assertEqual(sf["unparseable_lines"], 2)
        self.assertEqual(sf["modules"], 4)
        self.assertEqual(sfp["hosts"], ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(sfp["about_other_sites"], 1)
        self.assertEqual(sfp["malicious"], 0)
        d = bench.overlap(sf, sfp)
        self.assertEqual(d["hosts_only_spiderfoot"], [])
        self.assertEqual(d["hosts_only_spiderfootplus"], ["api.example.com"])
        self.assertEqual(d["addresses_only_spiderfoot"], [])
        self.assertEqual(d["addresses_only_spiderfootplus"], ["192.0.2.11"])

    def test_compare_prints_both_sides(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bench.main(["compare", self.sf_path, self.sfp_path, "example.com"])
        text = out.getvalue()
        self.assertIn("events: SpiderFoot 8 (+2 unparseable lines), Spiderfootplus 8", text)
        self.assertIn("only Spiderfootplus: ['api.example.com']", text)

    def test_log_errors_are_counted(self):
        log = write(
            self.tmp.name,
            "spiderfoot.log",
            "2026-01-01 ERROR sfp_x : failed\nINFO ok\nTraceback (most recent call last):\n  File x\nERROR again\n",
        )
        self.assertEqual(bench.log_errors(log), (2, 1))
        self.assertEqual(bench.log_errors(os.path.join(self.tmp.name, "missing.log")), (0, 0))


class Report(unittest.TestCase):
    def test_a_target_cannot_name_a_path_outside_the_output_folder(self):
        for target in ["../../etc/passwd", "..", "a/b", "C:\\x", "", "...", "a b;c"]:
            name = bench.folder_name(target)
            self.assertRegex(name, r"^[A-Za-z0-9_-][A-Za-z0-9._-]*$", target)
            self.assertNotIn("..", name.split("_"), target)
        self.assertEqual(bench.folder_name("example.com"), "example.com")

    def test_report_rebuilds_the_tables_from_the_folder(self):
        with tempfile.TemporaryDirectory() as out:
            folder = os.path.join(out, bench.folder_name("example.com"))
            os.makedirs(folder)
            write(folder, "spiderfoot.json", SPIDERFOOT_EXPORT)
            write(folder, "spiderfootplus.json", SPIDERFOOTPLUS_EXPORT)
            results = {
                "setup": {"date": "2026-01-01", "machine": "test", "profile": "passive", "use_case": "passive",
                          "spiderfootplus": "spiderfootplus 0.0.0", "spiderfoot": "abc123", "spiderfootplus_keys": 0},
                "targets": [
                    {
                        "target": "example.com",
                        "spiderfootplus": {"seconds": 41.2, "exit_code": 0, "started": True, "timed_out": False,
                                           "module_errors": 1, "modules_with_errors": ["archive_urls"]},
                        "spiderfoot": {"seconds": 1108.0, "exit_code": 0, "started": True, "timed_out": False,
                                       "log_errors": 484, "log_tracebacks": 105},
                    }
                ],
            }
            write(out, "results.json", json.dumps(results))
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                bench.main(["report", out])
            with open(os.path.join(out, "results.md"), encoding="utf-8") as f:
                text = f.read()
            self.assertEqual(text, printed.getvalue().rstrip("\n") + "\n")
            self.assertIn("| example.com | SpiderFoot | 1,108 s | 2 | 2 | 8 | 2 | 1 | 484 log lines, 105 tracebacks, 2 export lines not valid JSON |", text)
            self.assertIn("| | Spiderfootplus | 41 s | 3 | 3 | 8 | 1 | 0 | 1 in 1 modules |", text)
            self.assertIn("| example.com | 0 | 1 | 0 | 1 |", text)
            with open(os.path.join(out, "results.json"), encoding="utf-8") as f:
                again = json.load(f)
            row = again["targets"][0]
            self.assertEqual(row["difference"]["hosts_only_spiderfootplus"], ["api.example.com"])
            self.assertEqual(row["spiderfootplus"]["seconds"], 41.2)

    def test_one_tool_alone_and_a_tool_that_did_not_finish(self):
        results = {
            "setup": {"date": "2026-01-01"},
            "targets": [
                {"target": "a.example", "spiderfootplus": {"seconds": 12.0, "started": True, "timed_out": True,
                                                         "hosts": ["a.example"], "addresses": [], "events": 3}},
                {"target": "b|`<x>`.example", "spiderfootplus": {"seconds": 0.0, "started": False}},
            ],
        }
        text = bench.markdown(results)
        self.assertIn("| a.example | stopped at 12 s | 1 | 0 | 3 | 0 | 0 | 0 |", text)
        self.assertIn("did not start", text)
        # A target name cannot add a column or start markup.
        self.assertIn("| b   x  .example |", text)
        self.assertNotIn("SpiderFoot |", text)


class Run(unittest.TestCase):
    """`run` end to end, with this Python standing in for both tools."""

    def test_run_scans_each_target_once_and_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = os.path.join(tmp, "calls.txt")
            # Stands in for the spiderfootplus binary.
            tool = write(
                tmp,
                "tool.py",
                "import json, os, sys\n"
                "a = sys.argv[1:]\n"
                f"open({calls!r}, 'a').write(' '.join(a) + ' db=' + os.path.basename(os.environ.get('SPIDERFOOTPLUS_DATABASE', '')) + '\\n')\n"
                "if '--version' in a: print('spiderfootplus 9.9.9')\n"
                "elif 'keys' in a: print('[]')\n"
                "elif 'show' in a: print(json.dumps({'scan': {'status': 'finished'}, 'findings': [1], 'modules': [{'module': 'm', 'errors': 2}, {'module': 'n', 'errors': 0}]}))\n"
                "elif 'scan' in a:\n"
                "    t = a[-1]\n"
                "    print(json.dumps({'event_type': 'INTERNET_NAME', 'data': 'www.' + t, 'module': 'x'}))\n"
                "    print(json.dumps({'event_type': 'IP_ADDRESS', 'data': '192.0.2.1', 'module': 'y'}))\n",
            )
            # A launcher, so --bin is one program as it is in real use.
            if os.name == "nt":
                launcher = write(tmp, "sfp.cmd", f'@"{sys.executable}" -I "{tool}" %*\n')
            else:
                launcher = write(tmp, "sfp", f'#!/bin/sh\nexec "{sys.executable}" -I "{tool}" "$@"\n')
                os.chmod(launcher, 0o755)
            out = os.path.join(tmp, "out")
            targets = write(tmp, "targets.txt", "# two targets\none.example\n\ntwo.example  # second\none.example\n")
            argv = ["run", "-f", targets, "--out", out, "--bin", launcher]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bench.main(argv)
            with open(os.path.join(out, "results.json"), encoding="utf-8") as f:
                results = json.load(f)
            self.assertEqual([r["target"] for r in results["targets"]], ["one.example", "two.example"])
            row = results["targets"][0]["spiderfootplus"]
            self.assertEqual(row["hosts"], ["www.one.example"])
            self.assertEqual(row["addresses"], ["192.0.2.1"])
            self.assertEqual(row["module_errors"], 2)
            self.assertEqual(row["modules_with_errors"], ["m"])
            self.assertEqual(row["findings"], 1)
            self.assertEqual(row["exit_code"], 0)
            self.assertEqual(results["setup"]["spiderfootplus"], "spiderfootplus 9.9.9")
            self.assertEqual(results["setup"]["spiderfootplus_keys"], 0)
            with open(calls, encoding="utf-8") as f:
                lines = f.read().splitlines()
            scans = [line for line in lines if " scan " in " " + line + " "]
            self.assertEqual(len(scans), 2)
            # Scans and the health read use the benchmark's own database.
            for line in lines:
                if " scan " in " " + line or " show " in " " + line:
                    self.assertTrue(line.endswith("db=benchmark.db"), line)
            # The target comes last, after `--`.
            self.assertTrue(scans[0].split(" db=")[0].endswith("scan -p passive -o json -- one.example"), scans[0])

            # --resume scans nothing again.
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bench.main(argv + ["--resume"])
            with open(calls, encoding="utf-8") as f:
                again = [line for line in f.read().splitlines() if " scan " in " " + line + " "]
            self.assertEqual(len(again), 2)

    def test_run_refuses_what_it_cannot_do(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = write(tmp, "bad.txt", "ok.example\n--set=x.y=z\n")
            for argv in (
                ["run", "--out", os.path.join(tmp, "o")],
                ["run", "x.example", "--out", os.path.join(tmp, "o"), "--spiderfoot", tmp],
                # Not a target: it would be read as an option, or as a path.
                ["run", "x.example", "--out", os.path.join(tmp, "o"), "-f", bad],
                ["run", "x.example", "a b", "--out", os.path.join(tmp, "o")],
            ):
                with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()):
                    bench.main(argv)
                self.assertNotIn(stop.exception.code, (0, None))
            # A binary that is not there is reported, not a silent empty row.
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bench.main(["run", "x.example", "--out", os.path.join(tmp, "o2"), "--bin", os.path.join(tmp, "missing")])


if __name__ == "__main__":
    unittest.main()
