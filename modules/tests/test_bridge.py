"""Offline checks for the bridge that runs legacy Python modules
(`modules/shim/bridge.py`): how modules are found and described, how options
cross from strings to the types a module expects, and what comes back from a
module that emits events, raises, or fails to set up.

Run: python -I modules/tests/test_bridge.py modules"""
import importlib.util
import os
import sys
import tempfile
import textwrap
import unittest

ROOT = sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else "modules"
sys.path.insert(0, os.path.join(ROOT, "shim"))

_spec = importlib.util.spec_from_file_location("bridge", os.path.join(ROOT, "shim", "bridge.py"))
bridge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bridge)

MODULES = {
    "sfp_echo.py": """
        from spiderfoot import SpiderFootEvent, SpiderFootPlugin

        class sfp_echo(SpiderFootPlugin):
            meta = {
                "name": "Echo",
                "summary": "Says back what it hears.",
                "flags": ["apikey"],
                "useCases": ["Footprint", "Passive"],
                "categories": ["Passive DNS"],
                "dataSource": {"website": "https://echo.example"},
            }
            opts = {"api_key": "", "limit": 10, "ratio": 0.5, "verify": True, "names": ["a", "b"], "note": None}
            optdescs = {"api_key": "The key.", "limit": "How many."}

            def setup(self, sfc, userOpts=dict()):
                self.sf = sfc
                for opt in list(userOpts.keys()):
                    self.opts[opt] = userOpts[opt]

            def watchedEvents(self):
                return ["INTERNET_NAME", "DOMAIN_NAME"]

            def producedEvents(self):
                return ["IP_ADDRESS", "RAW_RIR_DATA"]

            def handleEvent(self, event):
                if event.data == "boom.example.com":
                    raise ValueError("the source answered nonsense")
                ip = SpiderFootEvent("IP_ADDRESS", "192.0.2.7", self.__name__, event)
                ip.confidence = 80
                ip.risk = 5
                self.notifyListeners(ip)
                # Not a string: the bridge has to make it one.
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", str({"limit": self.opts["limit"]}), self.__name__, event))
                self.seen = getattr(self, "seen", []) + [(event.eventType, event.data, event.module, event.sourceEvent.eventType)]
        """,
    "sfp_setupfail.py": """
        from spiderfoot import SpiderFootPlugin

        class sfp_setupfail(SpiderFootPlugin):
            meta = {"name": "Setup fails", "summary": "Cannot start."}
            opts = {}

            def setup(self, sfc, userOpts=dict()):
                self.sf = sfc
                self.errorState = True

            def watchedEvents(self):
                return ["DOMAIN_NAME"]

            def producedEvents(self):
                return []
        """,
    "sfp_syntax.py": "class sfp_syntax(:\n",
    "sfp_notplugin.py": "class sfp_notplugin:\n    pass\n",
    "sfp_noclass.py": "x = 1\n",
    # Not modules: no sfp_ prefix, or not Python.
    "helper.py": "raise RuntimeError('must not be imported')\n",
    "sfp_notes.txt": "not python",
}


class BridgeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = cls.tmp.name
        for name, src in MODULES.items():
            with open(os.path.join(cls.dir, name), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(src))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def runner(self, name="sfp_echo", opts=None, proxy="", target=("example.com", "INTERNET_NAME")):
        return bridge.Runner(self.dir, name, target[0], target[1], opts or {}, proxy)

    # ---- discovery ----

    def test_discover_describes_good_modules_and_reports_bad_ones(self):
        found = {m["name"]: m for m in bridge.discover(self.dir)}
        self.assertEqual(
            sorted(found),
            ["sfp_echo", "sfp_noclass", "sfp_notplugin", "sfp_setupfail", "sfp_syntax"],
        )
        echo = found["sfp_echo"]
        self.assertIsNone(echo["error"])
        self.assertEqual(echo["summary"], "Says back what it hears.")
        self.assertEqual(echo["flags"], ["apikey"])
        self.assertEqual(echo["use_cases"], ["Footprint", "Passive"])
        self.assertEqual(echo["categories"], ["Passive DNS"])
        self.assertEqual(echo["watched"], ["INTERNET_NAME", "DOMAIN_NAME"])
        self.assertEqual(echo["produced"], ["IP_ADDRESS", "RAW_RIR_DATA"])
        self.assertEqual(echo["source"], "https://echo.example")
        opts = {o["key"]: o for o in echo["options"]}
        # Defaults cross as strings, whatever their type.
        self.assertEqual(opts["limit"]["default"], "10")
        self.assertEqual(opts["ratio"]["default"], "0.5")
        self.assertEqual(opts["verify"]["default"], "true")
        self.assertEqual(opts["names"]["default"], "a,b")
        self.assertEqual(opts["note"]["default"], "")
        self.assertEqual(opts["api_key"]["description"], "The key.")
        self.assertEqual(opts["ratio"]["description"], "")
        # A module that cannot be loaded is named with the reason, not dropped
        # and not fatal to the others.
        for bad in ("sfp_syntax", "sfp_notplugin", "sfp_noclass"):
            self.assertTrue(found[bad]["error"], bad)
            self.assertNotIn("summary", found[bad])
        self.assertIn("SyntaxError", found["sfp_syntax"]["error"])
        self.assertIn("not a SpiderFootPlugin", found["sfp_notplugin"]["error"])

    def test_every_shipped_legacy_module_loads(self):
        legacy = os.path.join(ROOT, "legacy")
        found = bridge.discover(legacy)
        files = [f for f in os.listdir(legacy) if f.startswith("sfp_") and f.endswith(".py")]
        self.assertEqual(len(found), len(files))
        broken = {m["name"]: m["error"] for m in found if m["error"]}
        self.assertEqual(broken, {})
        for m in found:
            self.assertTrue(m["summary"], m["name"])
            self.assertTrue(m["watched"], m["name"])
            for o in m["options"]:
                self.assertIsInstance(o["default"], str, f'{m["name"]}.{o["key"]}')

    # ---- options ----

    def test_option_values_cross_as_strings_and_come_back_typed(self):
        for value in (True, False, 0, 42, 1.5, "text", "", ["a", "b"], []):
            self.assertEqual(bridge._coerce(value, bridge._s(value)), value, repr(value))
        self.assertEqual(bridge._s(None), "")
        self.assertEqual(bridge._coerce(True, "YES"), True)
        self.assertEqual(bridge._coerce(True, "0"), False)
        # A value that is not a number keeps the module's default.
        self.assertEqual(bridge._coerce(10, "many"), 10)
        self.assertEqual(bridge._coerce(0.5, "half"), 0.5)
        self.assertEqual(bridge._coerce(["x"], "a,,b"), ["a", "b"])

    def test_runner_gives_the_module_typed_options_and_the_global_ones(self):
        r = self.runner(opts={"limit": "25", "verify": "false", "names": "x,y,z", "api_key": "k", "unknown": "1"})
        o = r.inst.opts
        self.assertEqual(o["limit"], 25)
        self.assertIs(o["verify"], False)
        self.assertEqual(o["names"], ["x", "y", "z"])
        self.assertEqual(o["api_key"], "k")
        self.assertEqual(o["ratio"], 0.5)
        # An option the module does not declare is not passed on.
        self.assertNotIn("unknown", o)
        # The legacy engine merged its global options into each module's.
        self.assertEqual(o["_fetchtimeout"], bridge.GLOBAL_OPTS["_fetchtimeout"])
        self.assertIsInstance(o["_internettlds"], list)
        self.assertIn("com", o["_internettlds"])
        self.assertFalse(r.setup_error)

    def test_the_proxy_is_split_into_the_legacy_fields(self):
        cases = {
            "socks5://127.0.0.1:9050": ("5", "127.0.0.1", "9050"),
            "socks4://10.0.0.1:1080": ("4", "10.0.0.1", "1080"),
            "http://proxy.example:8080": ("HTTP", "proxy.example", "8080"),
            "": ("", "", ""),
        }
        for proxy, (kind, host, port) in cases.items():
            o = self.runner(proxy=proxy).inst.opts
            self.assertEqual((o["_socks1type"], o["_socks2addr"], o["_socks3port"]), (kind, host, port), proxy)

    # ---- running ----

    def test_handle_returns_what_the_module_emitted(self):
        r = self.runner(opts={"limit": "3"})
        res = r.handle("INTERNET_NAME", "www.example.com", "dns_resolve", False)
        self.assertIsNone(res["error"])
        self.assertEqual(
            res["events"],
            [
                {"type": "IP_ADDRESS", "data": "192.0.2.7", "confidence": 80, "visibility": 100, "risk": 5},
                {"type": "RAW_RIR_DATA", "data": "{'limit': 3}", "confidence": 100, "visibility": 100, "risk": 0},
            ],
        )
        # Each call returns its own events only.
        again = r.handle("INTERNET_NAME", "api.example.com", "dns_resolve", False)
        self.assertEqual(len(again["events"]), 2)

    def test_the_module_sees_the_event_with_its_source(self):
        r = self.runner()
        r.handle("INTERNET_NAME", "www.example.com", "crtsh", False)
        r.handle("INTERNET_NAME", "example.com", "spiderfootplus", True)
        self.assertEqual(
            r.inst.seen,
            [
                # Not from the target itself: the source is an event of the same kind.
                ("INTERNET_NAME", "www.example.com", "crtsh", "INTERNET_NAME"),
                # From the target: the source is ROOT.
                ("INTERNET_NAME", "example.com", "spiderfootplus", "ROOT"),
            ],
        )
        self.assertEqual(r.inst.getTarget().targetValue, "example.com")

    def test_an_exception_is_an_error_not_a_crash(self):
        r = self.runner()
        res = r.handle("INTERNET_NAME", "boom.example.com", "x", False)
        self.assertEqual(res["events"], [])
        self.assertIn("ValueError: the source answered nonsense", res["error"])
        # The module still works afterwards.
        self.assertIsNone(r.handle("INTERNET_NAME", "ok.example.com", "x", False)["error"])

    def test_a_module_that_fails_setup_says_so(self):
        self.assertTrue(self.runner("sfp_setupfail").setup_error)

    def test_a_module_never_stops_or_writes_through_the_legacy_engine(self):
        r = self.runner()
        self.assertFalse(r.inst.checkForStop())
        # Events go to the bridge, not to a queue or a database.
        self.assertEqual(r.inst.notifyListeners.__self__, r)


if __name__ == "__main__":
    unittest.main(verbosity=1)
