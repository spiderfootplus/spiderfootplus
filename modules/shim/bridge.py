"""
Spiderfootplus <-> legacy Python module bridge.

Loaded by the Rust `spiderfootplus-python` crate. Keeps every legacy `sfp_*` module
running unchanged: we give it the `sf` helper object and `opts` it expects,
intercept `notifyListeners` so emitted events come back to Rust instead of
going into the legacy queue, and never let it touch a database.
"""
import importlib.util
import logging
import os
import sys
import traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

logging.getLogger("spiderfoot").setLevel(logging.WARNING)

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootTarget  # noqa: E402
from sflib import SpiderFoot  # noqa: E402

GLOBAL_OPTS = {
    "_debug": False,
    "_maxthreads": 1,
    "__logging": False,
    "__outputfilter": None,
    "_useragent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "_dnsserver": "",
    "_fetchtimeout": 15,
    "_internettlds": "https://publicsuffix.org/list/effective_tld_names.dat",
    "_internettlds_cache": 72,
    "_genericusers": "abuse,admin,billing,contact,hostmaster,info,jobs,marketing,media,no-reply,noreply,postmaster,press,privacy,root,sales,security,support,sysadmin,webmaster",
    "__database": "",
    "__modules__": None,
    "__correlationrules__": None,
    "_socks1type": "",
    "_socks2addr": "",
    "_socks3port": "",
    "_socks4user": "",
    "_socks5pwd": "",
}


_TLDS = None


def _tld_lines():
    """The public suffix list as lines, which is what legacy modules expect in
    opts['_internettlds']. Uses the copy bundled with `publicsuffixlist`, so
    no network is needed at start-up (the legacy engine fetched it from the web)."""
    global _TLDS
    if _TLDS is None:
        try:
            import publicsuffixlist
            path = os.path.join(os.path.dirname(publicsuffixlist.__file__), "public_suffix_list.dat")
            with open(path, encoding="utf-8", errors="ignore") as f:
                _TLDS = f.read().splitlines()
        except Exception:  # noqa: BLE001
            _TLDS = ["com", "net", "org", "io", "co", "uk", "in"]
    return _TLDS


def _load_class(module_dir: str, name: str):
    path = os.path.join(module_dir, f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cls = getattr(mod, name)
    if not issubclass(cls, SpiderFootPlugin):
        raise TypeError(f"{name} is not a SpiderFootPlugin")
    return cls


def discover(module_dir: str):
    """Return metadata for every loadable legacy module: list of dicts."""
    out = []
    for fn in sorted(os.listdir(module_dir)):
        if not (fn.startswith("sfp_") and fn.endswith(".py")):
            continue
        name = fn[:-3]
        try:
            cls = _load_class(module_dir, name)
            inst = cls()
            meta = getattr(inst, "meta", {}) or {}
            opts = dict(getattr(inst, "opts", {}) or {})
            descs = dict(getattr(inst, "optdescs", {}) or {})
            out.append({
                "name": name,
                "summary": meta.get("summary", ""),
                "categories": list(meta.get("categories", []) or []),
                "use_cases": list(meta.get("useCases", []) or []),
                "flags": list(meta.get("flags", []) or []),
                "watched": list(inst.watchedEvents() or []),
                "produced": list(inst.producedEvents() or []),
                "options": [{"key": k, "default": _s(v), "description": descs.get(k, "")} for k, v in opts.items()],
                "source": (meta.get("dataSource") or {}).get("website"),
                "error": None,
            })
        except Exception as e:  # noqa: BLE001
            out.append({"name": name, "error": f"{type(e).__name__}: {e}"})
    return out


def _s(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return ",".join(str(x) for x in v)
    if v is None:
        return ""
    return str(v)


def _coerce(default, value: str):
    """Turn a string option back into the type the module's default used."""
    if isinstance(default, bool):
        return value.lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        try:
            return int(value)
        except ValueError:
            return default
    if isinstance(default, float):
        try:
            return float(value)
        except ValueError:
            return default
    if isinstance(default, list):
        return [x for x in value.split(",") if x != ""]
    return value


class Runner:
    """One legacy module instance bound to one scan."""

    def __init__(self, module_dir: str, name: str, target_value: str, target_type: str, opts: dict, proxy: str = ""):
        cls = _load_class(module_dir, name)
        self.name = name
        self.inst = cls()
        self.inst.__name__ = name
        gopts = dict(GLOBAL_OPTS)
        if proxy:
            # "socks5://127.0.0.1:9050" -> SpiderFoot's split fields
            kind, _, rest = proxy.partition("://")
            host, _, port = rest.rpartition(":")
            gopts["_socks1type"] = {"socks5": "5", "socks4": "4", "http": "HTTP", "https": "HTTP"}.get(kind, "")
            gopts["_socks2addr"] = host
            gopts["_socks3port"] = port
        gopts["_internettlds"] = _tld_lines()
        self.sf = SpiderFoot(gopts)
        self.inst.setTarget(SpiderFootTarget(target_value, target_type))
        defaults = dict(getattr(self.inst, "opts", {}) or {})
        user = {k: _coerce(defaults.get(k), v) for k, v in opts.items() if k in defaults}
        # The legacy engine merged every global option into each module's opts.
        for k, v in gopts.items():
            user[k] = v
        self.inst.setup(self.sf, user)
        self.inst.setScanId("spiderfootplus")
        self.out = []
        self.inst.notifyListeners = self._capture
        self.inst.checkForStop = lambda: False
        self.root = SpiderFootEvent("ROOT", target_value, "", None)
        self.setup_error = getattr(self.inst, "errorState", False)

    def _capture(self, ev):
        self.out.append(ev)

    def handle(self, event_type: str, data: str, module: str, source_on_target: bool):
        src = self.root if source_on_target else SpiderFootEvent(event_type, data, module, self.root)
        ev = SpiderFootEvent(event_type, data, module, src)
        self.out = []
        try:
            self.inst.handleEvent(ev)
        except Exception:  # noqa: BLE001
            return {"error": traceback.format_exc(limit=3), "events": []}
        events = []
        for e in self.out:
            events.append({
                "type": e.eventType,
                "data": e.data if isinstance(e.data, str) else str(e.data),
                "confidence": int(e.confidence),
                "visibility": int(e.visibility),
                "risk": int(e.risk),
            })
        return {"error": None, "events": events}
