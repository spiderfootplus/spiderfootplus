"""Offline checks for legacy modules ported to changed upstream APIs
(Censys Platform v3, VirusTotal v3, Etherscan v2, the DNSDumpster API).
Each module runs against a stub `sf` whose fetchUrl returns a canned answer
in the documented format; emitted events and errors are checked.

Run: python -I modules/tests/legacy_ports.py modules"""
import importlib.util
import json
import sys
from datetime import datetime, timezone

root = sys.argv[1]
sys.path.insert(0, root + "/shim")
from spiderfoot import SpiderFootEvent  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, f"{root}/legacy/{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return getattr(m, name), m


class Stub:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def fetchUrl(self, url, **kw):
        self.calls.append((url, kw))
        for needle, res in self.answers:
            if needle in url:
                return res
        return {"code": "404", "content": None, "headers": {}}

    def validIP(self, s):
        return s.count(".") == 3 and all(p.isdigit() for p in s.split("."))

    def resolveHost(self, h):
        return ["192.0.2.1"]

    def resolveHost6(self, h):
        return []

    def hashstring(self, s):
        return s

    def validIpNetwork(self, s):
        return "/" in s

    def isDomain(self, h, tlds):
        return h.count(".") == 1


def run(name, answers, event_type, data, opts):
    cls, mod = load(name)
    p = cls()
    sf = Stub(answers)
    base = {"_fetchtimeout": 5, "_useragent": "test", "_internettlds": []}
    p.setup(sf, {**base, **opts})
    p.sf = sf
    out = []
    p.notifyListeners = lambda e: out.append((e.eventType, e.data))
    p.checkForStop = lambda: False
    errors = []
    p.error = lambda m: errors.append(m)
    def matches(self, n, includeParents=False, includeChildren=True):
        n = n.lower()
        if n == "example.com":
            return True
        return includeChildren and n.endswith(".example.com")
    p.getTarget = lambda: type("T", (), {"matches": matches})()
    root_ev = SpiderFootEvent("ROOT", data, "", None)
    ev = SpiderFootEvent(event_type, data, "test", root_ev)
    p.handleEvent(ev)
    return out, errors, sf.calls, mod


ok = True


def check(label, cond, detail=""):
    global ok
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if not cond else ""))
    ok = ok and cond


# --- Censys Platform v3 host lookup
now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
host = {"result": {"resource": {
    "ip": "192.0.2.10",
    "location": {"city": "Ashburn", "province": "Virginia", "postal_code": "20147", "country": "United States", "continent": "North America"},
    "autonomous_system": {"asn": 64500, "name": "EXAMPLE-AS", "bgp_prefix": "192.0.2.0/24"},
    "operating_system": {"vendor": "Canonical", "product": "Ubuntu Linux", "version": "22.04"},
    "services": [
        {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp", "scan_time": now,
         "software": [{"vendor": "nginx", "product": "nginx", "version": "1.18.0"}]},
        {"port": 53, "protocol": "DNS", "transport_protocol": "udp", "scan_time": now},
    ],
}}}
out, errors, calls, _ = run("sfp_censys", [("/v3/global/asset/host/", {"code": "200", "content": json.dumps(host)})],
                            "IP_ADDRESS", "192.0.2.10", {"api_key": "pat", "delay": 0})
types = {t for t, _ in out}
check("censys: v3 URL and bearer token", calls and calls[0][0].endswith("/v3/global/asset/host/192.0.2.10")
      and calls[0][1]["headers"]["Authorization"] == "Bearer pat", calls)
check("censys: tcp and udp ports (lowercase transport)", ("TCP_PORT_OPEN", "192.0.2.10:443") in out and ("UDP_PORT_OPEN", "192.0.2.10:53") in out, out)
check("censys: software, geo, AS, OS", {"SOFTWARE_USED", "GEOINFO", "BGP_AS_MEMBER", "OPERATING_SYSTEM"} <= types, types)
check("censys: no errors", not errors, errors)
old = json.loads(json.dumps(host))
for s in old["result"]["resource"]["services"]:
    s["scan_time"] = "2020-01-01T00:00:00Z"
out, errors, _, _ = run("sfp_censys", [("/v3/", {"code": "200", "content": json.dumps(old)})], "IP_ADDRESS", "192.0.2.10", {"api_key": "pat", "delay": 0, "age_limit_days": 90})
check("censys: stale host is skipped", not any(t == "TCP_PORT_OPEN" for t, _ in out), out)
out, errors, _, _ = run("sfp_censys", [("/v3/", {"code": "401", "content": "{}"})], "IP_ADDRESS", "192.0.2.10", {"api_key": "bad", "delay": 0})
check("censys: bad token is an error", errors and "token" in errors[0], errors)

# --- VirusTotal v3
def vt(stats):
    return {"code": "200", "content": json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}})}
answers = [
    ("domains/www.example.com/subdomains", {"code": "200", "content": json.dumps({"data": [{"id": "api.www.example.com"}]})}),
    ("domains/www.example.com/siblings", {"code": "200", "content": json.dumps({"data": [{"id": "other.net"}]})}),
    ("domains/www.example.com", vt({"malicious": 3, "harmless": 60, "undetected": 7})),
]
out, errors, calls, _ = run("sfp_virustotal", answers, "INTERNET_NAME", "www.example.com", {"api_key": "k", "publicapi": False, "verify": False})
check("virustotal: v3 URL and x-apikey", calls[0][0] == "https://www.virustotal.com/api/v3/domains/www.example.com" and calls[0][1]["headers"] == {"x-apikey": "k"}, calls[:1])
mal = [d for t, d in out if t == "MALICIOUS_INTERNET_NAME"]
check("virustotal: malicious verdict with engine count", mal and "3 of 70 engines" in mal[0], out)
check("virustotal: subdomains and siblings", ("INTERNET_NAME", "api.www.example.com") in out and ("AFFILIATE_INTERNET_NAME", "other.net") in out, out)
out, errors, _, _ = run("sfp_virustotal", [("domains/", vt({"malicious": 0, "harmless": 70}))], "INTERNET_NAME", "clean.example.com", {"api_key": "k", "publicapi": False, "verify": False})
check("virustotal: clean host is not flagged", not any(t.startswith("MALICIOUS") for t, _ in out), out)

# --- Etherscan v2
out, errors, calls, _ = run("sfp_etherscan", [("api.etherscan.io/v2/api", {"code": "200", "content": json.dumps({"status": "1", "message": "OK", "result": "1500000000000000000"})})],
                            "ETHEREUM_ADDRESS", "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae", {"api_key": "k", "pause": 0})
check("etherscan: v2 URL with chainid", "v2/api?chainid=1&" in calls[0][0], calls[0][0])
check("etherscan: balance in ETH", ("ETHEREUM_BALANCE", "1.5 ETH") in out, out)
out, errors, _, _ = run("sfp_etherscan", [("etherscan", {"code": "200", "content": json.dumps({"status": "0", "message": "NOTOK", "result": "Missing/Invalid API Key"})})],
                        "ETHEREUM_ADDRESS", "0xabc", {"api_key": "k", "pause": 0})
check("etherscan: error answer is reported, not parsed as a balance", errors and not out, (errors, out))

# --- DNSDumpster API
dd = {"a": [{"host": "www.example.com", "ips": [{"ip": "192.0.2.1"}]}], "mx": [{"host": "mail.example.com"}], "ns": [{"host": "ns1.dnsprovider.net"}], "cname": [], "txt": []}
cls, mod = load("sfp_dnsdumpster")
mod.time.sleep = lambda s: None
out, errors, calls, _ = run("sfp_dnsdumpster", [("api.dnsdumpster.com/domain/example.com", {"code": "200", "content": json.dumps(dd)})],
                            "DOMAIN_NAME", "example.com", {"api_key": "k"})
check("dnsdumpster: API with X-API-Key", calls and calls[0][1]["headers"] == {"X-API-Key": "k"}, calls)
check("dnsdumpster: target subdomains only", sorted(d for t, d in out) == ["mail.example.com", "www.example.com"], out)

# --- zone transfer: hosts from a parsed zone (apex, multi-record nodes)
import dns.zone  # noqa: E402
_, zx = load("sfp_dnszonexfer")
z = dns.zone.from_text("""$ORIGIN example.com.
@ 3600 IN SOA ns1 admin 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN A 192.0.2.1
www 3600 IN NS ns1.other.net.
www 3600 IN A 192.0.2.2
mail 3600 IN MX 10 mx.example.com.
alias 3600 IN CNAME www
caa 3600 IN CAA 0 issue "letsencrypt.org"
""", relativize=True)
check("dnszonexfer: apex, multi-record node, alias; no MX/CAA-only names",
      zx.hosts_in_zone(z, "example.com") == ["alias.example.com", "example.com", "www.example.com"],
      zx.hosts_in_zone(z, "example.com"))

# --- filemeta: PDF metadata through pypdf
import io  # noqa: E402
import pypdf  # noqa: E402
w = pypdf.PdfWriter()
for _ in range(4):  # the module ignores files under 512 bytes
    w.add_blank_page(100, 100)
w.add_metadata({"/Producer": "Acme PDF 3.1", "/Creator": "Word 2019"})
buf = io.BytesIO()
w.write(buf)
out, errors, _, _ = run("sfp_filemeta", [("report.pdf", {"code": "200", "content": buf.getvalue(), "headers": {}})],
                        "LINKED_URL_INTERNAL", "https://example.com/report.pdf",
                        {"fileexts": ["pdf"], "timeout": 5})
check("filemeta: PDF producer and creator", ("SOFTWARE_USED", "Acme PDF 3.1") in out and ("SOFTWARE_USED", "Word 2019") in out, (out, errors))

# --- accounts: POST bodies carry the username, site headers are sent
cls, _ = load("sfp_accounts")
p = cls()
sf = Stub([("lookup", {"code": "200", "content": "profile of alice found", "headers": {}})])
p.sf = sf
p.opts = {**p.opts, "_fetchtimeout": 5, "_useragent": "test", "musthavename": False}
p.siteResults = {}
import threading  # noqa: E402
p.lock = threading.Lock()
p.checkSite("alice", {"name": "Example", "cat": "social", "uri_check": "https://example.net/lookup",
                      "post_body": '{"user":"{account}"}', "headers": {"Content-Type": "application/json"},
                      "e_code": 200, "e_string": "profile of", "m_code": 404})
url, kw = sf.calls[0]
check("accounts: username in POST body", kw.get("postData") == '{"user":"alice"}', kw)
check("accounts: site headers sent", kw.get("headers") == {"Content-Type": "application/json"}, kw)
check("accounts: site found", any(v for v in p.siteResults.values()), p.siteResults)

sys.exit(0 if ok else 1)
