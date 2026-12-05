"""Compare a SpiderFoot JSON export with a Spiderfootplus JSON export of the
same target. See docs/benchmarks/spiderfoot.md for how both are produced.

Usage: python -I scripts/benchmark/compare-spiderfoot.py <spiderfoot.json> <spiderfootplus.json> <domain>"""
import collections
import json
import re
import sys

sf_path, sfp_path, domain = sys.argv[1:4]


BAD = 0


def load_sf(p):
    # SpiderFoot -o json writes one object per line, comma-terminated; some
    # lines are not valid JSON (unescaped data), so parse line by line.
    global BAD
    out = []
    for line in open(p, encoding="utf-8", errors="replace"):
        line = line.strip().rstrip(",")
        if not line or line in "[]":
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            BAD += 1
    return out


def load_sfp(p):
    raw = open(p, encoding="utf-8", errors="replace").read().strip()
    if raw.startswith("["):
        return json.loads(raw)
    return [json.loads(line) for line in raw.splitlines() if line.strip().startswith("{")]


sf = load_sf(sf_path)
sfp = load_sfp(sfp_path)

on = re.compile(r"(^|\.)" + re.escape(domain) + r"$", re.I)


def norm(h):
    return h.strip().rstrip(".").lower()


# SpiderFoot types are display names ("Internet Name"); Spiderfootplus uses codes.
SF_HOST = {"Internet Name", "Domain Name", "Internet Name - Unresolved"}
SF_IP = {"IP Address", "IPv6 Address"}
SFP_HOST = {"INTERNET_NAME", "DOMAIN_NAME", "INTERNET_NAME_UNRESOLVED"}
SFP_IP = {"IP_ADDRESS", "IPV6_ADDRESS"}

sf_hosts = {norm(e["data"]) for e in sf if e["type"] in SF_HOST and on.search(norm(e["data"]))}
sfp_hosts = {norm(e["data"]) for e in sfp if e["event_type"] in SFP_HOST and on.search(norm(e["data"]))}
sf_ips = {e["data"].strip() for e in sf if e["type"] in SF_IP}
sfp_ips = {e["data"].strip() for e in sfp if e["event_type"] in SFP_IP}
sf_off = {norm(e["data"]) for e in sf if e["type"] in SF_HOST and not on.search(norm(e["data"]))}
sf_aff = [e for e in sf if e["type"].startswith("Affiliate") or "Co-Hosted" in e["type"]]
sf_mal = [e for e in sf if e["type"].startswith("Malicious")]
sfp_mal = [e for e in sfp if e["event_type"].startswith("MALICIOUS")]

print(f"events: SpiderFoot {len(sf)} (+{BAD} unparseable lines), Spiderfootplus {len(sfp)}")
print(f"modules producing events: SpiderFoot {len({e['module'] for e in sf})}, Spiderfootplus {len({e['module'] for e in sfp})}")
print(f"hostnames under {domain}: SpiderFoot {len(sf_hosts)}, Spiderfootplus {len(sfp_hosts)}")
print(f"  only SpiderFoot: {sorted(sf_hosts - sfp_hosts)}")
print(f"  only Spiderfootplus: {sorted(sfp_hosts - sf_hosts)}")
print(f"IP addresses: SpiderFoot {len(sf_ips)}, Spiderfootplus {len(sfp_ips)}; only SpiderFoot: {sorted(sf_ips - sfp_ips)[:10]}")
print(f"hostnames outside {domain} reported as names: SpiderFoot {len(sf_off)}")
print(f"affiliate / co-hosted events: SpiderFoot {len(sf_aff)}")
print(f"'malicious' events: SpiderFoot {len(sf_mal)}, Spiderfootplus {len(sfp_mal)}")
print("SpiderFoot top types:", collections.Counter(e["type"] for e in sf).most_common(12))
print("SpiderFoot 'malicious' samples:", [e["data"][:70] for e in sf_mal[:5]])
print("Spiderfootplus types:", collections.Counter(e["event_type"] for e in sfp).most_common(15))
