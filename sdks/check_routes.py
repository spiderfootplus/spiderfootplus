"""Fail if a route in openapi.yaml is missing from an SDK.

Every path in crates/spiderfootplus-api/static/openapi.yaml must appear in
each SDK's source, with its {param} parts written however the language
interpolates (f"{...}" in Python, `${...}` in TypeScript). Run from the
repository root: python sdks/check_routes.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "crates/spiderfootplus-api/static/openapi.yaml"
SDKS = {
    "python": ROOT / "sdks/python/src/spiderfootplus_client/client.py",
    "typescript": ROOT / "sdks/typescript/src/index.ts",
}

paths = re.findall(r"^  (/api/[^:\s]*):\s*$", SPEC.read_text(encoding="utf-8"), re.M)
if not paths:
    sys.exit(f"no paths found in {SPEC}")

missing = []
for name, src_path in SDKS.items():
    src = src_path.read_text(encoding="utf-8")
    for p in paths:
        pattern = "".join(
            r"\$?\{[^}]+\}" if part.startswith("{") else re.escape(part)
            for part in re.split(r"(\{[^}]+\})", p)
        )
        # The path must end there: /api/scans must not be satisfied by /api/scans/{id}.
        if not re.search(pattern + r"[\"'`?]", src):
            missing.append(f"{name}: {p}")

if missing:
    print("routes in openapi.yaml with no SDK method:")
    print("\n".join(f"  {m}" for m in missing))
    sys.exit(1)
print(f"ok: all {len(paths)} routes are covered by {', '.join(SDKS)}")
