#!/usr/bin/env python3
"""Copy the repository files that crates embed into each crate's `bundled/`
folder, so `cargo publish` packages them. A crate is packaged from its own
folder only; in a checkout, build.rs reads the repository copies instead.

    python scripts/vendor-crate-data.py          # copy
    python scripts/vendor-crate-data.py --clean  # remove the copies
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {
    "spiderfootplus-core": [
        "data/event_types.json",
        "data/providers.yaml",
        "spiderfootplus.example.yaml",
        "correlations",
    ],
    "spiderfootplus-cli": [
        "spiderfootplus.example.yaml",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
    ],
    "spiderfootplus-python": ["modules/shim/bridge.py"],
}

for crate, files in FILES.items():
    dest = ROOT / "crates" / crate / "bundled"
    if dest.exists():
        shutil.rmtree(dest)
    if "--clean" in sys.argv:
        continue
    dest.mkdir()
    for rel in files:
        src = ROOT / rel
        if src.is_dir():
            shutil.copytree(src, dest / src.name)
        else:
            shutil.copy2(src, dest / src.name)
        print(f"{rel} -> crates/{crate}/bundled/{src.name}")
