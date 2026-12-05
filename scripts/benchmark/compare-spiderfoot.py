"""Compare a SpiderFoot JSON export with a Spiderfootplus JSON export of the
same target. The same as `bench.py compare`; kept under its old name.

Usage: python -I scripts/benchmark/compare-spiderfoot.py <spiderfoot.json> <spiderfootplus.json> <domain>"""
import os
import sys

# -I leaves this folder off the import path; bench.py sits next to this file.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bench  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    bench.main(["compare"] + sys.argv[1:4])
