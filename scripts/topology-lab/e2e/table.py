#!/usr/bin/env python3
"""table.py <results dir>: one line per scenario result file; exit 1 if any scenario that decides says FAIL (or CHECK)."""
import glob, json, os, sys
d = sys.argv[1]; bad = 0
print(f"{'scenario':<22}{'result':<8}key numbers")
for f in sorted(glob.glob(os.path.join(d, "*.json"))):
    for name, v in json.load(open(f)).items():
        r = v.get("result", "?"); bad += r in ("FAIL", "CHECK")
        nums = {k: x for k, x in v.items() if isinstance(x, (int, float)) and not isinstance(x, bool)}
        print(f"{name:<22}{r:<8}{json.dumps(nums)[:110]}")
sys.exit(1 if bad else 0)
