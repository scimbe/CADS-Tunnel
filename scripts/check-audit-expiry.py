#!/usr/bin/env python3
"""Fail when a documented expiry in .cargo/audit.toml has passed (R2-5).

The ignore block states "EXPIRES 2027-02-13 -- re-run cargo audit ... before this date", but
nothing enforced the date: the ignores would have outlived their review forever. This guard
reads every `EXPIRES YYYY-MM-DD` in the file and fails on the first day on which one is due
(today >= date), so the review is forced instead of remembered. It also fails when the file
ignores advisories but states NO expiry at all (an ignore without a review date is the
original problem), and when a date is malformed.

Usage: check-audit-expiry.py [audit.toml]     (default: .cargo/audit.toml)
Test hook: CT_AUDIT_TODAY=YYYY-MM-DD overrides today's date.
Exit: 0 fine, 1 expired or undated, 2 unreadable.
"""
import datetime
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / ".cargo" / "audit.toml"
try:
    text = path.read_text()
except OSError as e:
    print(f"check-audit-expiry: cannot read {path}: {e}", file=sys.stderr)
    sys.exit(2)

today_s = os.environ.get("CT_AUDIT_TODAY")
try:
    today = datetime.date.fromisoformat(today_s) if today_s else datetime.date.today()
except ValueError:
    print(f"check-audit-expiry: CT_AUDIT_TODAY={today_s!r} is not YYYY-MM-DD", file=sys.stderr)
    sys.exit(2)

bad = 0
dates = []
for no, line in enumerate(text.splitlines(), 1):
    for m in re.finditer(r"\bEXPIRES\s+(\S+)", line):
        raw = m.group(1).rstrip(".,;)")
        try:
            d = datetime.date.fromisoformat(raw)
        except ValueError:
            print(f"{path.name}:{no}: EXPIRES date {raw!r} is not YYYY-MM-DD")
            bad += 1
            continue
        dates.append(d)
        if today >= d:
            print(f"{path.name}:{no}: ignore block EXPIRED on {d} (today {today}): re-run "
                  f"`cargo audit`, then remove the block or re-justify it with a new date")
            bad += 1

# ignore = [ "RUSTSEC-..." ]: any non-comment RUSTSEC id counts as an ignore
ignores = [l for l in text.splitlines() if re.match(r'\s*"RUSTSEC-\d+-\d+"', l)]
if ignores and not dates and not bad:
    print(f"{path.name}: {len(ignores)} ignored advisories but no `EXPIRES YYYY-MM-DD` anywhere")
    bad += 1

if bad:
    sys.exit(1)
nxt = min(dates).isoformat() if dates else "-"
print(f"check-audit-expiry: {len(ignores)} ignores, earliest expiry {nxt}, today {today}: ok")
