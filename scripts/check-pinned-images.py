#!/usr/bin/env python3
"""Guard: every image referenced under docker/deploy carries an explicit, non-`latest` tag.

Why: an untagged `image: ct-testbed` is implicitly `:latest`. A production override pinned
edge and control-plane, but masque-proxy (same image, shared netns) was forgotten and kept
running a weeks-old image with critical CVEs (2026-12-21). The rule is deterministic, so a
missing tag fails CI instead of surviving until somebody notices.

Accepted: `name:tag`, `name:tag@sha256:...`, `name@sha256:...`, and `name:${VAR:?message}`
(required variable, no default). Rejected: no tag, `:latest`, `${VAR}` / `${VAR:-x}` /
`${VAR-x}` tags (a default or an empty value silently becomes something unpinned).
Usage: check-pinned-images.py [ROOT]   (ROOT defaults to the repo root; scans ROOT/docker/deploy)
Exit: 0 clean, 1 violations, 2 the scanner found no image lines at all (it would read as clean).
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
scan = root / "docker" / "deploy"
IMAGE = re.compile(r"""^\s*(?:-\s+)?image:\s*["']?([^\s"'#]+)""")
VAR_REQUIRED = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:\?[^}]+\}$")

def problem(ref):
    if "@sha256:" in ref:
        return None
    # split off the tag at the last ':' that is not inside ${...} and not part of a registry port
    head, tag = ref, None
    m = re.match(r"^(.*?):(\$\{[^}]*\}|[^:/]+)$", ref)
    if m:
        head, tag = m.group(1), m.group(2)
    if tag is None:
        return "no tag (implicitly :latest)"
    if tag == "latest":
        return ":latest"
    if tag.startswith("${"):
        return None if VAR_REQUIRED.match(tag) else "variable tag without required form ${VAR:?message}"
    return None

seen = 0
bad = []
for f in sorted(scan.rglob("*")):
    if f.suffix not in (".yml", ".yaml") or not f.is_file():
        continue
    for n, line in enumerate(f.read_text().splitlines(), 1):
        m = IMAGE.match(line)
        if not m:
            continue
        seen += 1
        why = problem(m.group(1))
        if why:
            bad.append(f"{f.relative_to(root)}:{n}: image {m.group(1)}: {why}")

if seen == 0:
    print("check-pinned-images: no image lines found -- scanner broken or wrong ROOT", file=sys.stderr)
    sys.exit(2)
for b in bad:
    print("UNPINNED " + b)
print(f"check-pinned-images: {seen} image references, {len(bad)} violations")
sys.exit(1 if bad else 0)
