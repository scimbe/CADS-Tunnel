#!/usr/bin/env python3
"""Guard: what CI and the Dockerfiles pull in is fixed to exact content, and is kept current.

Why: `uses: actions/checkout@v4` or `FROM ubuntu:24.04` runs whatever the tag points to on that
day; whoever can move the tag runs code in our jobs (some of them hold a write or signing token).
A pin alone goes stale, so the second half of the rule is that Dependabot covers every pin.

Rules
  1. `uses:` in .github: a full 40-digit commit SHA plus the version as a comment on the same line
     (`owner/repo@<sha> # v4.4.0`; Dependabot updates both). Local actions (`./...`) are exempt,
     `docker://` needs a sha256 digest.
  2. `FROM` in every Dockerfile: `@sha256:<digest>`. Build stages and `scratch` are exempt.
  3. `cargo install` in a workflow: an exact `--version`, and no `|| true` that hides a failure.
  4. `image:` in compose and Kubernetes files: `@sha256:<digest>`. Our own images (`ct-*`) are built
     locally and exempt; docker/deploy has its own rule for them (check-pinned-images.py).
  5. .github/dependabot.yml covers `github-actions` and the directory of every Dockerfile, foreign
     compose/Kubernetes image, Cargo.lock and package-lock.json -- a new one fails here until it
     gets updates too.

Usage: check-pinned-ci.py [ROOT]     Exit: 0 clean, 1 violations, 2 nothing found to check.
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
SKIP = {".git", "target", "node_modules"}
USES = re.compile(r"""^\s*(?:-\s+)?uses:\s*["']?([^\s"'#]+)["']?\s*(#.*)?$""")
SHA = re.compile(r"@[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
bad, seen = [], 0


def report(path, line, text):
    bad.append(f"{path.relative_to(root)}:{line}: {text}")


workflows = [p for p in sorted((root / ".github").rglob("*.y*ml")) if p.name not in ("dependabot.yml", "dependabot.yaml")]
for f in workflows:
    for n, line in enumerate(f.read_text().splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        m = USES.match(line)
        if m:
            seen += 1
            ref, comment = m.group(1), m.group(2) or ""
            if ref.startswith("./"):
                pass
            elif ref.startswith("docker://"):
                if not DIGEST.search(ref):
                    report(f, n, f"{ref}: no sha256 digest")
            elif not SHA.search(ref):
                report(f, n, f"{ref}: not a full commit SHA")
            elif not re.match(r"#\s*v\d+\.\d+", comment):
                report(f, n, f"{ref}: version comment missing (`# v1.2.3`)")
        if re.search(r"\bcargo install\b", line):
            seen += 1
            if not re.search(r"--version[ =]\d+\.\d+\.\d+", line):
                report(f, n, "cargo install without an exact --version")
            if "|| true" in line:
                report(f, n, "cargo install hides its failure with `|| true`")

need = set()  # (ecosystem, directory) that Dependabot has to cover
for f in sorted(root.rglob("*")):
    rel = f.relative_to(root)
    if SKIP & set(rel.parts) or not f.is_file():
        continue
    where = "/" + "/".join(rel.parts[:-1])
    if f.name == "Cargo.lock":
        need.add(("cargo", where))
    elif f.name == "package-lock.json":
        need.add(("npm", where))
    elif re.search(r"(^|\.)dockerfile($|\.)", f.name, re.I):
        need.add(("docker", where))
        stages = set()
        for n, line in enumerate(f.read_text().splitlines(), 1):
            m = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*(?:#.*)?$", line, re.I)
            if not m:
                continue
            seen += 1
            image, stage = m.group(1), m.group(2)
            if image.lower() != "scratch" and image.lower() not in stages and not DIGEST.search(image):
                report(f, n, f"FROM {image}: no sha256 digest")
            if stage:
                stages.add(stage.lower())
    elif f.suffix in (".yml", ".yaml") and rel.parts[0] != ".github":
        for n, line in enumerate(f.read_text().splitlines(), 1):
            m = re.match(r"""^\s*(?:-\s+)?image:\s*["']?([^\s"'#]+)""", line)
            if not m or m.group(1).startswith("ct-"):
                continue
            seen += 1
            if not DIGEST.search(m.group(1)):
                report(f, n, f"image {m.group(1)}: no sha256 digest")
            need.add(("docker-compose" if "compose" in f.name else "docker", where))

if not seen:
    print("check-pinned-ci: found nothing to check -- wrong root?", file=sys.stderr)
    sys.exit(2)

conf = root / ".github" / "dependabot.yml"
text = "\n".join(l for l in (conf.read_text() if conf.is_file() else "").splitlines() if not l.lstrip().startswith("#"))
entries = re.split(r"(?m)^\s*-\s+package-ecosystem:\s*", text)[1:]
kind = lambda e: e.split()[0].strip("\"'")
if not any(kind(e) == "github-actions" for e in entries):
    bad.append(".github/dependabot.yml: no `github-actions` entry, pinned actions would go stale")
listed = set()
for e in entries:
    for d in re.findall(r"""(?m)^\s*(?:-|directory:)\s*["']?(/[^\s"']*)""", e):
        listed.add((kind(e), d))
for eco, d in sorted(need - listed):
    bad.append(f".github/dependabot.yml: no `{eco}` entry for {d}, what it pins would go stale")

for b in bad:
    print(b)
print(f"check-pinned-ci: {seen} references checked, {len(bad)} violation(s)")
sys.exit(1 if bad else 0)
