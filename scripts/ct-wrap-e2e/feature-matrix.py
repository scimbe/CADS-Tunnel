#!/usr/bin/env python3
"""Guard of the ct-wrap feature matrix (deterministic, no build).

The workspace is built in two configurations: without a feature, which is what
docker/Dockerfile builds by default and what runs in production until an operator asks for
more, and with `--features ct-wrap`. Both have to be tested, and a test run must not quietly
be a run of the other one. This script fails when

 1. a workspace member switches the feature `ct-wrap` on through a dependency declaration
    (a self dev-dependency did that until the acceptance review of ce00e9c: every
    `cargo test --workspace` then built with the feature, and the configuration of the
    production images was never run by a test),
 2. the graph cargo resolves for the workspace without a feature (dev-dependencies
    included) gives a member the feature `ct-wrap` or reaches a libcrux package,
 3. .github/workflows/ci.yml lacks one of the two test runs, or
 4. docker/Dockerfile builds anything but one of the two tested configurations, or
    .github/workflows/images.yml does not build both.

Usage: feature-matrix.py [repository root]     exit 0 = holds, 1 = finding, 2 = cannot judge
"""
import json
import re
import subprocess
import sys
from pathlib import Path

FEATURE = "ct-wrap"


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2])
    try:
        raw = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=root, check=True, capture_output=True, text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or str(e)
        print(f"feature-matrix: cannot judge, cargo metadata failed: {detail.strip()[:300]}", file=sys.stderr)
        return 2
    meta = json.loads(raw)
    members = set(meta["workspace_members"])
    by_id = {p["id"]: p for p in meta["packages"]}
    member_names = {by_id[m]["name"] for m in members}
    findings = []
    if not any(FEATURE in by_id[m]["features"] for m in members):
        print(f"feature-matrix: cannot judge, no workspace member declares the feature {FEATURE}", file=sys.stderr)
        return 2

    # 1. declarations
    for m in sorted(members):
        pkg = by_id[m]
        for dep in pkg["dependencies"]:
            if dep["name"] in member_names and FEATURE in dep.get("features", []):
                kind = dep.get("kind") or "normal"
                findings.append(
                    f"{pkg['name']}: the {kind} dependency on {dep['name']} switches {FEATURE} on; "
                    f"the feature comes from the command line only"
                )

    # 2. the resolved graph without a feature
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    for m in sorted(members):
        if FEATURE in nodes[m]["features"]:
            findings.append(f"{by_id[m]['name']}: {FEATURE} is active in the workspace graph without a feature")
    seen, stack = set(), list(members)
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        stack.extend(d["pkg"] for d in nodes[node]["deps"])
    reached = sorted(by_id[n]["name"] for n in seen if by_id[n]["name"].startswith("libcrux"))
    if reached:
        findings.append(f"the workspace graph without a feature reaches {', '.join(reached)}")

    # 3. CI runs both configurations
    ci = (root / ".github/workflows/ci.yml").read_text()
    runs = re.findall(r"^\s*run:\s*(cargo test --workspace[^\n]*)$", ci, re.M)
    if not any("--features" not in r for r in runs):
        findings.append("ci.yml has no `cargo test --workspace` without a feature (the default image build)")
    if not any(f"--features {FEATURE}" in r for r in runs):
        findings.append(f"ci.yml has no `cargo test --workspace --features {FEATURE}`")

    # 4. the images are built in the tested configurations, and in both
    docker = (root / "docker/Dockerfile").read_text()
    builds = re.findall(r"cargo build --release --workspace[^\n\\]*", docker)
    wanted = 'cargo build --release --workspace --bins --locked ${CT_FEATURES:+--features "$CT_FEATURES"}'
    if [b.strip() for b in builds] != [wanted]:
        findings.append(f"docker/Dockerfile: the workspace build is {builds}, expected exactly `{wanted}`")
    if not re.search(r'case "\$CT_FEATURES" in\s*""\|ct-wrap\)', docker):
        findings.append("docker/Dockerfile: CT_FEATURES is not restricted to the two tested configurations")
    images = (root / ".github/workflows/images.yml").read_text()
    for needle in ('features: ""', f'features: "{FEATURE}"', "CT_FEATURES=${{ matrix.features }}"):
        if needle not in images:
            findings.append(f"images.yml: `{needle}` is missing, the pipeline does not build both configurations")

    for f in findings:
        print(f"FINDING {f}")
    if findings:
        print(f"feature-matrix: {len(findings)} finding(s)")
        return 1
    print(f"feature-matrix: ok ({len(members)} members, {FEATURE} off in the default graph, no libcrux reached, CI tests and images build both configurations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
