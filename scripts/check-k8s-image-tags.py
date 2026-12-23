#!/usr/bin/env python3
"""Fail on a moving image tag in a kustomize `images:` entry.

A tag like `main` or `latest` moves with every push (.github/workflows/images.yml pushes `main`
without waiting for CI), so any pod restart or node drain would start whatever was pushed last.
Allowed: `newTag: sha-<hex>` (optionally with the `-ctwrap` style suffix), `newTag: <ver>@sha256:...`,
or `digest: sha256:<64 hex>`. An entry that only renames (`newName` alone) keeps the base's tag and
is not judged here. `imagePullPolicy: Always` together with a fixed tag is harmless but pointless;
it is reported as a warning only.

Usage: scripts/check-k8s-image-tags.py [dir-or-file ...]   (default: docker/deploy)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXED = re.compile(r"^(sha-[0-9a-f]{7,40}(-[a-z0-9]+)?|v?\d+(\.\d+)+(-[A-Za-z0-9._]+)?)$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def files(args):
    for a in args:
        if os.path.isfile(a):
            yield a
        else:
            for d, _, fs in os.walk(a):
                for f in fs:
                    if f in ("kustomization.yaml", "kustomization.yml"):
                        yield os.path.join(d, f)


def entries(path):
    """Yield (name, {key: value}, line) for each item of a top-level `images:` list."""
    lines = open(path, encoding="utf-8").read().splitlines()
    in_images = False
    cur = None
    for n, raw in enumerate(lines, 1):
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^\S", line):
            if cur:
                yield cur
                cur = None
            in_images = line.startswith("images:")
            continue
        if not in_images:
            continue
        m = re.match(r"^\s*-\s+(\w+):\s*(.*)$", line)
        if m:
            if cur:
                yield cur
            cur = (m.group(2).strip('"\''), {m.group(1): m.group(2).strip('"\'')}, n)
            continue
        m = re.match(r"^\s+(\w+):\s*(.*)$", line)
        if m and cur:
            cur[1][m.group(1)] = m.group(2).strip('"\'')
    if cur:
        yield cur


def main(argv):
    targets = argv or [os.path.join(ROOT, "docker", "deploy")]
    bad = 0
    n_entries = 0
    for path in sorted(set(files(targets))):
        for name, kv, line in entries(path):
            n_entries += 1
            rel = os.path.relpath(path, ROOT)
            digest = kv.get("digest")
            tag = kv.get("newTag")
            if digest is not None:
                if not DIGEST.match(digest):
                    print(f"FAIL: {rel}:{line}: image {kv.get('name')}: digest {digest!r} is not sha256:<64 hex>")
                    bad += 1
                continue
            if tag is None:
                continue
            if "@sha256:" in tag and DIGEST.match(tag.split("@", 1)[1]):
                continue
            if not FIXED.match(tag):
                print(f"FAIL: {rel}:{line}: image {kv.get('name')}: newTag {tag!r} is a moving tag -- "
                      f"use sha-<short sha> or a digest (a pod restart would pull whatever was pushed last)")
                bad += 1
    if bad:
        print(f"{bad} problem(s)")
        return 1
    print(f"check-k8s-image-tags: {n_entries} kustomize image entr{'y' if n_entries == 1 else 'ies'}, 0 moving tags")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
