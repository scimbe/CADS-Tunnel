#!/usr/bin/env python3
"""Guard: every image referenced under docker/deploy carries an explicit, non-`latest` tag.

Why: an untagged `image: ct-testbed` is implicitly `:latest`. A production override pinned
edge and control-plane, but masque-proxy (same image, shared netns) was forgotten and kept
running a weeks-old image with critical CVEs (2026-12-21). The rule is deterministic, so a
missing tag fails CI instead of surviving until somebody notices.

Accepted: `name:tag`, `name:tag@sha256:...`, `name@sha256:...`, and `name:${VAR:?message}`
(required variable, no default). Rejected: no tag, `:latest`, `${VAR}` / `${VAR:-x}` /
`${VAR-x}` tags (a default or an empty value silently becomes something unpinned).
Second rule (#1029): the backup/verify/restore path (scripts/backup-*.sh, restore-selfhost.sh,
lib-backup*.sh) must not install packages at runtime (`apk add`, `apt-get install`, `pip install`,
...) -- the nightly backup then depends on a package mirror. The helper image in
scripts/lib-backup-image.sh must be a local `ct-*:<tag>` image (explicit tag, not latest) or an
OFFICIAL image (no publisher namespace) pinned by `@sha256:` digest; third-party publishers
are rejected. docker/deploy/backup-helper.Dockerfile must take its FROM by digest and install
packages only with exact versions (`apk add pkg=ver`).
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

# --- #1029: no runtime package install in the backup path, helper image pinned by digest
INSTALL = re.compile(r"\b(?:apk\s+(?:--?\S+\s+)*(?:add|upgrade)|apt(?:-get)?\s+(?:-\S+\s+)*(?:install|upgrade)|"
                     r"yum\s+install|dnf\s+install|pip3?\s+install|npm\s+(?:i|install)|cargo\s+install)\b")
BACKUP_FILES = sorted(p for pat in ("backup-*.sh", "restore-selfhost.sh", "lib-backup*.sh")
                      for p in (root / "scripts").glob(pat) if not p.name.endswith(".test.sh"))
for f in BACKUP_FILES:
    for n, line in enumerate(f.read_text().splitlines(), 1):
        code = line.split("#", 1)[0] if line.lstrip().startswith("#") else line
        if INSTALL.search(code) and not line.lstrip().startswith("#"):
            bad.append(f"{f.relative_to(root)}:{n}: runtime package install in the backup path (use the pinned helper image): {line.strip()[:100]}")
helper = root / "scripts" / "lib-backup-image.sh"
if not helper.is_file():
    bad.append("scripts/lib-backup-image.sh: missing (backup helper image)")
else:
    m = re.search(r'^BACKUP_HELPER_IMAGE="\$\{CADS_BACKUP_HELPER_IMAGE:-([^}"]+)\}"', helper.read_text(), re.M)
    ref = m.group(1) if m else ""
    local_ok = re.fullmatch(r"ct-[a-z0-9-]+:(?!latest$)[A-Za-z0-9][A-Za-z0-9._-]*", ref)
    # official = a single path component (docker.io/library/<name>), digest-pinned
    official_ok = re.fullmatch(r"(?:docker\.io/library/)?[a-z0-9][a-z0-9._-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}", ref)
    if not (local_ok or official_ok):
        bad.append(f"scripts/lib-backup-image.sh: BACKUP_HELPER_IMAGE '{ref}' must be a local ct-*:<tag> image "
                   "(not latest) or an official image by @sha256 digest -- no third-party publishers")
    seen += 1
    if local_ok:
        df = root / "docker" / "deploy" / "backup-helper.Dockerfile"
        if not df.is_file():
            bad.append("docker/deploy/backup-helper.Dockerfile: missing (the ct-* helper image is built from it)")
        else:
            text = df.read_text()
            froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
            for fr in froms:
                if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}", fr) or "/" in fr.replace("docker.io/library/", ""):
                    bad.append(f"docker/deploy/backup-helper.Dockerfile: FROM {fr} must be an official image pinned by @sha256 digest")
            if not froms:
                bad.append("docker/deploy/backup-helper.Dockerfile: no FROM line")
            for n, line in enumerate(text.splitlines(), 1):
                if re.search(r"\bapk\s+(?:--?\S+\s+)*add\b", line) and not line.lstrip().startswith("#"):
                    pkgs = [t for t in re.split(r"\s+", line.split("add", 1)[1]) if t and not t.startswith("-") and t not in ("&&", "\\")]
                    unpinned = [t for t in pkgs if "=" not in t]
                    if unpinned:
                        bad.append(f"docker/deploy/backup-helper.Dockerfile:{n}: apk packages without exact version: {' '.join(unpinned)}")

if seen == 0:
    print("check-pinned-images: no image lines found -- scanner broken or wrong ROOT", file=sys.stderr)
    sys.exit(2)
for b in bad:
    print("UNPINNED " + b)
print(f"check-pinned-images: {seen} image references, {len(bad)} violations")
sys.exit(1 if bad else 0)
