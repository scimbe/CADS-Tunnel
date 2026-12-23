#!/usr/bin/env python3
"""Guard (#933): nothing in scripts/, docker/ or CI may execute a remote download unpinned.

The control plane once ran `curl https://get.acme.sh | sh` (later a mutable git tag) in a
process whose environment held the zone-wide deSEC token. Rules, all deterministic:

  R1  a download (curl/wget) piped into a shell or interpreter (sh, bash, python, node, ...),
      incl. `sh <(curl ...)`, `bash -c "$(curl ...)"`, `eval "$(curl ...)"`,
      `python3 -c "$(curl ...)"` (also with backticks), also across `\\` line continuations
  R2  Dockerfile `ADD <http(s)-url>` (unverified remote content baked into an image)
  R3  any reference to the acme.sh installer endpoint `get.acme.sh`, or to the acmesh-official
      repo outside scripts/install-acme-sh.sh (the single place that downloads it, and only
      together with a sha256 check)
  R4  scripts/acme-sh.pin must carry an exact version and a 64-hex sha256, and
      scripts/install-acme-sh.sh must compare it before extracting

Usage: check-no-remote-exec.py [ROOT]      Exit: 0 clean, 1 violations, 2 scanner saw nothing.
Escape hatch for a reviewed exception: `# remote-exec-ok: <reason>` on the same line.
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
SCAN_DIRS = ["scripts", "docker", ".github"]
SKIP_NAMES = {"check-no-remote-exec.py", "check-no-remote-exec.test.sh", "guard-gaps.test.sh"}
SUFFIXES = {".sh", ".yml", ".yaml", ".py", ".bash", ".mjs", ".js"}
INSTALLER = "scripts/install-acme-sh.sh"

# Targets that execute their STDIN as a program: a shell (unless `-c cmd`, which ignores
# stdin) or an interpreter reading the script from stdin (bare, or `-`). `python3 -c '...'`
# parsing downloaded JSON is not code execution of the download.
SHELL_T = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+=\S+\s+)*(?:ba|z|da|k|a)?sh\b(?!\s+-c\b)"
INTERP_T = r"(?:python3?|perl|ruby|node|php)\b(?=\s*(?:-(?:\s|$)|$|[)|;&]))"
TARGET = r"(?:" + SHELL_T + r"|" + INTERP_T + r")"
R1 = [
    re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*" + TARGET),
    re.compile(r"\b(?:ba|z|da|k|a)?sh\b[^|\n]*<\(\s*(?:curl|wget)\b"),
    re.compile(r"\b(?:ba|z|da|k|a)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
    # The command substitution IS the program text: `eval "$(curl ...)"`, `python3 -c "$(curl ...)"`,
    # `node -e "$(wget ...)"`, also with backticks and with `source <(curl ...)` / `. <(curl ...)`.
    re.compile(r"\b(?:eval|(?:python3?|perl|ruby|node|php)\s+-[ceE])\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b"),
    re.compile(r"(?:\bsource|(?:^|[;&|(]\s*|\s)\.)\s+<\(\s*(?:curl|wget)\b"),
]
# Reviewed exceptions: (path, substring of the line) -> reason. Keep this list short.
ALLOW = {
    ("scripts/install.sh", "https://sh.rustup.rs"):
        "developer bootstrap run by the user on their own machine, no secrets in the "
        "environment; the Rust vendor's documented install method over TLS 1.2+",
    ("scripts/install.sh", "scimbe/ct-agent/main/scripts/setup.sh"):
        "text inside a `cat <<EOF` hint printed to the user, never executed here",
    ("scripts/ct-wrap-e2e/gates/g13.sh", "scripts/setup.sh | bash"):
        "the end-user install command under measurement, executed in a throwaway fresh "
        "container pinned to a release tag (GATES_RELEASE_TAG), without secrets",
}
R2 = re.compile(r"^\s*ADD\s+(?:--\S+\s+)*https?://", re.I)
R3_ENDPOINT = re.compile(r"get\.acme\.sh")
R3_REPO = re.compile(r"acmesh-official")

def candidates():
    for d in SCAN_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.name in SKIP_NAMES or "__pycache__" in p.parts:
                continue
            if p.suffix in SUFFIXES or p.name == "Dockerfile" or p.name.startswith("Dockerfile."):
                yield p

def logical_lines(text):
    """Join `\\` continuations so a pipe on the next physical line is still seen."""
    out, buf, start = [], "", 1
    for i, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

problems, scanned = [], 0
for p in candidates():
    rel = p.relative_to(root).as_posix()
    try:
        text = p.read_text(errors="replace")
    except OSError:
        continue
    scanned += 1
    for no, line in logical_lines(text):
        if "remote-exec-ok:" in line or line.lstrip().startswith("#"):
            continue
        for rx in R1:
            if rx.search(line):
                if any(rel == ap and sub in line for (ap, sub) in ALLOW):
                    break
                problems.append(f"{rel}:{no}: R1 remote download piped into a shell/interpreter: {line.strip()[:110]}")
                break
        if p.name.startswith("Dockerfile") and R2.search(line):
            problems.append(f"{rel}:{no}: R2 Dockerfile ADD of a remote URL: {line.strip()[:110]}")
        if R3_ENDPOINT.search(line):
            problems.append(f"{rel}:{no}: R3 reference to the unpinned acme.sh installer endpoint: {line.strip()[:110]}")
        if R3_REPO.search(line) and rel != INSTALLER:
            problems.append(f"{rel}:{no}: R3 acme.sh fetched outside {INSTALLER} (no checksum): {line.strip()[:110]}")

if scanned == 0:
    print("check-no-remote-exec: scanned no files (wrong ROOT?)", file=sys.stderr)
    sys.exit(2)

pin = root / "scripts" / "acme-sh.pin"
inst = root / INSTALLER
if pin.is_file() or inst.is_file():
    ptxt = pin.read_text() if pin.is_file() else ""
    itxt = inst.read_text() if inst.is_file() else ""
    if not re.search(r"^ACME_SH_VERSION=\d+\.\d+\.\d+$", ptxt, re.M):
        problems.append("scripts/acme-sh.pin: R4 missing exact ACME_SH_VERSION=x.y.z")
    if not re.search(r"^ACME_SH_SHA256=[0-9a-f]{64}$", ptxt, re.M):
        problems.append("scripts/acme-sh.pin: R4 missing ACME_SH_SHA256 (64 hex)")
    if not ("want" in itxt and re.search(r'"\$got"\s*!=\s*"\$want"', itxt)):
        problems.append(f"{INSTALLER}: R4 does not compare the computed sha256 with the pin")
    elif itxt.index('"$got" != "$want"') > itxt.find("tar -xf"):
        problems.append(f"{INSTALLER}: R4 extracts before verifying the checksum")
else:
    # On a tree without the pin, lib-acme.sh must not exist in a fetching form (caught by R3).
    pass

for m in problems:
    print(m)
print(f"check-no-remote-exec: {scanned} files scanned, {len(problems)} violation(s)")
sys.exit(1 if problems else 0)
