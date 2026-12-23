#!/usr/bin/env python3
"""Compare the environment each binary reads with what the compose files hand it.

Why: `env_file: .env` gave the edge and the control plane EVERY secret in .env (the DNS token and
the Keycloak admin password reached the internet-facing edge). The compose files now name the
variables each binary reads. This check keeps that list honest in both directions:

  * a variable the code reads but no compose file forwards fails the check, so a new
    `std::env::var("CT_...")` cannot be missed silently (in production it would simply be unset);
  * a forwarded variable the code never reads fails too (typo, leftover);
  * `env_file: .env` on the edge or the control plane fails.

What counts as "the code reads it": every SCREAMING_SNAKE string literal in the non-test source of
the binary's crate and of the ct-* crates it links (edge -> common; control-plane -> common, dns).
That over-approximates (a literal that is not an env name) on purpose -- a miss is the dangerous
direction. Literals that are not env names, and variables deliberately not forwarded, are listed
with a reason in docker/deploy/env-forwarding.allow.

Dynamic families (`CT_PRICING_<TIER>_*`, `CT_GATE_CLIENT_SECRET_<ID>`) are matched by prefix in
that file; `.env.pricing` stays an `env_file` of the control plane (it holds nothing else).

Usage:
  scripts/check-env-forwarding.py                 # check; exit 1 on a finding
  scripts/check-env-forwarding.py --missing       # print the names to add, per service
  scripts/check-env-forwarding.py --env-file F    # also compare a real .env against the lists
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.path.join(ROOT, "docker", "deploy")
ALLOW = os.path.join(DEPLOY, "env-forwarding.allow")

# service in compose -> (binary, crates whose source it executes)
BINARIES = {
    "edge": ("ct-edge", ["edge", "common"]),
    "control-plane": ("ct-control-plane", ["control-plane", "common", "dns"]),
}
LITERAL = re.compile(r'"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)"')


def _skip_string(t, i):
    """t[i] == '"' -> index after the closing quote."""
    i += 1
    while i < len(t):
        if t[i] == "\\":
            i += 2
        elif t[i] == '"':
            return i + 1
        else:
            i += 1
    return i


def _skip_raw(t, i):
    """t[i] == 'r' starting r#*" -> index after the raw string, or None if it is not one."""
    m = re.compile(r'r(#*)"').match(t, i)
    if not m:
        return None
    end = t.find('"' + m.group(1), m.end())
    return len(t) if end < 0 else end + 1 + len(m.group(1))


def strip_test_modules(text):
    """Remove `#[cfg(test)] mod x { ... }` blocks (brace-matched, aware of strings and comments)
    and line comments. The test module sits in the MIDDLE of some large files (service.rs), so
    cutting at the first one would hide real code after it."""
    out, i, n = [], 0, len(text)
    start_re = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
    while i < n:
        m = start_re.match(text, i) if text[i] == "#" else None
        if m:
            depth, j = 1, m.end()
            while j < n and depth:
                c = text[j]
                if text.startswith("//", j):
                    j = text.find("\n", j)
                    j = n if j < 0 else j
                elif text.startswith("/*", j):
                    j = text.find("*/", j)
                    j = n if j < 0 else j + 2
                elif c == '"':
                    j = _skip_string(text, j)
                elif c == "r" and _skip_raw(text, j) is not None and not text[j - 1].isalnum():
                    j = _skip_raw(text, j)
                elif c == "'":
                    # char literal ('x', '\n') vs lifetime ('a): a literal closes within 4 chars
                    k = text.find("'", j + 1, j + 5)
                    j = k + 1 if k > 0 and (text[j + 1] != "'" ) else j + 1
                elif c == "{":
                    depth += 1; j += 1
                elif c == "}":
                    depth -= 1; j += 1
                else:
                    j += 1
            i = j
            continue
        out.append(text[i])
        i += 1
    text = "".join(out)
    # comments never read the environment
    return re.sub(r"^\s*//.*$", "", text, flags=re.M)


def code_names(crates):
    names = {}
    for crate in crates:
        for path in glob.glob(os.path.join(ROOT, "crates", crate, "src", "**", "*.rs"), recursive=True):
            rel = os.path.relpath(path, os.path.join(ROOT, "crates", crate, "src"))
            # other binaries of the same crate (src/bin/*), and the ct-dns daemon's own main.rs when
            # only its library is linked into the control plane, never run inside this service
            if rel.startswith("bin" + os.sep) or (crate == "dns" and rel == "main.rs"):
                continue
            text = strip_test_modules(open(path, encoding="utf-8").read())
            for lit in LITERAL.findall(text):
                names.setdefault(lit, os.path.relpath(path, ROOT))
    return names


def parse_allow():
    """-> list of (scope, pattern, reason); scope is a binary name or '*'."""
    rules = []
    if not os.path.exists(ALLOW):
        return rules
    for n, line in enumerate(open(ALLOW, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            sys.exit(f"{ALLOW}:{n}: expected '<binary|*> <NAME|PREFIX*> <reason>', got: {line!r}")
        rules.append((parts[0], parts[1], parts[2]))
    return rules


def allowed(rules, binary, name):
    for scope, pat, _ in rules:
        if scope not in ("*", binary):
            continue
        if pat.endswith("*") and name.startswith(pat[:-1]):
            return True
        if pat == name:
            return True
    return False


def compose_state():
    """-> ({service: set(env keys)}, [(file, service, env_file entry)]) over all compose files."""
    env_keys = {s: set() for s in BINARIES}
    env_files = []
    for path in sorted(glob.glob(os.path.join(DEPLOY, "compose.*.yml"))):
        service = block = None
        in_services = False
        for raw in open(path, encoding="utf-8"):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            body = line.strip()
            if indent == 0:
                in_services = body.startswith("services:")
                service = block = None
                continue
            if not in_services:
                continue
            if indent == 2 and body.endswith(":"):
                service, block = body[:-1], None
                continue
            if service not in BINARIES:
                continue
            if indent == 4:
                key = body.split(":", 1)[0]
                block = key if key in ("environment", "env_file") else None
                if block == "env_file" and not body.endswith(":"):  # inline form
                    env_files.append((os.path.basename(path), service, body.split(":", 1)[1].strip()))
                continue
            if indent >= 6 and block == "environment":
                if body.startswith("- "):
                    name = body[2:].split("=", 1)[0].strip()
                else:
                    name = body.split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    env_keys[service].add(name)
            elif indent >= 6 and block == "env_file":
                entry = body[2:].strip() if body.startswith("- ") else body
                if body.startswith("- path:"):
                    entry = body.split(":", 1)[1].strip()
                elif body.startswith("path:"):
                    entry = body.split(":", 1)[1].strip()
                elif body.startswith("required:"):
                    continue
                env_files.append((os.path.basename(path), service, entry))
    return env_keys, env_files


def env_file_names(path):
    names = set()
    for line in open(path, encoding="utf-8"):
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", line)
        if m:
            names.add(m.group(1))
    return names


def main(argv):
    want_missing = "--missing" in argv
    real_env = None
    if "--env-file" in argv:
        real_env = env_file_names(argv[argv.index("--env-file") + 1])
    rules = parse_allow()
    env_keys, env_files = compose_state()
    problems = []

    for f, svc, entry in env_files:
        if entry.strip("\"'") in (".env", "./.env"):
            problems.append(
                f"{f}: service '{svc}' has `env_file: .env` -- every secret in .env would reach it. "
                f"List the variables ct-{svc if svc == 'edge' else 'control-plane'} reads under `environment:`."
            )

    used_rules = set()
    for svc, (binary, crates) in BINARIES.items():
        names = code_names(crates)
        forwarded = env_keys[svc]
        missing = []
        for name in sorted(names):
            if name in forwarded or allowed(rules, binary, name):
                continue
            missing.append(name)
        if want_missing:
            print(f"# {svc}: read by {binary}, not forwarded")
            for name in missing:
                print(f"      {name}:")
            continue
        for name in missing:
            problems.append(
                f"{binary} reads {name} ({names[name]}) but no compose file forwards it to service '{svc}'. "
                f"Add `{name}:` under that service's `environment:` (or, if it is not an env name / "
                f"deliberately withheld, a line in docker/deploy/env-forwarding.allow)."
            )
        for name in sorted(forwarded):
            if name in names or allowed(rules, binary, name):
                continue
            problems.append(
                f"service '{svc}' forwards {name} but {binary} never reads it (typo or leftover). "
                f"Remove it, or add it to docker/deploy/env-forwarding.allow with a reason."
            )
        if real_env is not None:
            # What a real .env sets that the service would LOSE by the switch: names the code reads
            # and names of the dynamic families (prefix rules) -- those are only forwarded when a
            # compose line names them, so an extra client id's secret in .env would vanish.
            fams = [pat[:-1] for scope, pat, _ in rules if scope == binary and pat.endswith("*")]
            for n in sorted(real_env):
                if n in forwarded:
                    continue
                if n in names and not allowed(rules, binary, n):
                    problems.append(f"[.env] {n} is set and read by {binary} but not forwarded to '{svc}'")
                elif any(n.startswith(f) for f in fams):
                    problems.append(
                        f"[.env] {n} is set; {binary} reads this family dynamically but no compose line forwards "
                        f"it to '{svc}' (CT_PRICING_* belong in .env.pricing; add a `{n}:` line otherwise)")
            withheld = sorted(n for n in real_env if n not in names and n not in forwarded
                              and not any(n.startswith(f) for f in fams))
            print(f"info: {len(withheld)} name(s) in the .env are NOT passed to '{svc}' any more "
                  f"(it never reads them): {', '.join(withheld) if withheld else '-'}")
        for scope, pat, _ in rules:
            if scope in ("*", binary):
                used_rules.add((scope, pat))

    # stale allow rules: a literal exemption that matches nothing any more
    if not want_missing:
        all_names = {}
        for svc, (binary, crates) in BINARIES.items():
            for n in code_names(crates):
                all_names.setdefault(binary, set()).add(n)
        for scope, pat, reason in rules:
            if pat.endswith("*"):
                continue
            pool = set().union(*all_names.values()) if scope == "*" else all_names.get(scope, set())
            forwarded_any = set().union(*env_keys.values())
            if pat not in pool and pat not in forwarded_any:
                problems.append(f"env-forwarding.allow: '{scope} {pat}' matches nothing any more -- remove it")

    if want_missing:
        return 0
    for p in problems:
        print("FAIL:", p)
    if problems:
        print(f"{len(problems)} problem(s)")
        return 1
    print("ok: every variable the edge and the control plane read is forwarded explicitly; nothing else is")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
