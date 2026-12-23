#!/usr/bin/env python3
"""Fails when a value that names an OPERATOR comes back as a default in the deployment code (AP-07).

A deployment that is not the original operator's must not fall back to that operator's domain, mailbox,
IP address, home directory or backup repository when it forgets to set a value: it must stop and say
which value is missing. This check lists the markers of the original operator and the files whose
defaults were made neutral, and is red when a marker appears on a code line of one of them. Comment
lines are not read: explaining a value by its example is fine, defaulting to it is not.

  python3 scripts/check-provider-neutral.py            # the repository this script lives in
  python3 scripts/check-provider-neutral.py <root>     # another checkout (used by the self-test)

Adding a file to FILES is how a further script is brought under the rule; a marker is added to MARKERS
when another operator value is found.
"""
import pathlib
import re
import sys

MARKERS = [
    ("bunsenbrenner.org", "operator domain"),
    ("57.131.133.91", "operator edge IP"),
    ("scimbe@gmail.com", "operator mailbox"),
    ("/home/becke", "operator home directory"),
    ("CADS-Tunnel-backups", "operator backup repository"),
]

FILES = [
    "crates/control-plane/src/main.rs",
    "docker/deploy/compose.selfhost.yml",
    "scripts/deploy-selfhost.sh",
    "scripts/backup-selfhost.sh",
    "scripts/restore-selfhost.sh",
    "scripts/issue-wildcard-cert.sh",
    "scripts/authorize-pipeline.sh",
    "scripts/lib-backup.sh",
    "scripts/lib-operator-values.sh",
    "scripts/backup-verify.sh",
    "scripts/backup-freshness-check.sh",
    "scripts/mail-recovery-bundle.sh",
    "scripts/edge-watch.sh",
    "scripts/keycloak-theme-cache-check.sh",
    "scripts/lib-backup-publish.sh",
    "docker/deploy/compose.sso.yml",
    "scripts/check-operator-values.sh",
]

COMMENT = re.compile(r"^\s*(#|//)")


def check(root: pathlib.Path) -> list[str]:
    problems = []
    for rel in FILES:
        path = root / rel
        if not path.is_file():
            problems.append(f"{rel}: file is listed in check-provider-neutral.py but does not exist")
            continue
        in_tests = False
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if rel.endswith(".rs") and line.startswith("#[cfg(test)]"):
                in_tests = True  # test fixtures may use any name
            if in_tests or COMMENT.match(line):
                continue
            for marker, what in MARKERS:
                if marker in line:
                    problems.append(f"{rel}:{n}: {what} ({marker}) in code: {line.strip()[:100]}")
    return problems


def main() -> int:
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    problems = check(root)
    for p in problems:
        print(p)
    if problems:
        print(f"{len(problems)} operator value(s) as a default: remove the default, make the start name the missing value")
        return 1
    print(f"ok: no operator value as a default in {len(FILES)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
