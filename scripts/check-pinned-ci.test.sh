#!/usr/bin/env bash
# Self-test of scripts/check-pinned-ci.py: a clean tree passes, each violation is caught.
set -uo pipefail
G="$(cd "$(dirname "$0")" && pwd)/check-pinned-ci.py"
[ -f "$G" ] || G="$(cd "$(dirname "$0")/.." && pwd)/check-pinned-ci.py"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
sha=0123456789abcdef0123456789abcdef01234567; dig="sha256:$sha${sha:0:24}"; fail=0
fresh() {
  rm -rf "$T/r"; mkdir -p "$T/r/.github/workflows" "$T/r/docker"
  printf 'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@%s # v4.4.0\n      - uses: ./local\n      - run: cargo install x --locked --version 1.2.3\n' "$sha" > "$T/r/.github/workflows/ci.yml"
  printf 'FROM rust:1@%s AS build\nFROM build AS two\nFROM scratch\n' "$dig" > "$T/r/docker/Dockerfile"
  printf 'version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n  - package-ecosystem: docker\n    directories:\n      - /docker\n' > "$T/r/.github/dependabot.yml"
}
expect() { # name, exit code, text in the output
  out="$(python3 "$G" "$T/r" 2>&1)"; rc=$?
  if [ "$rc" = "$2" ] && grep -qF -- "$3" <<<"$out"; then echo "ok   $1"; else echo "FAIL $1 (exit $rc): $out"; fail=1; fi
}
W="$T/r/.github/workflows/ci.yml"
fresh; expect "clean tree" 0 "0 violation(s)"
fresh; echo '      - uses: actions/checkout@v4' >> "$W"; expect "action by tag" 1 "not a full commit SHA"
fresh; echo "      - uses: a/b@${sha:0:12} # v1.0.0" >> "$W"; expect "short SHA" 1 "not a full commit SHA"
fresh; echo "      - uses: a/b@$sha" >> "$W"; expect "no version comment" 1 "version comment missing"
fresh; echo '      - uses: docker://alpine:3' >> "$W"; expect "docker:// by tag" 1 "no sha256 digest"
fresh; echo '      - run: cargo install x --locked' >> "$W"; expect "cargo install unversioned" 1 "exact --version"
fresh; echo '      - run: cargo install x --version 1.2.3 || true' >> "$W"; expect "hidden install failure" 1 "hides its failure"
fresh; echo 'FROM ubuntu:24.04' >> "$T/r/docker/Dockerfile"; expect "FROM by tag" 1 "FROM ubuntu:24.04"
fresh; mkdir "$T/r/new"; echo "FROM a:1@$dig" > "$T/r/new/x.Dockerfile"; expect "Dockerfile without updates" 1 "no \`docker\` entry for /new"
fresh; printf 'x:\n  image: alpine/socat:latest\n' > "$T/r/docker/compose.yml"; expect "foreign compose image by tag" 1 "image alpine/socat:latest: no sha256 digest"
fresh; printf 'x:\n  image: ct-testbed\n' > "$T/r/docker/compose.yml"; expect "own image" 0 "0 violation(s)"
fresh; : > "$T/r/Cargo.lock"; expect "Cargo.lock without updates" 1 "no \`cargo\` entry for /,"
fresh; : > "$T/r/docker/package-lock.json"; expect "package-lock without updates" 1 "no \`npm\` entry for /docker"
fresh; rm "$T/r/.github/dependabot.yml"; expect "no Dependabot" 1 "no \`github-actions\` entry"
fresh; rm -r "$T/r/.github" "$T/r/docker"; mkdir -p "$T/r/.github"; expect "nothing to check" 2 "nothing to check"
exit $fail
