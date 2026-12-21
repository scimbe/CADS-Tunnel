#!/usr/bin/env bash
# Test: check-testbed-binaries.py findet ein Testbed-Programm, das das Image nicht enthaelt (#929).
#   bash scripts/check-testbed-binaries.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARD="$HERE/check-testbed-binaries.py"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
rc() { python3 "$GUARD" "$1" >/dev/null 2>&1; echo $?; }

mk() { # mk DIR "<COPY lines>" -- ein Mini-Repo mit zwei Diensten auf ct-testbed
  mkdir -p "$1/docker"
  printf 'FROM scratch AS runtime\n%s\n' "$2" > "$1/docker/Dockerfile"
  cat > "$1/docker/docker-compose.yml" <<'YML'
services:
  edge:
    image: ct-testbed
    command: ["ct-edge"]
  agent:
    image: ct-testbed
    command: ["ct-agent"]
  origin:
    image: alpine/socat:latest
    command: ["TCP-LISTEN:8080,reuseaddr,fork", "EXEC:/bin/cat"]
YML
}
mk "$T/missing" 'COPY --from=builder /build/bin/ct-edge /usr/local/bin/ct-edge'
mk "$T/shipped" 'COPY --from=builder /build/bin/ct-edge /usr/local/bin/ct-edge
COPY --from=agent-builder /out/ct-agent /usr/local/bin/ct-agent'
mkdir -p "$T/empty/docker"; : > "$T/empty/docker/Dockerfile"

check "ct-agent fehlt im Image: Exit 1" test "$(rc "$T/missing")" = 1
check "ct-agent wird kopiert: Exit 0" test "$(rc "$T/shipped")" = 0
check "nichts zu pruefen: Exit 2 (liest sich sonst wie sauber)" test "$(rc "$T/empty")" = 2
check "das Repo selbst ist sauber" test "$(rc "$HERE/..")" = 0

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
echo "alle Pruefungen gruen"
