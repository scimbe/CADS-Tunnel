#!/usr/bin/env bash
# Test: docker/deploy/keycloak/ensure-client-secrets.sh gives every optional client secret that
# is unset/empty a random value before Keycloak starts, and leaves set secrets alone. Keycloak is
# replaced by a stub that prints the environment (no image, no network).
#   bash scripts/realm-empty-secret.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$(dirname "$HERE")"
SHIM="$ROOT/docker/deploy/keycloak/ensure-client-secrets.sh"
REALM="$ROOT/docker/deploy/keycloak/ct-demo-realm.json"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
printf '#!/bin/sh\nenv | sort\nprintf "ARGS=%%s\\n" "$*"\n' > "$T/kc"; chmod +x "$T/kc"
run() { env -i PATH="$PATH" CT_REALM_FILE="$REALM" CT_KC_BIN="$T/kc" "$@" bash "$SHIM" start --import-realm > "$T/out" 2>"$T/err"; }

# every optional placeholder in the real realm file
NAMES=$(grep -oE '"secret"[[:space:]]*:[[:space:]]*"\$\{[A-Za-z0-9_]+:\}"' "$REALM" | sed -E 's/.*\{([A-Za-z0-9_]+):.*/\1/')
check "die Realm-Datei hat optionale Client-Secrets (Test ist nicht leer)" test "$(echo "$NAMES" | wc -w | tr -d ' ')" -ge 5

run
check "Keycloak wird mit den Argumenten gestartet" grep -qx 'ARGS=start --import-realm' "$T/out"
ALL=1; for n in $NAMES; do v=$(grep "^$n=" "$T/out" | cut -d= -f2-); [ "${#v}" -eq 64 ] || ALL=0; done
check "alle ungesetzten optionalen Secrets bekommen einen 64-Hex-Zufallswert" test "$ALL" = 1
FIRST=$(echo "$NAMES" | head -1); V1=$(grep "^$FIRST=" "$T/out" | cut -d= -f2-)
run; V2=$(grep "^$FIRST=" "$T/out" | cut -d= -f2-)
check "der Zufallswert ist je Start ein anderer (nicht erratbar)" test "$V1" != "$V2"

run "$FIRST="
V=$(grep "^$FIRST=" "$T/out" | cut -d= -f2-)
check "ein leer gesetztes Secret (compose \${X:-}) wird ebenfalls ersetzt" test "${#V}" -eq 64

run "$FIRST=operator-secret"
check "ein gesetztes Secret bleibt unveraendert" grep -qx "$FIRST=operator-secret" "$T/out"
check "das Pflicht-Secret ct-portal (ohne Default) wird nie angefasst" bash -c '! grep -q "^KC_PORTAL_CLIENT_SECRET=" "$1"' _ "$T/out"
check "kein Secret im Log (nur der Variablenname)" bash -c '! grep -E "[0-9a-f]{64}" "$1"' _ "$T/err"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
