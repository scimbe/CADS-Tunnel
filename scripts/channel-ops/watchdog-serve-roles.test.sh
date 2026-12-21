#!/usr/bin/env bash
# Test: watchdog-serve-roles.sh startet jede Rolle mit OPERATOR_PUBKEY (#938), ueberspringt
# eine unvollstaendige Rolle, ohne den Lauf abzubrechen (#946) und ohne ihren laufenden Prozess
# vorher zu beenden (#938). serve-role.sh ist ein Stub, curl ein Shim, kein Netz. Linux
# (benutzt /proc wie das Skript selbst).
#   bash scripts/channel-ops/watchdog-serve-roles.test.sh
# SCRIPT=<pfad> ueberschreibt das geprueffte Skript (Nachweis: auf dem alten Stand rot).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${SCRIPT:-$HERE/watchdog-serve-roles.sh}"
T="$(mktemp -d)"
KEEP_PID=""
cleanup() {
  [ -z "$KEEP_PID" ] || kill "$KEEP_PID" 2>/dev/null
  local f; for f in "$T"/state/ct-serve/pids/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  rm -rf "$T"
}
trap cleanup EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

mkdir -p "$T/ops" "$T/bin" "$T/handlers" "$T/state" "$T/out"
cp "$SRC" "$T/ops/watchdog-serve-roles.sh"
# Stub fuer serve-role.sh: haelt den Prozess am Leben und notiert, womit er gestartet wurde.
cat > "$T/ops/serve-role.sh" <<'SH'
#!/usr/bin/env bash
echo "pubkey=${OPERATOR_PUBKEY:-} peer_grant=${REQUIRE_PEER_GRANT:-} holder=$HOLDER_KEY" > "$STUB_OUT/$SERVICE.started"
exec sleep 20
SH
printf '#!/bin/sh\nexit 22\n' > "$T/bin/curl"      # kein "built" -> UNHEALTHY
chmod +x "$T/ops/serve-role.sh" "$T/bin/curl"
for h in a b c d; do printf '#!/bin/sh\ncat\n' > "$T/handlers/$h.sh"; chmod +x "$T/handlers/$h.sh"; done

PK="$(printf 'ab%.0s' $(seq 32))"          # 64 Hex-Zeichen
# Rolle B: Grant fehlt. Rolle D: weder eigener noch gemeinsamer Operator-Schluessel,
# aber es laeuft schon ein Prozess, den das Skript NICHT beenden darf.
cat > "$T/shared.env" <<ENV
SERVE_X_OPERATOR_PUBKEY=$PK
SERVE_X_A_HOLDER_KEY=h-a
SERVE_X_A_NOISE_KEY=n-a
SERVE_X_A_GRANT=g-a
SERVE_X_B_HOLDER_KEY=h-b
SERVE_X_B_NOISE_KEY=n-b
SERVE_X_C_HOLDER_KEY=h-c
SERVE_X_C_NOISE_KEY=n-c
SERVE_X_C_GRANT=g-c
SERVE_X_D_HOLDER_KEY=h-d
SERVE_X_D_NOISE_KEY=n-d
SERVE_X_D_GRANT=g-d
SERVE_X_D_OPERATOR_PUBKEY=not-hex
ENV

# Ein bereits laufender Prozess fuer Rolle D (cmdline enthaelt das Wort "channel").
mkdir -p "$T/state/ct-serve/pids" "$T/state/ct-serve/logs"
bash -c 'exec -a "keepme channel" sleep 60' & KEEP_PID=$!
echo "$KEEP_PID" > "$T/state/ct-serve/pids/SERVE_X_D.pid"

env -i PATH="$T/bin:$PATH" HOME="$T" XDG_STATE_HOME="$T/state" STUB_OUT="$T/out" \
  ROLES="A:svc_a:a.sh B:svc_b:b.sh C:svc_c:c.sh D:svc_d:d.sh" SERVE_PREFIX=SERVE_X \
  HANDLERS_DIR="$T/handlers" SHARED_ENV="$T/shared.env" CT_AGENT=/bin/true \
  DEMO_URL=https://demo.example BUILD_PATH=/build BUILD_BODY='{}' \
  WATCHDOG_HEALTH_TIMEOUT=2 WATCHDOG_RECHECK_DELAY=0 WATCHDOG_START_GRACE=1 \
  bash "$T/ops/watchdog-serve-roles.sh" > "$T/run.log" 2>&1
RC=$?
sleep 1

check "Rolle A wurde gestartet und bekam den OPERATOR_PUBKEY" grep -q "pubkey=$PK" "$T/out/svc_a.started"
check "REQUIRE_PEER_GRANT wird ausdruecklich uebergeben" grep -q "peer_grant=1" "$T/out/svc_a.started"
check "Rolle B (Grant fehlt) wird uebersprungen" grep -q "role=B SKIPPED" "$T/run.log"
check "#946: der Lauf macht nach der uebersprungenen Rolle B mit Rolle C weiter" test -s "$T/out/svc_c.started"
check "Rolle C bekam ebenfalls den OPERATOR_PUBKEY" grep -q "pubkey=$PK" "$T/out/svc_c.started"
check "Rolle D (ungueltiger Operator-Schluessel) wird uebersprungen, nicht gestartet" bash -c 'grep -q "role=D SKIPPED" "$1" && test ! -e "$2"' _ "$T/run.log" "$T/out/svc_d.started"
check "#938: der laufende Prozess der uebersprungenen Rolle D wurde nicht beendet" kill -0 "$KEEP_PID"
check "Der Lauf endet mit dem Ergebnis der Nachpruefung (hier ungesund, Exit 1)" test "$RC" -eq 1
check "gestartete Rollen sind im Pidfile eingetragen" test -s "$T/state/ct-serve/pids/SERVE_X_A.pid"

# Selbsttest verlangt den Operator-Schluessel je Rolle.
env -i PATH="$T/bin:$PATH" HOME="$T" XDG_STATE_HOME="$T/state" ROLES="D:svc_d:d.sh" SERVE_PREFIX=SERVE_X \
  HANDLERS_DIR="$T/handlers" SHARED_ENV="$T/shared.env" CT_AGENT=/bin/true \
  bash "$T/ops/watchdog-serve-roles.sh" --selftest > "$T/self.log" 2>&1
check "--selftest meldet einen fehlenden/ungueltigen OPERATOR_PUBKEY" grep -q "OPERATOR_PUBKEY" "$T/self.log"

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; cat "$T/run.log" | tail -20; exit 1; }
echo "alle Pruefungen gruen"
