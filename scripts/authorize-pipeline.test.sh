#!/usr/bin/env bash
# Test: authorize-pipeline.sh -- Routing-Token im Header, nie in der URL (#936); keine
# Seiteneffekte vor Validierung/Zertifikat (#904); Exit 0 nach --skip-cert (#907).
# Ein curl-Shim auf dem PATH zeichnet die Argumente auf; kein Netz, kein docker.
#   bash scripts/authorize-pipeline.test.sh
# SCRIPT=<pfad> ueberschreibt das geprueffte Skript (Nachweis, dass der Test auf dem alten
# Stand rot wird).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${SCRIPT:-$HERE/authorize-pipeline.sh}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

# Das Skript leitet ROOT aus seinem eigenen Pfad ab: Kopie in einen Mini-Baum mit .env.
mkdir -p "$T/root/scripts" "$T/root/docker/deploy" "$T/bin"
cp "$SRC" "$T/root/scripts/authorize-pipeline.sh"
cp "$(dirname "$SRC")/lib-operator-values.sh" "$T/root/scripts/"
echo "CT_EDGE_ADMIN_TOKEN=adm-test-secret" > "$T/root/docker/deploy/.env"
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG"
exit 0
SH
chmod +x "$T/bin/curl"

OUT="$(CURL_LOG="$T/curl.log" PATH="$T/bin:$PATH" PORTAL_PUBLIC_HOST=portal.example \
  bash "$T/root/scripts/authorize-pipeline.sh" pipe.example.org --skip-cert 2>&1)"
RC=$?
TOKEN="$(printf '%s\n' "$OUT" | sed -n 's/^CT_AGENT_TOKEN=//p')"

check "das Skript lief und hat ein 64-stelliges Token ausgegeben" test "${#TOKEN}" -eq 64
check "curl wurde aufgerufen" test -s "$T/curl.log"
check "das Token steht in keiner URL" bash -c '! grep -qE "https?://[^ ]*'"$TOKEN"'" "$1"' _ "$T/curl.log"
check "Ziel ist die tokenlose Route /registry/authorize-host/<host>" \
  grep -qE "https://portal\.example/registry/authorize-host/pipe\.example\.org( |$)" "$T/curl.log"
check "das Token geht im Header x-ct-routing-token" grep -q "x-ct-routing-token: $TOKEN" "$T/curl.log"

check "#907: Lauf mit --skip-cert endet mit Exit 0" test "$RC" -eq 0

# --- #904: nichts Unumkehrbares vor Validierung und Zertifikat ---------------------------
# curl-Shim: /enroll/issue liefert ein Join-Token, alles andere nichts.
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG"
case "$*" in *enroll/issue*) echo "join-token-xyz" ;; esac
exit 0
SH
# lib-acme-Stub: issue_cert scheitert bzw. gelingt je nach ISSUE_RC.
cat > "$T/root/scripts/lib-acme.sh" <<'SH'
issue_cert() { echo "issue_cert $*" >> "$CURL_LOG"; return "${ISSUE_RC:-0}"; }
SH
run() { : > "$T/curl.log"; CURL_LOG="$T/curl.log" PATH="$T/bin:$PATH" PORTAL_PUBLIC_HOST=portal.example ACME_EMAIL=ops@example.org "$@" 2>&1; }
SCR="$T/root/scripts/authorize-pipeline.sh"

# (a) DESEC_TOKEN fehlt: Fehlermeldung sichtbar, kein curl.
OUT_A="$(run bash "$SCR" pipe.example.org tenant-a)"; RC_A=$?
check "#904/#946: fehlendes DESEC_TOKEN endet mit Fehler" test "$RC_A" -ne 0
check "#904/#946: die Meldung 'DESEC_TOKEN not found' erscheint" grep -q "DESEC_TOKEN not found" <<<"$OUT_A"
check "#904: ohne DESEC_TOKEN gab es keinen Edge-Aufruf" test ! -s "$T/curl.log"

# (b) fehlendes CT_EDGE_ADMIN_TOKEN: Meldung statt stillem Exit.
echo "DESEC_TOKEN=desec-test" > "$T/root/docker/deploy/.env"
OUT_B="$(run bash "$SCR" pipe.example.org)"; RC_B=$?
check "#946: fehlendes CT_EDGE_ADMIN_TOKEN meldet sich" bash -c 'test "$1" -ne 0 && grep -q "CT_EDGE_ADMIN_TOKEN not found" <<<"$2"' _ "$RC_B" "$OUT_B"

# (c) Zertifikat scheitert: kein authorize-host, kein Join-Token.
printf 'CT_EDGE_ADMIN_TOKEN=adm-test-secret\nDESEC_TOKEN=desec-test\n' > "$T/root/docker/deploy/.env"
OUT_C="$(ISSUE_RC=1 run bash "$SCR" pipe.example.org tenant-a)"; RC_C=$?
check "#904: scheiterndes Zertifikat endet mit Fehler" test "$RC_C" -ne 0
check "#904: dabei wurde weder autorisiert noch ein Join-Token geholt" bash -c '! grep -qE "authorize-host|enroll/issue" "$1"' _ "$T/curl.log"
check "#904: dabei wurde kein Token ausgegeben" bash -c '! grep -q "^CT_AGENT_TOKEN=" <<<"$1"' _ "$OUT_C"

# (d) Zertifikat gelingt: Reihenfolge Zertifikat -> authorize -> enroll, beide Token da, Exit 0.
OUT_D="$(ISSUE_RC=0 run bash "$SCR" pipe.example.org tenant-a)"; RC_D=$?
check "#904: Vollauf endet mit Exit 0" test "$RC_D" -eq 0
check "#904: Reihenfolge issue_cert, authorize-host, enroll/issue" \
  bash -c 'test "$(grep -oE "^issue_cert|authorize-host|enroll/issue" "$1" | tr "\n" " ")" = "issue_cert authorize-host enroll/issue "' _ "$T/curl.log"
check "#904: Routing- und Join-Token stehen in der Ausgabe" bash -c 'grep -qE "^CT_AGENT_TOKEN=[0-9a-f]{64}$" <<<"$1" && grep -q "join-token-xyz" <<<"$1"' _ "$OUT_D"

# (e) AP-07: Betreiberwerte haben keine Vorgabe -- fehlt einer, nennt die Meldung seinen Namen.
: > "$T/curl.log"
OUT_E="$(CURL_LOG="$T/curl.log" PATH="$T/bin:$PATH" bash "$SCR" pipe.example.org tenant-a 2>&1)"; RC_E=$?
check "AP-07: ohne PORTAL_PUBLIC_HOST: Fehler mit dem Namen des Werts" bash -c 'test "$1" -ne 0 && grep -q "PORTAL_PUBLIC_HOST is not set" <<<"$2"' _ "$RC_E" "$OUT_E"
OUT_E="$(CURL_LOG="$T/curl.log" PATH="$T/bin:$PATH" PORTAL_PUBLIC_HOST=portal.example bash "$SCR" pipe.example.org tenant-a 2>&1)"; RC_E=$?
check "AP-07: ohne ACME_EMAIL: Fehler mit dem Namen des Werts" bash -c 'test "$1" -ne 0 && grep -q "ACME_EMAIL is not set" <<<"$2"' _ "$RC_E" "$OUT_E"
check "AP-07: beide Fehler kamen vor jedem Edge-Aufruf" test ! -s "$T/curl.log"

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
echo "alle Pruefungen gruen"
