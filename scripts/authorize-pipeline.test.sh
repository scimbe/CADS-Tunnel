#!/usr/bin/env bash
# Test: authorize-pipeline.sh schickt das Routing-Token im Header, nie in der URL (#936).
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
echo "CT_EDGE_ADMIN_TOKEN=adm-test-secret" > "$T/root/docker/deploy/.env"
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG"
exit 0
SH
chmod +x "$T/bin/curl"

OUT="$(CURL_LOG="$T/curl.log" PATH="$T/bin:$PATH" PORTAL_PUBLIC_HOST=portal.example \
  bash "$T/root/scripts/authorize-pipeline.sh" pipe.example.org --skip-cert 2>&1)"
TOKEN="$(printf '%s\n' "$OUT" | sed -n 's/^CT_AGENT_TOKEN=//p')"

check "das Skript lief und hat ein 64-stelliges Token ausgegeben" test "${#TOKEN}" -eq 64
check "curl wurde aufgerufen" test -s "$T/curl.log"
check "das Token steht in keiner URL" bash -c '! grep -qE "https?://[^ ]*'"$TOKEN"'" "$1"' _ "$T/curl.log"
check "Ziel ist die tokenlose Route /registry/authorize-host/<host>" \
  grep -qE "https://portal\.example/registry/authorize-host/pipe\.example\.org( |$)" "$T/curl.log"
check "das Token geht im Header x-ct-routing-token" grep -q "x-ct-routing-token: $TOKEN" "$T/curl.log"

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
echo "alle Pruefungen gruen"
