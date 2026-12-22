#!/usr/bin/env bash
# Test (#857): apply-realm-trustemail.sh gegen einen Keycloak-Admin-Shim (curl).
#   bash scripts/apply-realm-trustemail.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

mkdir -p "$T/bin" "$T/idp"
# Shim: speichert pro Alias eine JSON-Datei; GET/PUT wie die Admin-API; Aufrufe werden protokolliert.
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
args=("$@"); method=GET; out=""; url=""; data=""; wcode=0
for ((i=0;i<${#args[@]};i++)); do
  case "${args[i]}" in
    -X) method="${args[i+1]}";; -o) out="${args[i+1]}";; -w) wcode=1;;
    --data-binary) data="${args[i+1]#@}";;
    http*) url="${args[i]}";;
  esac
done
echo "$method $url" >> "$CURL_LOG"
case "$url" in
  */protocol/openid-connect/token) echo '{"access_token":"tok"}'; exit 0;;
  */identity-provider/instances/*)
    alias="${url##*/}"; f="$IDP_DIR/$alias.json"
    if [ "$method" = PUT ]; then cp "$data" "$f"; code=204; body=""
    elif [ -f "$f" ]; then code=200; body="$(cat "$f")"
    else code=404; body=""; fi
    if [ -n "$out" ]; then printf '%s' "$body" > "$out"; else printf '%s' "$body"; fi
    [ "$wcode" = 1 ] && printf '%s' "$code"
    [ "$code" -lt 400 ] || { [ "$wcode" = 1 ] || exit 22; }
    exit 0;;
esac
exit 22
SH
chmod +x "$T/bin/curl"
export CURL_LOG="$T/curl.log" IDP_DIR="$T/idp"
# Laufender Realm im ALTEN Zustand: alle vier true; kein 'github' (fehlt auf dieser Instanz).
for a in google gitlab haw-gitlab; do
  printf '{"alias":"%s","trustEmail":true,"config":{"clientSecret":"**********"}}' "$a" > "$T/idp/$a.json"
done
run() { PATH="$T/bin:$PATH" KEYCLOAK_PUBLIC_URL=http://kc KC_ADMIN_USER=a KC_ADMIN_PASSWORD=p ENV_FILE=/nonexistent \
        bash "$HERE/apply-realm-trustemail.sh" "$@" >"$T/out" 2>&1; }
val() { jq -r '.trustEmail' "$T/idp/$1.json"; }

run --dry-run
check "dry-run: aendert nichts" test "$(val google)" = true -a "$(val gitlab)" = true
check "dry-run: kein PUT" bash -c '! grep -q "^PUT" "$1"' _ "$CURL_LOG"
check "dry-run: meldet google/gitlab als aenderbar" bash -c 'grep -q "google: trustEmail true -> false" "$1" && grep -q "gitlab: trustEmail true -> false" "$1"' _ "$T/out"

: > "$CURL_LOG"; run
check "Lauf endet mit Exit 0" test $? -eq 0
check "google, gitlab -> false" test "$(val google)" = false -a "$(val gitlab)" = false
check "haw-gitlab bleibt true (Entscheidung #857)" test "$(val haw-gitlab)" = true
check "fehlender Alias github wird uebersprungen, nicht angelegt" bash -c '[ ! -f "$1/idp/github.json" ] && grep -q "github: not on realm" "$2"' _ "$T" "$T/out"
check "nur trustEmail geaendert, Rest (maskiertes Secret) unveraendert" test "$(jq -c '.config' "$T/idp/google.json")" = '{"clientSecret":"**********"}'
check "haw-gitlab: kein PUT noetig" bash -c '! grep -q "^PUT .*haw-gitlab" "$1"' _ "$CURL_LOG"

: > "$CURL_LOG"; run
check "zweiter Lauf: idempotent, kein PUT" bash -c '! grep -q "^PUT" "$1"' _ "$CURL_LOG"
check "zweiter Lauf: meldet 'already as committed'" grep -q "already as committed" "$T/out"
check "Ausgabe enthaelt weder Passwort noch Token" bash -c '! grep -qE "Bearer|tok|password" "$1"' _ "$T/out"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; cat "$T/out"; exit 1; }
