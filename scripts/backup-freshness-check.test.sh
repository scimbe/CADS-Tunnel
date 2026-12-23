#!/usr/bin/env bash
# Test (AP-07): backup-freshness-check.sh liest Repository und Empfaenger aus der Umgebung, sonst aus
# docker/deploy/.env der Checkout -- nichts im Crontab -- und hat keine Vorgabe, die einen Betreiber nennt.
# git ist ein Shim; kein Netz, keine Mail.
#   bash scripts/backup-freshness-check.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS="${SCRIPTS_DIR:-$HERE}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

mkdir -p "$T/bin" "$T/src/docker/deploy"
for u in env bash dirname date rm mktemp ls sort tail basename cat grep cut tr sed stat python3 head; do
  p="$(command -v "$u")" && ln -sf "$p" "$T/bin/$u"
done
printf '#!/usr/bin/env bash\necho "$*" >> "%s/git.log"\nexit 1\n' "$T" > "$T/bin/git"; chmod +x "$T/bin/git"

run() { # run <VAR=wert ...>: Umgebung leer ausser PATH/HOME/CADS_TUNNEL_SRC
  : > "$T/git.log"
  env -i PATH="$T/bin" HOME="$T" CADS_TUNNEL_SRC="$T/src" "$@" bash "$SCRIPTS/backup-freshness-check.sh" > "$T/out" 2>&1
}

printf 'CADS_BACKUP_REPO=ssh://backup.example/repo.git\n' > "$T/src/docker/deploy/.env"
run; rc=$?
check "Repository aus der .env: git fragt genau diese Adresse" grep -q 'ssh://backup.example/repo.git' "$T/git.log"
check "... der Alarm (Repository nicht erreichbar) bleibt bei der Logzeile, wenn kein Empfaenger gesetzt ist" bash -c "[ $rc -ne 0 ] && grep -q 'CADS_RECOVERY_TO ist nicht gesetzt' '$T/out'"

run CADS_BACKUP_REPO=ssh://other.example/r.git
check "Die Umgebung hat Vorrang vor der .env" grep -q 'ssh://other.example/r.git' "$T/git.log"

: > "$T/src/docker/deploy/.env"
run; rc=$?
check "Weder Umgebung noch .env: Exit ungleich 0, die Meldung nennt CADS_BACKUP_REPO" bash -c "[ $rc -ne 0 ] && grep -q 'CADS_BACKUP_REPO ist nicht gesetzt' '$T/out'"
check "... und git wurde nicht nach einer Adresse gefragt" test ! -s "$T/git.log"
check "... und keine fremde Adresse taucht auf" bash -c '! grep -qE "scimbe|bunsenbrenner|CADS-Tunnel-backups" "$1" "$2"' _ "$T/out" "$T/git.log"

if [ "$FAILS" -ne 0 ]; then echo "$FAILS Test(s) fehlgeschlagen"; exit 1; fi
echo "alle Tests gruen"
