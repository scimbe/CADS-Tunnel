#!/usr/bin/env bash
# Test der Veroeffentlichungs-Logik des Backups (#911, #947) gegen lokale
# Bare-Repositories -- ohne docker, gpg oder Netz.
#   bash scripts/backup-selfhost.test.sh
# CADS_PUBLISH_LIB ueberschreibt die geladene Bibliothek (nur fuer den Nachweis,
# dass der Test auf dem alten Stand rot wird).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="${CADS_PUBLISH_LIB:-$HERE/lib-backup-publish.sh}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
FAILS=0
check() { # check <beschreibung> <bedingung...>
  local d="$1"; shift
  if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi
}

# Lauf in Subshell, damit die() (exit) den Test nicht beendet.
run_publish() { # run_publish <repo> <stamp> <keep>
  (
    log() { :; }
    die() { echo "FEHLER: $*" >&2; exit 1; }
    set -e
    # shellcheck disable=SC1090
    source "$LIB"
    echo "payload-$2" > "$T/snap.gpg"
    backup_publish "$1" "$T/clone" "$T/snap.gpg" "$2" "$3"
  ) >"$T/out" 2>&1
}
snapshots() { git --git-dir="$1" ls-tree -r --name-only main -- snapshots | sed 's#.*/##; s#\.tar\.gz\.gpg##' | tr '\n' ' '; }
head_of() { git --git-dir="$1" rev-parse main 2>/dev/null || echo none; }

# (1) Erster Lauf: Remote existiert, hat aber noch keinen Branch.
git init -q --bare "$T/remote.git"
check "erster Lauf (leeres Remote) gelingt" run_publish "$T/remote.git" S1 3
check "erster Lauf: Snapshot S1 liegt im Remote" test "$(snapshots "$T/remote.git")" = "S1 "

# (2) Normaler Lauf: Historie bleibt gemaess Aufbewahrung erhalten.
run_publish "$T/remote.git" S2 3; run_publish "$T/remote.git" S3 3
check "S1..S3 behalten (KEEP=3)" test "$(snapshots "$T/remote.git")" = "S1 S2 S3 "
check "Lauf mit vorhandener Historie gelingt" run_publish "$T/remote.git" S4 3
check "KEEP=3: S1 entfernt, S2..S4 bleiben" test "$(snapshots "$T/remote.git")" = "S2 S3 S4 "

# (3) fetch/ls-remote schlaegt voruebergehend fehl: Remote darf nicht angefasst werden.
BEFORE="$(head_of "$T/remote.git")"
mv "$T/remote.git" "$T/remote.away"
check "nicht erreichbares Remote: Lauf bricht mit Fehler ab" \
  bash -c '! "$@"' _ bash -c "$(declare -f run_publish snapshots); T='$T'; LIB='$LIB'; run_publish '$T/remote.git' S5 3"
mv "$T/remote.away" "$T/remote.git"
check "Remote-Historie nach Fehlschlag unveraendert (Commit)" test "$(head_of "$T/remote.git")" = "$BEFORE"
check "Remote-Historie nach Fehlschlag unveraendert (Snapshots)" test "$(snapshots "$T/remote.git")" = "S2 S3 S4 "

# (3b) ls-remote gelingt, fetch scheitert (kurzer Netz-/Auth-Fehler dazwischen).
check "fetch schlaegt fehl: Lauf bricht mit Fehler ab" \
  bash -c '! "$@"' _ bash -c "$(declare -f run_publish)
    T='$T'; LIB='$LIB'
    git() { if [ \"\${1:-}\" = fetch ]; then return 128; else command git \"\$@\"; fi; }
    run_publish '$T/remote.git' S5 3"
check "fetch-Fehler: Remote-Commit unveraendert" test "$(head_of "$T/remote.git")" = "$BEFORE"

# (4) Remote bewegt sich zwischen Lesen und Push: Lease verhindert Ueberschreiben.
git clone -q -b main "$T/remote.git" "$T/other" 2>/dev/null
( cd "$T/other" && git -c user.email=a@b -c user.name=x commit -q --allow-empty -m "fremd" && git push -q origin HEAD:main ) >/dev/null 2>&1
MOVED="$(head_of "$T/remote.git")"
# Veraltetes Wissen simulieren: ls-remote liefert den alten Commit.
(
  log() { :; }; die() { echo "FEHLER: $*" >&2; exit 1; }
  source "$LIB"
  git() { if [ "${1:-}" = ls-remote ]; then echo "$BEFORE	refs/heads/main"; return 0; else command git "$@"; fi; }
  echo p > "$T/snap.gpg"
  backup_publish "$T/remote.git" "$T/clone" "$T/snap.gpg" S6 3
) >"$T/out" 2>&1
RC=$?
check "Remote bewegt sich: Commit hat sich wirklich bewegt" test "$MOVED" != "$BEFORE"
check "Remote bewegt sich: Lauf bricht ab" test "$RC" -ne 0
check "Remote bewegt sich: fremder Commit bleibt" test "$(head_of "$T/remote.git")" = "$MOVED"

# (4b) Remote bewegt sich erst NACH dem fetch, direkt vor dem Push: nur der Lease
# (und kein --force) verhindert, dass der fremde Commit ueberschrieben wird.
MOVED_BEFORE="$(head_of "$T/remote.git")"
(
  log() { :; }; die() { echo "FEHLER: $*" >&2; exit 1; }
  source "$LIB"
  git() {
    if [ "${1:-}" = push ]; then
      ( cd "$T/other" && command git pull -q origin main \
        && command git -c user.email=a@b -c user.name=x commit -q --allow-empty -m "fremd2" \
        && command git push -q origin HEAD:main ) >/dev/null 2>&1
    fi
    command git "$@"
  }
  echo p > "$T/snap.gpg"
  backup_publish "$T/remote.git" "$T/clone" "$T/snap.gpg" S7 3
) >"$T/out" 2>&1
RC=$?
MOVED2="$(head_of "$T/remote.git")"
check "Push-Rennen: Remote hat sich wirklich bewegt" test "$MOVED2" != "$MOVED_BEFORE"
check "Push-Rennen: Lauf bricht ab (Lease)" test "$RC" -ne 0
check "Push-Rennen: fremder Commit bleibt, kein S7" test "$(head_of "$T/remote.git")" = "$MOVED2" -a "$(snapshots "$T/remote.git" | grep -c S7)" = 0

echo
[ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
