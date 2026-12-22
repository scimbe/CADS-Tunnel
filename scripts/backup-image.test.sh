#!/usr/bin/env bash
# Test (#1029): der Backup-Pfad installiert zur Laufzeit nichts mehr und nutzt
# ein per Digest gepinntes Hilfs-Image; der Waechter in check-pinned-images.py
# schlaegt bei einem Rueckfall an. Ohne docker, gpg oder Netz (Shims).
#   bash scripts/backup-image.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

# ---- (A) backup-selfhost.sh mit Shims: welche Container werden gestartet?
mkdir -p "$T/bin" "$T/src/docker/deploy" "$T/certs" "$T/work"
echo "SECRET=x" > "$T/src/docker/deploy/.env"; echo pass > "$T/pass"
cat > "$T/bin/docker" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$DOCKER_LOG"
# volume inspect gelingt -> auch die Volume-tar-Schritte laufen
exit 0
SH
cat > "$T/bin/gpg" <<'SH'
#!/usr/bin/env bash
out=""; while [ $# -gt 0 ]; do [ "$1" = "--output" ] && { out="$2"; shift; }; shift; done
echo enc > "$out"
SH
chmod +x "$T/bin/docker" "$T/bin/gpg"
export DOCKER_LOG="$T/docker.log"; : > "$DOCKER_LOG"
PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/src" CADS_CERT_DIRS="$T/certs" \
  CADS_BACKUP_WORK="$T/work" bash "$ROOT/scripts/backup-selfhost.sh" --no-push >"$T/out" 2>&1
check "backup-selfhost.sh laeuft mit Shims durch" test $? -eq 0
RUNS="$(grep '^run ' "$DOCKER_LOG")"
check "Control-Plane-Backup startet einen Container" test -n "$(printf '%s' "$RUNS" | grep sqlite3)"
check "kein Container-Start ohne Digest-Pin" test -z "$(printf '%s\n' "$RUNS" | grep -v '@sha256:[0-9a-f]\{64\}')"
check "kein 'apk add' / Paketinstall im Lauf" test -z "$(grep -E 'apk |apt-get |apt install' "$DOCKER_LOG")"
check "Hilfs-Container ohne Netz (--network none)" test -z "$(printf '%s\n' "$RUNS" | grep -v -- '--network none')"
check "kein unmarkiertes 'alpine' mehr" test -z "$(grep -w alpine "$DOCKER_LOG")"

# ---- (B) statische Pruefung der drei Skripte
check "backup/verify/restore ohne apk/apt" test -z "$(grep -nE '\bapk +add|apt(-get)? +install' "$ROOT"/scripts/backup-selfhost.sh "$ROOT"/scripts/backup-verify.sh "$ROOT"/scripts/restore-selfhost.sh)"
check "backup/verify/restore laden die Hilfs-Image-Bibliothek" \
  test "$(grep -l 'lib-backup-image.sh' "$ROOT"/scripts/backup-selfhost.sh "$ROOT"/scripts/backup-verify.sh "$ROOT"/scripts/restore-selfhost.sh | wc -l | tr -d ' ')" -eq 3

# ---- (C) der Waechter selbst
mkfix() { # mkfix <dir>: sauberer Fixture-Baum
  mkdir -p "$1/docker/deploy" "$1/scripts"
  printf 'services:\n  a:\n    image: foo:1.2.3\n' > "$1/docker/deploy/c.yml"
  cp "$ROOT/scripts/lib-backup-image.sh" "$1/scripts/"
  printf '#!/usr/bin/env bash\necho ok\n' > "$1/scripts/backup-selfhost.sh"
}
guard() { python3 "$ROOT/scripts/check-pinned-images.py" "$1" >"$T/g.out" 2>&1; }
mkfix "$T/f1"; check "Waechter: sauberer Baum ist gruen" guard "$T/f1"
mkfix "$T/f2"; echo "docker run alpine sh -c 'apk add -q sqlite'" >> "$T/f2/scripts/backup-selfhost.sh"
check "Waechter: apk add im Backup-Pfad -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f2"
mkfix "$T/f3"; echo 'apt-get install -y sqlite3' >> "$T/f3/scripts/backup-selfhost.sh"
check "Waechter: apt-get install -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f3"
mkfix "$T/f4"; sed -i.bak 's#@sha256:[0-9a-f]*#:3.48.0#' "$T/f4/scripts/lib-backup-image.sh"
check "Waechter: Hilfs-Image nur per Tag -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4"
mkfix "$T/f5"; rm "$T/f5/scripts/lib-backup-image.sh"
check "Waechter: Hilfs-Image-Datei fehlt -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f5"
mkfix "$T/f6"; echo '# frueher: apk add -q sqlite' >> "$T/f6/scripts/backup-selfhost.sh"
check "Waechter: Kommentar mit apk add ist erlaubt" guard "$T/f6"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
