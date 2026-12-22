#!/usr/bin/env bash
# Test (#1029): der Backup-Pfad installiert zur Laufzeit nichts mehr und nutzt
# ein selbst gebautes, explizit getaggtes ct-*-Hilfs-Image (Bau bei Bedarf); der Waechter in check-pinned-images.py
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
case "$1 $2" in
  "image inspect") [ -f "$BUILT" ] || exit 1;;
  "build "*) : > "$BUILT";;
esac
exit 0
SH
cat > "$T/bin/gpg" <<'SH'
#!/usr/bin/env bash
out=""; while [ $# -gt 0 ]; do [ "$1" = "--output" ] && { out="$2"; shift; }; shift; done
echo enc > "$out"
SH
chmod +x "$T/bin/docker" "$T/bin/gpg"
export BUILT="$T/built" DOCKER_LOG="$T/docker.log"; : > "$DOCKER_LOG"
PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/src" CADS_CERT_DIRS="$T/certs" \
  CADS_BACKUP_WORK="$T/work" bash "$ROOT/scripts/backup-selfhost.sh" --no-push >"$T/out" 2>&1
check "backup-selfhost.sh laeuft mit Shims durch" test $? -eq 0
RUNS="$(grep '^run ' "$DOCKER_LOG")"
check "Control-Plane-Backup startet einen Container" test -n "$(printf '%s' "$RUNS" | grep sqlite3)"
check "alle Container-Starts nutzen das ct-backup-helper-Image mit festem Tag" test -z "$(printf '%s\n' "$RUNS" | grep -v ' ct-backup-helper:[0-9][0-9.]*-[0-9]* ')"
check "Image fehlte: genau ein docker build (Dockerfile aus dem Repo)" test "$(grep -c '^build ' "$DOCKER_LOG")" -eq 1 -a -n "$(grep '^build .*backup-helper.Dockerfile' "$DOCKER_LOG")"
: > "$DOCKER_LOG"
PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/src" CADS_CERT_DIRS="$T/certs" \
  CADS_BACKUP_WORK="$T/work" bash "$ROOT/scripts/backup-selfhost.sh" --no-push >"$T/out2" 2>&1
check "Image vorhanden: kein erneuter Bau" test "$(grep -c '^build ' "$DOCKER_LOG")" -eq 0
check "kein 'apk add' / Paketinstall im Lauf" test -z "$(grep -E 'apk |apt-get |apt install' "$DOCKER_LOG")"
check "Hilfs-Container ohne Netz (--network none)" test -z "$(printf '%s\n' "$RUNS" | grep -v -- '--network none')"

# ---- (B) statische Pruefung der drei Skripte
check "backup/verify/restore ohne apk/apt" test -z "$(grep -nE '\bapk +add|apt(-get)? +install' "$ROOT"/scripts/backup-selfhost.sh "$ROOT"/scripts/backup-verify.sh "$ROOT"/scripts/restore-selfhost.sh)"
check "backup/verify/restore laden die Hilfs-Image-Bibliothek" \
  test "$(grep -l 'lib-backup-image.sh' "$ROOT"/scripts/backup-selfhost.sh "$ROOT"/scripts/backup-verify.sh "$ROOT"/scripts/restore-selfhost.sh | wc -l | tr -d ' ')" -eq 3

# ---- (C) der Waechter selbst
mkfix() { # mkfix <dir>: sauberer Fixture-Baum
  mkdir -p "$1/docker/deploy" "$1/scripts"
  printf 'services:\n  a:\n    image: foo:1.2.3\n' > "$1/docker/deploy/c.yml"
  cp "$ROOT/scripts/lib-backup-image.sh" "$1/scripts/"
  cp "$ROOT/docker/deploy/backup-helper.Dockerfile" "$1/docker/deploy/"
  printf '#!/usr/bin/env bash\necho ok\n' > "$1/scripts/backup-selfhost.sh"
}
guard() { python3 "$ROOT/scripts/check-pinned-images.py" "$1" >"$T/g.out" 2>&1; }
mkfix "$T/f1"; check "Waechter: sauberer Baum ist gruen" guard "$T/f1"
mkfix "$T/f2"; echo "docker run alpine sh -c 'apk add -q sqlite'" >> "$T/f2/scripts/backup-selfhost.sh"
check "Waechter: apk add im Backup-Pfad -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f2"
mkfix "$T/f3"; echo 'apt-get install -y sqlite3' >> "$T/f3/scripts/backup-selfhost.sh"
check "Waechter: apt-get install -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f3"
mkfix "$T/f4"; sed -i.bak 's#ct-backup-helper:[^}"]*#keinos/sqlite3@sha256:6c2db786103f36959be35c4606826d73cc3fa96f3918e612ef89d86af5ec3761#' "$T/f4/scripts/lib-backup-image.sh"
check "Waechter: Drittanbieter-Image (auch mit Digest) -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4"
mkfix "$T/f4b"; sed -i.bak 's#ct-backup-helper:[^}"]*#ct-backup-helper:latest#' "$T/f4b/scripts/lib-backup-image.sh"
check "Waechter: ct-*-Image mit :latest -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4b"
mkfix "$T/f4c"; sed -i.bak 's#ct-backup-helper:[^}"]*#alpine:3.25#' "$T/f4c/scripts/lib-backup-image.sh"
check "Waechter: offizielles Image nur per Tag -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4c"
mkfix "$T/f4d"; sed -i.bak 's#ct-backup-helper:[^}"]*#alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e#' "$T/f4d/scripts/lib-backup-image.sh"
check "Waechter: offizielles Image per Digest -> gruen" guard "$T/f4d"
mkfix "$T/f4e"; sed -i.bak 's#sqlite=3.54.1-r1#sqlite#' "$T/f4e/docker/deploy/backup-helper.Dockerfile"
check "Waechter: apk-Paket ohne feste Version im Dockerfile -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4e"
mkfix "$T/f4f"; sed -i.bak 's#^FROM \(alpine:3.25\)@sha256:[0-9a-f]*#FROM \1#' "$T/f4f/docker/deploy/backup-helper.Dockerfile"
check "Waechter: Dockerfile-FROM ohne Digest -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4f"
mkfix "$T/f4g"; sed -i.bak 's#^FROM alpine#FROM someone/alpine#' "$T/f4g/docker/deploy/backup-helper.Dockerfile"
check "Waechter: Dockerfile-FROM bei Drittanbieter -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f4g"
mkfix "$T/f5"; rm "$T/f5/scripts/lib-backup-image.sh"
check "Waechter: Hilfs-Image-Datei fehlt -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$ROOT/scripts/check-pinned-images.py" "$T/f5"
mkfix "$T/f6"; echo '# frueher: apk add -q sqlite' >> "$T/f6/scripts/backup-selfhost.sh"
check "Waechter: Kommentar mit apk add ist erlaubt" guard "$T/f6"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
