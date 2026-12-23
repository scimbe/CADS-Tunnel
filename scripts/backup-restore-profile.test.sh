#!/usr/bin/env bash
# Test: Sicherung und Rücksicherung je Profil (AP-07). backup-selfhost.sh und restore-selfhost.sh laufen
# unverändert gegen einen docker-Shim -- einmal für das Grundprofil OHNE Keycloak, einmal mit. Geprüft wird,
# was jeder Lauf tut: kein pg_dump/pg_restore ohne Keycloak, `--sso` nur mit Keycloak, ein Manifest, das das
# Profil nennt, und dass Werte, die einen Betreiber nennen, keine Vorgabe haben (Abbruch mit dem Namen).
# Kein docker, kein Netz; braucht gpg, git, tar, python3. (Die Volumes selbst prüft backup-restore-roundtrip.test.sh.)
#   bash scripts/backup-restore-profile.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS="${SCRIPTS_DIR:-$HERE}"
for t in gpg git tar python3; do command -v "$t" >/dev/null || { echo "SKIP - $t fehlt"; exit 0; }; done
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

# --- docker-Shim: schreibt in $DOCKER_LOG, was aufgerufen wurde, und liefert die Dateien, die die Skripte erwarten
mkdir -p "$T/bin"
cat > "$T/bin/docker" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$DOCKER_LOG"
case "$1" in
  inspect) [ "${SHIM_KC:-0}" = 1 ] && [ "$2" = ct-selfhost-keycloak-postgres-1 ] && exit 0; exit 1 ;;
  image) exit 0 ;;
  ps) exit 0 ;;
  volume) [ "$2" = inspect ] && { [ "$3" = ct-selfhost_shared ] && exit 0; exit 1; }; exit 0 ;;
  exec)
    case "$*" in
      *pg_dump*) echo "PGDUMP" ;;
      *readyz*) echo 200 ;;
    esac
    exit 0 ;;
  run)
    vol=""; out=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -v) case "$2" in *:/d) vol="${2%:/d}" ;; *:/out) out="${2%:/out}" ;; esac; shift ;;
      esac
      shift
    done
    if [ -n "$out" ]; then
      if [ "$vol" = ct-selfhost_cpdata ]; then echo db > "$out/control-plane.db"
      else mkdir -p "$T_SHARED" && tar czf "$out/$vol.tar.gz" -C "$T_SHARED" .; fi
    fi
    exit 0 ;;
esac
exit 0
SH
chmod +x "$T/bin/docker"
mkdir -p "$T/shared"; echo CA > "$T/shared/edge-ca-key.pem"
export T_SHARED="$T/shared"

# --- eine Quell-Kopie: git-Repository mit .env (Betreiberwerte) und einem deploy-selfhost.sh-Stub, der die Aufrufe festhält
mksrc() { # mksrc <dir> <env-lines>
  mkdir -p "$1/docker/deploy" "$1/scripts"
  printf '%s\n' "$2" > "$1/docker/deploy/.env"
  printf '#!/bin/sh\necho "deploy $*" >> "$DEPLOY_LOG"\n' > "$1/scripts/deploy-selfhost.sh"; chmod +x "$1/scripts/deploy-selfhost.sh"
  ( cd "$1" && git init -q && git add -A && git -c user.email=t@example.org -c user.name=t commit -q -m x )
}
echo secret > "$T/pass"
mkdir -p "$T/certs/portal"; echo C > "$T/certs/portal/fullchain.pem"

run_backup() { # run_backup <name> <src> <kc 0|1> -> $T/<name>/ (Snapshot dort)
  mkdir -p "$T/$1"
  DOCKER_LOG="$T/$1.docker" SHIM_KC="$3" PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$2" \
    CADS_CERT_DIRS="$T/certs" CADS_BACKUP_WORK="$T/$1/work" CADS_BACKUP_REPO="" \
    bash "$SCRIPTS/backup-selfhost.sh" --no-push > "$T/$1.out" 2>&1
}
manifest_of() { gpg --batch --quiet --decrypt --passphrase-file "$T/pass" "$1" | tar xzO ./MANIFEST.json; }
members_of() { gpg --batch --quiet --decrypt --passphrase-file "$T/pass" "$1" | tar tz; }
# bare repo mit dem Snapshot, wie das Backup-Repository ihn traegt
mkrepo() { # mkrepo <name> <snapshot.gpg>
  git init -q --bare -b main "$T/$1.git"; git clone -q "$T/$1.git" "$T/$1.wc" 2>/dev/null
  mkdir -p "$T/$1.wc/snapshots"; cp "$2" "$T/$1.wc/snapshots/2026-01-01T000000Z.tar.gz.gpg"
  ( cd "$T/$1.wc" && git add -A && git -c user.email=t@example.org -c user.name=t commit -q -m s && git push -q origin HEAD:main ) >/dev/null 2>&1
}
run_restore() { # run_restore <name> <repo> <src> [env...]
  local n="$1" repo="$2" src="$3"; shift 3
  rm -rf "$T/$n.cert"; mkdir -p "$T/$n.cert"
  env DOCKER_LOG="$T/$n.docker" DEPLOY_LOG="$T/$n.deploy" PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$src" \
    CADS_BACKUP_REPO="$repo" CADS_CERT_PARENT="$T/$n.cert" CADS_RESTORE_WORK="$T/$n.work" "$@" \
    bash "$SCRIPTS/restore-selfhost.sh" > "$T/$n.out" 2>&1
}

# ======== Grundprofil ohne Keycloak ========
mksrc "$T/base-src" "PORTAL_PUBLIC_HOST=portal.example
CT_CP_DNS_EDGE_IP=192.0.2.10"
run_backup base "$T/base-src" 0; rc=$?
check "Backup ohne Keycloak: Exit 0 ($(tail -1 "$T/base.out" | cut -c1-70))" test $rc -eq 0
SNAP="$(ls "$T"/base/work/*.tar.gz.gpg 2>/dev/null | head -1)"
check "Backup ohne Keycloak: Snapshot liegt da" test -f "${SNAP:-/nonexistent}"
check "Backup ohne Keycloak: kein pg_dump" bash -c '! grep -q pg_dump "$1"' _ "$T/base.docker"
check "Backup ohne Keycloak: Manifest nennt das Profil" bash -c 'grep -q "\"keycloak\": false" <<<"$1"' _ "$(manifest_of "$SNAP")"
check "Backup ohne Keycloak: keycloak.pgdump nicht im Snapshot" bash -c '! grep -q "keycloak.pgdump" <<<"$1"' _ "$(members_of "$SNAP")"

# "löschen": das Zielsystem ist leer (neuer Quellordner ohne .env), zurückspielen aus dem Repository
mkrepo base "$SNAP"
mksrc "$T/base-new" ""; rm -f "$T/base-new/docker/deploy/.env"
run_restore base-r "$T/base.git" "$T/base-new"; rc=$?
check "Restore ohne Keycloak: Exit 0 ($(tail -1 "$T/base-r.out" | cut -c1-70))" test $rc -eq 0
check "Restore ohne Keycloak: Deploy ohne --sso" bash -c 'grep -q "^deploy --frontdoor  *--skip-cert$\|^deploy --frontdoor --skip-cert$" "$1"' _ "$T/base-r.deploy"
check "Restore ohne Keycloak: kein Keycloak-Aufruf (stop/cp/pg_restore)" bash -c '! grep -Eq "keycloak|pg_restore" "$1"' _ "$T/base-r.docker"
check "Restore ohne Keycloak: Control-Plane-Datenbank zurueckgespielt" grep -q "stop ct-selfhost-control-plane-1" "$T/base-r.docker"
check "Restore ohne Keycloak: .env kam aus dem Snapshot" grep -q "PORTAL_PUBLIC_HOST=portal.example" "$T/base-new/docker/deploy/.env"

# ======== Profil mit Keycloak ========
mksrc "$T/kc-src" "PORTAL_PUBLIC_HOST=portal.example
CT_CP_DNS_EDGE_IP=192.0.2.10
KC_ADMIN_PASSWORD=pw"
run_backup kc "$T/kc-src" 1; rc=$?
check "Backup mit Keycloak: Exit 0" test $rc -eq 0
KSNAP="$(ls "$T"/kc/work/*.tar.gz.gpg 2>/dev/null | head -1)"
check "Backup mit Keycloak: pg_dump lief, Manifest nennt das Profil" bash -c 'grep -q pg_dump "$1" && grep -q "\"keycloak\": true" <<<"$2"' _ "$T/kc.docker" "$(manifest_of "$KSNAP")"
check "Backup mit Keycloak: keycloak.pgdump im Snapshot" bash -c 'grep -q "keycloak.pgdump" <<<"$1"' _ "$(members_of "$KSNAP")"
mkrepo kc "$KSNAP"; mksrc "$T/kc-new" ""; rm -f "$T/kc-new/docker/deploy/.env"
run_restore kc-r "$T/kc.git" "$T/kc-new"; rc=$?
check "Restore mit Keycloak: Exit 0" test $rc -eq 0
check "Restore mit Keycloak: Deploy mit --sso" grep -q "^deploy --frontdoor --sso --skip-cert$" "$T/kc-r.deploy"
check "Restore mit Keycloak: Keycloak-Datenbank zurueckgespielt" grep -q "pg_restore" "$T/kc-r.docker"

# ======== Konfiguriertes Keycloak, aber Container weg: kein Snapshot ohne Konten ========
run_backup gone "$T/kc-src" 0; rc=$?
check "Backup: Keycloak in .env, Container fehlt -> Abbruch" test $rc -ne 0
check "Backup: ... und die Meldung nennt den Container" grep -q "ct-selfhost-keycloak-postgres-1 fehlt" "$T/gone.out"
check "Backup: ... ohne Snapshot" bash -c '! ls "$1"/gone/work/*.tar.gz.gpg >/dev/null 2>&1' _ "$T"

# ======== Betreiberwerte ohne Vorgabe ========
# Backup mit Push, aber ohne Repository-Adresse
mkdir -p "$T/np"
DOCKER_LOG="$T/np.docker" PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/base-src" CADS_CERT_DIRS="$T/certs" CADS_BACKUP_WORK="$T/np/work" \
  bash "$SCRIPTS/backup-selfhost.sh" > "$T/np.out" 2>&1; rc=$?
check "Backup ohne CADS_BACKUP_REPO: Abbruch mit dem Namen" bash -c '[ "$1" -ne 0 ] && grep -q "CADS_BACKUP_REPO" "$2"' _ "$rc" "$T/np.out"
# Restore ohne Repository-Adresse
DOCKER_LOG="$T/nr.docker" PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/base-new" CADS_RESTORE_WORK="$T/nr.work" \
  bash "$SCRIPTS/restore-selfhost.sh" > "$T/nr.out" 2>&1; rc=$?
check "Restore ohne CADS_BACKUP_REPO: Abbruch mit dem Namen" bash -c '[ "$1" -ne 0 ] && grep -q "CADS_BACKUP_REPO" "$2"' _ "$rc" "$T/nr.out"
# Snapshot einer aelteren Installation: .env ohne CT_CP_DNS_EDGE_IP (die Vorgabe gab es damals noch)
mksrc "$T/old-src" "PORTAL_PUBLIC_HOST=portal.example"
run_backup old "$T/old-src" 0
OSNAP="$(ls "$T"/old/work/*.tar.gz.gpg | head -1)"; mkrepo old "$OSNAP"
mksrc "$T/old-new" ""; rm -f "$T/old-new/docker/deploy/.env"
run_restore old-r "$T/old.git" "$T/old-new"; rc=$?
check "Restore eines Snapshots ohne CT_CP_DNS_EDGE_IP: Abbruch mit dem Namen" bash -c '[ "$1" -ne 0 ] && grep -q "CT_CP_DNS_EDGE_IP" "$2"' _ "$rc" "$T/old-r.out"
check "... bevor etwas angefasst wurde (kein compose down, kein Deploy)" bash -c '! grep -qs " down" "$1" && [ ! -s "$2" ]' _ "$T/old-r.docker" "$T/old-r.deploy"
run_restore old-r2 "$T/old.git" "$T/old-new" CT_CP_DNS_EDGE_IP=192.0.2.10; rc=$?
check "... mit dem Wert in der Umgebung gelingt derselbe Restore" test $rc -eq 0

# ======== Ein Ort fuer die Werte: CADS_BACKUP_REPO aus docker/deploy/.env, nichts im Crontab (AP-07) ========
git init -q --bare -b main "$T/push.git"
mksrc "$T/push-src" "PORTAL_PUBLIC_HOST=portal.example
CT_CP_DNS_EDGE_IP=192.0.2.10
CADS_BACKUP_REPO=$T/push.git"
mkdir -p "$T/push"
env -u CADS_BACKUP_REPO DOCKER_LOG="$T/push.docker" SHIM_KC=0 PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/push-src" \
  CADS_CERT_DIRS="$T/certs" CADS_BACKUP_WORK="$T/push/work" bash "$SCRIPTS/backup-selfhost.sh" > "$T/push.out" 2>&1; rc=$?
check "Backup ohne CADS_BACKUP_REPO in der Umgebung, Adresse in der .env: Exit 0 ($(tail -1 "$T/push.out" | cut -c1-60))" test $rc -eq 0
check "... der Snapshot liegt im Repository aus der .env" bash -c 'git --git-dir="$1" ls-tree -r --name-only main | grep -q "^snapshots/.*\.tar\.gz\.gpg$"' _ "$T/push.git"
env -u CADS_BACKUP_REPO DOCKER_LOG="$T/push.docker" SHIM_KC=0 PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/base-src" \
  CADS_CERT_DIRS="$T/certs" CADS_BACKUP_WORK="$T/push/work2" bash "$SCRIPTS/backup-selfhost.sh" > "$T/push2.out" 2>&1; rc=$?
check "Weder Umgebung noch .env: Abbruch, der CADS_BACKUP_REPO nennt" bash -c "[ $rc -ne 0 ] && grep -q CADS_BACKUP_REPO '$T/push2.out'"
# restore: nur die Umgebung (auf einer leeren Maschine gibt es keine .env) -- auch eine .env am Ziel ersetzt sie nicht
mksrc "$T/push-new" "CADS_BACKUP_REPO=$T/push.git"
env -u CADS_BACKUP_REPO DOCKER_LOG="$T/pr.docker" PATH="$T/bin:$PATH" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/push-new" CADS_RESTORE_WORK="$T/pr.work" \
  bash "$SCRIPTS/restore-selfhost.sh" > "$T/pr.out" 2>&1; rc=$?
check "Restore liest CADS_BACKUP_REPO nicht aus einer .env: Abbruch, der es nennt" bash -c "[ $rc -ne 0 ] && grep -q CADS_BACKUP_REPO '$T/pr.out'"

if [ "$FAILS" -ne 0 ]; then echo "$FAILS Test(s) fehlgeschlagen"; exit 1; fi
echo "alle Tests gruen"
