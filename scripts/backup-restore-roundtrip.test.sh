#!/usr/bin/env bash
# Round trip with real volumes: backup -> destroy -> restore -> the SERVICE UID can read
# and write what came back.
#
# Why: restore-selfhost.sh copied control-plane.db into the volume as root. The services
# run as uid 65532 and the file is 0600, so a restored database could not be opened and
# readyz never turned 200 -- found by reading, proven here. Fresh volumes are worse: Docker
# gives a new named volume the owner of the image directory (root), so SQLite could not even
# create its -wal/-shm. This test runs the code the nightly backup and the disaster-recovery
# restore run (scripts/lib-backup-ops.sh), then checks as the unprivileged service user.
#
# Needs docker and network for the first build of the helper image (alpine + sqlite3).
# Everything it creates is prefixed topo-ops-rt- and removed at the end; nothing is published,
# nothing foreign is touched.
#   bash scripts/backup-restore-roundtrip.test.sh
# Optional: CT_ROUNDTRIP_IMAGE=<image with ct-control-plane> additionally starts the REAL
# control plane on the restored volume (account created before the backup must still exist).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "SKIP - kein Docker-Daemon erreichbar: der Round-Trip-Test wurde NICHT ausgefuehrt"
  [ "${CADS_ROUNDTRIP_REQUIRE:-0}" = "1" ] && exit 1
  exit 0
fi

P="topo-ops-rt-$$"
T="$(mktemp -d)"
VOLS=(); CTRS=()
cleanup() {
  local c v
  for c in ${CTRS[@]+"${CTRS[@]}"}; do docker rm -f "$c" >/dev/null 2>&1; done
  for v in ${VOLS[@]+"${VOLS[@]}"}; do docker volume rm -f "$v" >/dev/null 2>&1; done
  # root-owned files from the cert step: remove through the helper, then the rest
  [ -d "$T/certs" ] && docker run --rm --network none --user 0 --entrypoint sh -v "$T":/t "$BACKUP_HELPER_IMAGE" -c 'rm -rf /t/*' >/dev/null 2>&1
  rm -rf "$T"
}
trap cleanup EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
mkvol() { docker volume create "$P-$1" >/dev/null && VOLS+=("$P-$1"); }

# The repository's own helper image (alpine + sqlite3, pinned); built on demand, tag overridable.
export CADS_BACKUP_HELPER_IMAGE="${CADS_BACKUP_HELPER_IMAGE:-ct-backup-helper:3.54.1-2}"
# shellcheck source=./lib-backup-image.sh
source "$HERE/lib-backup-image.sh"
# shellcheck source=./lib-backup-ops.sh
source "$HERE/lib-backup-ops.sh"
backup_helper_ensure || { echo "FAIL - Hilfs-Image nicht verfuegbar"; exit 1; }

# Run something as the SERVICE user (what control plane / edge are): never root.
as_service() { # as_service <volume> <script>
  docker run --rm --network none --user "$CADS_SERVICE_UID:$CADS_SERVICE_GID" --entrypoint sh -v "$P-$1":/d "$BACKUP_HELPER_IMAGE" -c "$2"
}
as_root() { docker run --rm --network none --user 0 --entrypoint sh "$@"; }

# ---------- 1. a live deployment's state -------------------------------------------------
mkvol cpdata; mkvol shared
# Volume roots owned by the service, as a running deployment has them.
as_root -v "$P-cpdata":/d -v "$P-shared":/s "$BACKUP_HELPER_IMAGE" -c "chown $CADS_SERVICE_UID:$CADS_SERVICE_GID /d /s" >/dev/null
as_service cpdata 'set -e; sqlite3 /d/control-plane.db "pragma journal_mode=wal; create table accounts(id integer); insert into accounts values (1),(2),(3);" >/dev/null; chmod 600 /d/control-plane.db'
as_service shared 'set -e
  umask 077
  printf "CA-KEY-FIXTURE" > /d/edge-ca-key.pem
  printf "CA-DER-FIXTURE" > /d/edge-cert.der
  sqlite3 /d/tunnel-history.sqlite "pragma journal_mode=wal; create table h(n integer); insert into h select value from generate_series(1,50);" >/dev/null 2>&1 \
    || sqlite3 /d/tunnel-history.sqlite "pragma journal_mode=wal; create table h(n integer); with recursive c(x) as (select 1 union all select x+1 from c where x<50) insert into h select x from c;" >/dev/null'
# A writer that keeps the WAL database open and busy while the backup runs.
CTRS+=("$P-writer")
docker run -d --name "$P-writer" --network none --user "$CADS_SERVICE_UID:$CADS_SERVICE_GID" --entrypoint sh \
  -v "$P-shared":/d "$BACKUP_HELPER_IMAGE" -c 'while :; do sqlite3 /d/tunnel-history.sqlite "insert into h values (1000)"; done' >/dev/null

# ---------- 2. backup with the real functions -------------------------------------------
mkdir -p "$T/stage/volumes"
check "backup_cp_db" backup_cp_db "$P-cpdata" "$T/stage"
# Repeated: the writer opens and closes the database for every insert, so its -wal/-shm files come and
# go. A single run missed that they can vanish between the check and the chown, ten runs mostly missed
# that a raw copy of them can be cut short while tar reads ("short read").
backup_volume_repeatedly() { local i; for i in $(seq 1 40); do backup_volume "$P-shared" "$T/stage/volumes" || { echo "Durchlauf $i gescheitert"; return 1; }; done; }
check "backup_volume (shared, mit laufendem SQLite-Schreiber, 40 Mal)" backup_volume_repeatedly
docker rm -f "$P-writer" >/dev/null 2>&1
check "Archiv der Edge-CA-Volume enthaelt edge-ca-key.pem" bash -c "tar tzf '$T/stage/volumes/$P-shared.tar.gz' | grep -qx './edge-ca-key.pem'"
check "Archiv enthaelt keine rohen -wal/-shm-Dateien" bash -c "! tar tzf '$T/stage/volumes/$P-shared.tar.gz' | grep -E -- '-(wal|shm)\$'"
# the SQLite file inside the archive is a consistent database
mkdir -p "$T/x"; tar xzf "$T/stage/volumes/$P-shared.tar.gz" -C "$T/x" ./tunnel-history.sqlite 2>/dev/null
SQ=$(as_root -v "$T/x":/x "$BACKUP_HELPER_IMAGE" -c 'sqlite3 /x/tunnel-history.sqlite "pragma integrity_check; select count(*)>=50 from h"' 2>&1 | tr '\n' ' ')
check "SQLite im Archiv: integrity_check ok, mindestens die 50 gesicherten Zeilen ($SQ)" test "$SQ" = "ok 1 "

# ---------- 3. the disaster: volumes are gone, new ones come back EMPTY and root-owned ----
docker volume rm -f "$P-cpdata" "$P-shared" >/dev/null
docker volume create "$P-cpdata" >/dev/null; docker volume create "$P-shared" >/dev/null   # root-owned, like a fresh host

# ---------- 4. restore with the real functions ------------------------------------------
check "restore_cp_db" restore_cp_db "$P-cpdata" "$T/stage"
check "restore_volume (shared)" restore_volume "$P-shared" "$T/stage/volumes/$P-shared.tar.gz"

# ---------- 5. the service user reads AND writes what came back -------------------------
check "Dienstnutzer liest die wiederhergestellte Control-Plane-DB (alte Daten)" \
  test "$(as_service cpdata 'sqlite3 /d/control-plane.db "select count(*) from accounts"' 2>&1)" = "3"
check "Dienstnutzer schreibt in die wiederhergestellte Control-Plane-DB" \
  as_service cpdata 'sqlite3 /d/control-plane.db "insert into accounts values (4)"'
check "Dienstnutzer liest edge-ca-key.pem (0600, Eigentuemer bleibt 65532)" \
  test "$(as_service shared 'cat /d/edge-ca-key.pem; stat -c " %a %u" /d/edge-ca-key.pem')" = "CA-KEY-FIXTURE 600 $CADS_SERVICE_UID"
check "Dienstnutzer liest und schreibt die wiederhergestellte tunnel-history.sqlite" \
  as_service shared 'set -e; [ "$(sqlite3 /d/tunnel-history.sqlite "select count(*)>=50 from h")" = 1 ]; sqlite3 /d/tunnel-history.sqlite "insert into h values (2)"'

# ---------- 6. negative control: the OLD restore step really is broken --------------------
mkvol old
as_root -v "$P-old":/d -v "$T/stage":/in "$BACKUP_HELPER_IMAGE" -c 'rm -f /d/control-plane.db*; cp /in/control-plane.db /d/control-plane.db' >/dev/null
check "Gegenprobe: der alte Schritt (cp als root) laesst den Dienstnutzer scheitern" \
  bash -c "! docker run --rm --network none --user $CADS_SERVICE_UID:$CADS_SERVICE_GID --entrypoint sh -v '$P-old':/d '$BACKUP_HELPER_IMAGE' -c 'sqlite3 /d/control-plane.db \"select 1\"' >/dev/null 2>&1"

# ---------- 7. certificate keys: group 65532 survives a restore as the normal user -------
mkdir -p "$T/certs/ct-certs/portal"
as_root -v "$T/certs":/c "$BACKUP_HELPER_IMAGE" -c "printf KEY > /c/ct-certs/portal/privkey.pem; printf CERT > /c/ct-certs/portal/fullchain.pem; chown -R $(id -u):$CADS_SERVICE_GID /c/ct-certs; chmod 640 /c/ct-certs/portal/privkey.pem; chmod 755 /c/ct-certs /c/ct-certs/portal"
tar czf "$T/certs.tar.gz" -C "$T/certs" ct-certs
mkdir -p "$T/restored"; tar xzf "$T/certs.tar.gz" -C "$T/restored"
cert_read() { docker run --rm --network none --user "$CADS_SERVICE_UID:$CADS_SERVICE_GID" -v "$T/restored/ct-certs":/c:ro --entrypoint sh "$BACKUP_HELPER_IMAGE" -c 'cat /c/portal/privkey.pem'; }
if [ "$(id -u)" != 0 ]; then
  cert_unreadable() { ! cert_read >/dev/null 2>&1; }
  check "Gegenprobe: tar als normaler Nutzer verliert die Gruppe -- der Dienst liest den Schluessel nicht" cert_unreadable
fi
check "restore_cert_perms" restore_cert_perms "$T/restored/ct-certs"
check "Dienstnutzer liest privkey.pem nach restore_cert_perms" test "$(cert_read 2>&1)" = "KEY"

# ---------- 8. optional: the real control plane on the restored volume ----------------
if [ -n "${CT_ROUNDTRIP_IMAGE:-}" ]; then
  cp_run() { # cp_run <volume> <name>
    CTRS+=("$2")
    docker run -d --name "$2" --network none --user "$CADS_SERVICE_UID:$CADS_SERVICE_GID" -v "$1":/data \
      -e CT_CONTROL_PLANE_LISTEN=127.0.0.1:8090 -e CT_CONTROL_PLANE_DB=/data/control-plane.db \
      -e CT_ADMIN_SUPER_EMAIL=roundtrip@example.test -e CT_CP_EDGE_ADMIN_TOKEN="$ADM" "$CT_ROUNDTRIP_IMAGE" ct-control-plane >/dev/null
    local i; for i in $(seq 30); do
      [ "$(docker exec "$2" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/readyz 2>/dev/null)" = 200 ] && return 0; sleep 1
    done; return 1
  }
  cpcurl() { local n="$1"; shift; docker exec "$n" curl -s -w ' %{http_code}' "$@"; }
  ADM=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')   # test value, generated per run
  PUB=$(printf '11%.0s' $(seq 32))
  mkvol rcp
  # A marker file keeps Docker from "copying up" the image's (root-owned, pre-fix) /data over
  # the volume root on first mount; images built from the fixed Dockerfile need no marker.
  as_root -v "$P-rcp":/d "$BACKUP_HELPER_IMAGE" -c "touch /d/.init; chown -R $CADS_SERVICE_UID:$CADS_SERVICE_GID /d" >/dev/null
  check "echte Control-Plane startet auf frischem Volume" cp_run "$P-rcp" "$P-cp1"
  TOK=$(cpcurl "$P-cp1" -X POST -H "x-ct-admin-token: $ADM" -H 'content-type: application/json' -d '{"tenant":"roundtrip"}' http://127.0.0.1:8090/enroll/issue | sed 's/ [0-9]*$//' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])' 2>/dev/null)
  check "Join-Token vor dem Backup ausgestellt" test "${#TOK}" = 64
  docker stop "$P-cp1" >/dev/null; mkdir -p "$T/rstage"
  backup_cp_db "$P-rcp" "$T/rstage"
  docker rm -f "$P-cp1" >/dev/null; docker volume rm -f "$P-rcp" >/dev/null; docker volume create "$P-rcp" >/dev/null
  restore_cp_db "$P-rcp" "$T/rstage"
  check "echte Control-Plane startet auf dem wiederhergestellten Volume (readyz 200)" cp_run "$P-rcp" "$P-cp2"
  # redeem needs a possession proof: an Ed25519 signature over the raw join token. 200 means the
  # row written BEFORE the backup survived (an unknown token would not redeem).
  if command -v openssl >/dev/null && command -v xxd >/dev/null; then
    openssl genpkey -algorithm ed25519 -out "$T/k.pem" 2>/dev/null
    PUB=$(openssl pkey -in "$T/k.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | xxd -p -c 64)
    printf '%s' "$TOK" | xxd -r -p > "$T/tok.bin"
    PROOF=$(openssl pkeyutl -sign -rawin -inkey "$T/k.pem" -in "$T/tok.bin" 2>/dev/null | xxd -p -c 128)
    redeem_code() { cpcurl "$P-cp2" -X POST -H 'content-type: application/json' -d "{\"token\":\"$TOK\",\"agent\":\"a1\",\"pubkey\":\"$PUB\",\"proof\":\"$PROOF\"}" http://127.0.0.1:8090/enroll/redeem | sed 's/.* //'; }
    check "wiederhergestellte Control-Plane loest den VOR dem Backup ausgestellten Join-Token ein (200)" test "$(redeem_code)" = 200
    check "Gegenprobe: derselbe Token ist danach verbraucht (409)" test "$(redeem_code)" = 409
  else
    echo "info - openssl/xxd fehlen: Join-Token-Einloesung uebersprungen"
  fi
  check "wiederhergestellte Control-Plane schreibt (neuer Join-Token)" \
    test "$(cpcurl "$P-cp2" -X POST -H "x-ct-admin-token: $ADM" -H 'content-type: application/json' -d '{"tenant":"after"}' http://127.0.0.1:8090/enroll/issue | sed 's/.* //')" = 200
else
  echo "info - CT_ROUNDTRIP_IMAGE nicht gesetzt: echte Control-Plane nicht gestartet (Dienstnutzer-Pruefung oben deckt Eigentuemer/Modus ab)"
fi

if [ "$FAILS" -ne 0 ]; then echo "$FAILS Test(s) fehlgeschlagen"; exit 1; fi
echo "alle Tests gruen"
