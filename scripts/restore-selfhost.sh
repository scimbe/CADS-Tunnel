#!/usr/bin/env bash
# Rebuild the self-host deployment from sources plus an encrypted snapshot.
#
# Assumes only: Docker, git, gpg, and the backup passphrase. Everything else --
# the sources, the images, the state -- is fetched or rebuilt. Intended for the
# case where the host is gone, not just a bad deploy.
#
# Usage:
#   restore-selfhost.sh                 # newest snapshot
#   restore-selfhost.sh 2026-08-16T173917Z
#   restore-selfhost.sh --list          # what is available
#   restore-selfhost.sh --dry-run       # decrypt + verify, change nothing
#   restore-selfhost.sh --print-compose-files   # read-only: list the compose files it would use
#   restore-selfhost.sh --keep          # leave $WORK/state decrypted on disk
set -euo pipefail

# #598: the decrypted snapshot (Keycloak DB, control-plane grants, deploy.env,
# CA/cert material) lands in $WORK in the clear -- without this, mkdir inherits the
# host's ambient umask (0002 here), leaving it world-readable for the whole restore,
# longer still under --dry-run. Mirrors the backup-side fix.
umask 077

# shellcheck source=./lib-backup.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup.sh"
# shellcheck source=./lib-backup-image.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-image.sh"
# shellcheck source=./lib-backup-ops.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-ops.sh"
# shellcheck source=./lib-compose.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-compose.sh"
# shellcheck source=./lib-operator-values.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-operator-values.sh"

# The backup repository names an operator and has no default. SRC_REPO is the product's own public
# source; the other paths follow the invoking user's home and this checkout.
BACKUP_REPO="${CADS_BACKUP_REPO:-}"
SRC_REPO="${CADS_SRC_REPO:-https://github.com/scimbe/CADS-Tunnel.git}"
PASSFILE="${CADS_BACKUP_PASSFILE:-${XDG_CONFIG_HOME:-$HOME/.config}/cads-backup/passphrase}"
SRC="${CADS_TUNNEL_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CERT_PARENT="${CADS_CERT_PARENT:-$HOME}"
WORK="${CADS_RESTORE_WORK:-/var/tmp/cads-restore}"

log() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "FEHLER: $*"; exit 1; }

WANT=""; DRY=0; KEEP=0; PRINT_FILES=0
for arg in "$@"; do
  case "$arg" in
    --list) WANT=LIST ;;
    --dry-run) DRY=1 ;;
    --keep) KEEP=1 ;;
    --print-compose-files) PRINT_FILES=1 ;;
    *) WANT="$arg" ;;
  esac
done

# Read-only: the compose files a restore would take down / redeploy with, one per line, from the
# .env on this host (frontdoor and sso forced -- the full profile; a restore decides sso from the snapshot). Diff against
#   docker inspect <edge> --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}'
if [ "$PRINT_FILES" -eq 1 ]; then
  compose_files "$SRC/docker/deploy/.env" "$SRC/docker/deploy" 1 1 || exit 1
  printf '%s\n' "${COMPOSE_FILES[@]}"
  exit 0
fi

# #985: the decrypted snapshot ($WORK/state -- Keycloak dump, control-plane DB,
# deploy.env, CA/cert material) must not outlive this run, on success, on
# failure, or under --dry-run, same as backup-selfhost.sh's own staged
# plaintext. Shredded, not just removed; kept only with an explicit --keep.
cleanup() {
  [ "$KEEP" -eq 1 ] && return
  [ -d "${WORK:-}/state" ] || return
  find "$WORK/state" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$WORK/state"
}
trap cleanup EXIT

[ -r "$PASSFILE" ] || die "keine Passphrase unter $PASSFILE — ohne sie ist der Snapshot unbrauchbar"
command -v docker >/dev/null || die "docker fehlt"

[ -n "$BACKUP_REPO" ] || die "CADS_BACKUP_REPO ist nicht gesetzt (nur Umgebung: auf einer leeren Maschine gibt es noch keine .env; Adresse des Backup-Repositories, keine Vorgabe)"
rm -rf "$WORK"; mkdir -p "$WORK"; chmod 700 "$WORK"
log "Sicherungen holen"
git clone -q --depth 1 "$BACKUP_REPO" "$WORK/backups" || die "clone des Backup-Repos fehlgeschlagen"

if [ "$WANT" = "LIST" ]; then
  ls -1 "$WORK/backups/snapshots" | sed 's/\.tar\.gz\.gpg$//' | sort
  exit 0
fi

SNAP=$(ls -1 "$WORK/backups/snapshots"/*.tar.gz.gpg | sort | tail -1)
[ -n "$WANT" ] && SNAP="$WORK/backups/snapshots/$WANT.tar.gz.gpg"
[ -f "$SNAP" ] || die "Snapshot nicht gefunden: ${WANT:-<neuester>}"
log "Snapshot: $(basename "$SNAP")"

mkdir -p "$WORK/state"
gpg --batch --quiet --decrypt --passphrase-file "$PASSFILE" "$SNAP" \
  | tar xz -C "$WORK/state" || die "Entschlüsselung fehlgeschlagen (falsche Passphrase?)"

# The same required-member list backup-verify.sh checks against
# (scripts/lib-backup.sh) -- a snapshot verify declared "wiederherstellbar"
# must never then fail restore partway through on a member verify never
# actually looked for.
# MANIFEST.json names the profile: a snapshot of a deployment without Keycloak carries no dump.
[ -f "$WORK/state/MANIFEST.json" ] || die "MANIFEST.json fehlt im Snapshot ($WORK/state/MANIFEST.json) -- siehe scripts/lib-backup.sh fuer die Pflichtliste"
KEYCLOAK=$(backup_manifest_keycloak < "$WORK/state/MANIFEST.json")
for f in $(backup_required_members "$KEYCLOAK"); do
  [ -f "$WORK/state/$f" ] || die "$f fehlt im Snapshot ($WORK/state/$f) -- siehe scripts/lib-backup.sh fuer die Pflichtliste"
done

COMMIT=$(python3 -c "import json;print(json.load(open('$WORK/state/MANIFEST.json'))['cads_tunnel_commit'])" 2>/dev/null || echo "")
log "Snapshot gehört zu Quell-Commit ${COMMIT:0:12}"

# The deploy below needs the operator's own values; they come from the snapshot's deploy.env or the
# environment. An older snapshot may lack some (they used to have defaults): stop BEFORE anything
# is stopped or overwritten, and name them.
MISS=$(operator_values_missing "$WORK/state/deploy.env" PORTAL_PUBLIC_HOST CT_CP_DNS_EDGE_IP) \
  || die "dem Snapshot fehlen Werte, die einen Betreiber nennen: ${MISS//$'\n'/, } -- als Umgebungsvariable mitgeben (diese Werte haben keine Vorgabe); es wurde nichts veraendert"

if [ "$DRY" -eq 1 ]; then
  log "--dry-run: Inhalt geprüft, nichts verändert"
  ls -la "$WORK/state" | tail -n +2 | awk '{print "  "$NF" ("$5" Bytes)"}'
  exit 0
fi

# --- Sources at the exact revision the state came from. Restoring a database
# onto a newer schema is the failure this pins down; the operator can still
# fast-forward afterwards, deliberately.
if [ -d "$SRC/.git" ]; then
  log "Quellen vorhanden: $SRC"
else
  log "Quellen klonen nach $SRC"
  git clone -q "$SRC_REPO" "$SRC" || die "clone der Quellen fehlgeschlagen"
fi
if [ -n "$COMMIT" ] && [ "$COMMIT" != "unknown" ]; then
  git -C "$SRC" fetch -q origin && git -C "$SRC" checkout -q "$COMMIT" \
    || log "WARNUNG: Commit $COMMIT nicht auscheckbar — es wird der aktuelle Stand benutzt"
fi

# Die Compose-Dateien verlangen CT_TESTBED_TAG (auch fuer `down`); ohne Eintrag in .env
# wird er aus dem ausgecheckten Commit abgeleitet, wie in deploy-selfhost.sh.
if [ -z "${CT_TESTBED_TAG:-}" ] && ! grep -q '^CT_TESTBED_TAG=..*' "$SRC/docker/deploy/.env" 2>/dev/null; then
  export CT_TESTBED_TAG="main-$(git -C "$SRC" rev-parse --short HEAD)"
fi
if [ -z "${CT_RELAY_NODE_TAG:-}" ] && ! grep -q '^CT_RELAY_NODE_TAG=..*' "$SRC/docker/deploy/.env" 2>/dev/null; then
  export CT_RELAY_NODE_TAG="main-$(git -C "$SRC" rev-parse --short HEAD)"
fi

log "Stack stoppen (falls er läuft)"
# The same file set deploy-selfhost.sh would use (#1020). frontdoor and sso are forced because
# the restore redeploys with --frontdoor (and --sso when the snapshot has Keycloak) below; the optional overlays (relay, masque,
# admin) come from the .env of the stack being replaced -- masque-proxy shares the edge's
# network namespace, so a `down` that does not know the overlay leaves it orphaned. Without a
# previous .env there is no such overlay and nothing running to stop.
compose_files "$SRC/docker/deploy/.env" "$SRC/docker/deploy" 1 "$KEYCLOAK" \
  || die "Compose-Dateiliste nicht aufloesbar (siehe oben) -- Abbruch, bevor etwas angefasst wird"
docker compose "${COMPOSE_FILE_ARGS[@]}" \
  --env-file "$SRC/docker/deploy/.env" down 2>/dev/null || true

log "Secrets und Zertifikate zurückspielen"
# #624: a bare `[ -f X ] && action` does not trip `set -e` when the guard itself
# is false, so a snapshot missing deploy.env or certs.tar.gz used to let this
# continue silently -- and here the consequence is worse than on the backup
# side: the restore would go on to call deploy-selfhost.sh below with NO
# deploy.env in place, which can auto-generate a FRESH one with brand-new
# secrets. The restore would then report success (readyz 200) while actually
# being a differently-keyed deployment than the one being restored --
# indistinguishable from a real restore until something downstream (an OIDC
# client secret, a pinned cert) mismatches. Both files are now covered by the
# required-member check right after decryption above, so by the time we get
# here they are guaranteed present.
install -m 600 "$WORK/state/deploy.env" "$SRC/docker/deploy/.env"
tar xzf "$WORK/state/certs.tar.gz" -C "$CERT_PARENT"
# tar als normaler Nutzer setzt die Gruppe der Schluessel nicht zurueck (0640, gid 65532,
# lib-acme.sh #668): ohne diesen Schritt kann der Dienst privkey.pem nicht lesen.
CERT_TOP=$(tar tzf "$WORK/state/certs.tar.gz" | sed -n 1p | cut -d/ -f1)
restore_cert_perms "$CERT_PARENT/$CERT_TOP" || die "Schluessel-Rechte nach dem Restore nicht setzbar"

log "Volumes zurückspielen"
for f in "$WORK/state/volumes"/*.tar.gz; do
  [ -f "$f" ] || continue
  v=$(basename "$f" .tar.gz)
  restore_volume "$v" "$f" || die "Volume $v"
  log "  $v"
done

# --- Databases need their servers running, so bring the stack up first and
# restore into it. Keycloak is stopped again around its own restore: replaying a
# dump under a running Keycloak fights its connection pool and its caches.
log "Stack starten (baut die Images aus den Quellen)"
SSO_FLAG=""; [ "$KEYCLOAK" = "0" ] || SSO_FLAG="--sso"
( cd "$SRC" && ./scripts/deploy-selfhost.sh --frontdoor $SSO_FLAG --skip-cert ) || die "Deploy fehlgeschlagen"

log "Control-Plane-Datenbank zurückspielen"
docker stop ct-selfhost-control-plane-1 >/dev/null
restore_cp_db ct-selfhost_cpdata "$WORK/state" || die "Control-Plane-Datenbank nicht einspielbar"
docker start ct-selfhost-control-plane-1 >/dev/null

if [ "$KEYCLOAK" = "0" ]; then
  log "Profil ohne Keycloak: keine Keycloak-Datenbank zurückzuspielen"
else
  log "Keycloak-Datenbank zurückspielen"
  docker stop ct-selfhost-keycloak-1 >/dev/null
  docker cp "$WORK/state/keycloak.pgdump" ct-selfhost-keycloak-postgres-1:/tmp/kc.pgdump
  docker exec ct-selfhost-keycloak-postgres-1 sh -c \
    'dropdb -U keycloak --if-exists keycloak && createdb -U keycloak keycloak && pg_restore -U keycloak -d keycloak /tmp/kc.pgdump' \
    || die "pg_restore fehlgeschlagen"
  docker exec ct-selfhost-keycloak-postgres-1 rm -f /tmp/kc.pgdump
  docker start ct-selfhost-keycloak-1 >/dev/null
fi

log "warten, bis die Dienste antworten"
for i in $(seq 30); do
  R=$(docker exec ct-selfhost-control-plane-1 sh -c 'curl -s -o /dev/null -w "%{http_code}" http://localhost:8090/readyz' 2>/dev/null || echo 000)
  [ "$R" = "200" ] && break
  sleep 5
done
log "control-plane readyz: ${R:-?}"
# #986: a restore whose control plane can't open the restored database used to
# end here anyway -- "fertig" and exit 0 regardless of $R. That is exactly the
# false all-clear backup-verify.sh/this script's own deploy.env/certs.tar.gz
# guards (#624) exist to avoid. The last-seen code is logged above either way;
# this only decides whether the run is allowed to claim success.
[ "$R" = "200" ] || die "control-plane readyz blieb bei ${R:-?} (kein 200 nach 30 Versuchen) -- KEIN erfolgreicher Restore, Logs prüfen (docker logs ct-selfhost-control-plane-1)"
log "fertig — Hostnamen prüfen und Agenten ggf. neu starten"
