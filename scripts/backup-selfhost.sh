#!/usr/bin/env bash
# Nightly encrypted snapshot of the self-host deployment's STATE.
#
# What this exists for: the compose files, themes and sources are in git, but the
# state that makes this deployment *this* deployment is not -- Keycloak's user
# database, the control-plane's tunnels/grants, the edge CA (whose stability
# gated pinned clients, #496), the BYO certificates, and .env's secrets. Losing
# those means every account, tunnel and pinned anchor is gone even though every
# line of code survived.
#
# Everything here is encrypted BEFORE it leaves the host: the snapshot contains
# password hashes, client secrets, an SMTP password and CA key material, and a
# private GitHub repository is access-controlled, not encrypted. The passphrase
# lives only in $PASSFILE (0600) and in whatever the operator keeps it in -- it
# is deliberately NOT in the backup repository, because a backup that carries
# its own key protects against disk failure and nothing else.
#
# Usage:
#   backup-selfhost.sh            # snapshot + push
#   backup-selfhost.sh --no-push  # snapshot only, leave it in $WORK
set -euo pipefail

# #598: everything staged below (pg_dump, deploy.env, control-plane.db, cert
# material) is cleartext until the gpg step near the end of this script. Without
# this, mkdir/redirect inherit the host's ambient umask -- on this host that's
# 0002, which yields a world-readable stage directory (775/664) for the whole
# multi-step run. backup-verify.sh already gets this right for its own (mktemp-based)
# work dir; this makes the fixed-path $STAGE match it.
umask 077

# Nothing here names an operator: the backup repository has no default (required unless
# --no-push); the other paths follow the invoking user's home and this checkout.
PASSFILE="${CADS_BACKUP_PASSFILE:-${XDG_CONFIG_HOME:-$HOME/.config}/cads-backup/passphrase}"
SRC="${CADS_TUNNEL_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=./lib-operator-values.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-operator-values.sh"
# CADS_BACKUP_REPO: the environment, else docker/deploy/.env of this checkout -- one place, no crontab edit.
REPO_SSH="$(operator_value CADS_BACKUP_REPO "$SRC/docker/deploy/.env")"
CERT_DIRS="${CADS_CERT_DIRS:-$HOME/ct-certs}"
WORK="${CADS_BACKUP_WORK:-/var/tmp/cads-backup}"
KEEP="${CADS_BACKUP_KEEP:-7}"          # snapshots retained in the repo
PUSH=1
[ "${1:-}" = "--no-push" ] && PUSH=0

# shellcheck source=./lib-backup-image.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-image.sh"
# shellcheck source=./lib-backup-ops.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-ops.sh"
# shellcheck source=./lib-backup.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup.sh"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "FEHLER: $*"; exit 1; }

[ "$PUSH" -eq 0 ] || [ -n "$REPO_SSH" ] || die "CADS_BACKUP_REPO ist nicht gesetzt (Umgebung oder $SRC/docker/deploy/.env; Adresse des Backup-Repositories, es gibt keine Vorgabe)"
[ -r "$PASSFILE" ] || die "keine Passphrase unter $PASSFILE"
command -v gpg >/dev/null || die "gpg fehlt"

STAMP="$(date -u +%Y-%m-%dT%H%M%SZ)"
STAGE="$WORK/stage-$STAMP"
TAR="$WORK/$STAMP.tar.gz"
# $WORK holds plaintext secrets until encryption. A directory another local user
# created in advance (e.g. under /var/tmp) must not be used.
mkdir -p "$WORK"
[ -O "$WORK" ] || die "$WORK gehört nicht $(id -un) -- abgebrochen"
chmod 700 "$WORK"
# Plaintext never outlives the run, also when a step fails.
cleanup() { [ -f "$TAR" ] && { shred -u "$TAR" 2>/dev/null || rm -f "$TAR"; }; rm -rf "$STAGE"; }
trap cleanup EXIT
rm -rf "$STAGE"; mkdir -p "$STAGE/volumes"; chmod 700 "$STAGE"

# --- Keycloak: logical dump, not a file copy. Copying a live Postgres data
# directory yields a torn image; pg_dump is consistent by construction.
# Only a deployment that runs Keycloak has one: the base profile is backed up without it, and
# MANIFEST.json says which profile this snapshot is (backup-verify.sh and restore follow it).
KC_PRESENT=0
docker inspect ct-selfhost-keycloak-postgres-1 >/dev/null 2>&1 && KC_PRESENT=1
KEYCLOAK=$(backup_keycloak_profile "$KC_PRESENT" "$SRC/docker/deploy/.env") \
  || die "Keycloak ist in $SRC/docker/deploy/.env eingerichtet, aber ct-selfhost-keycloak-postgres-1 fehlt -- ein Snapshot ohne die Konten waere unbrauchbar"
if [ "$KEYCLOAK" = "1" ]; then
  log "Keycloak-Datenbank sichern"
  docker exec ct-selfhost-keycloak-postgres-1 pg_dump -U keycloak -d keycloak --format=custom \
    > "$STAGE/keycloak.pgdump" || die "pg_dump fehlgeschlagen"
else
  log "kein Keycloak in diesem Profil -- Keycloak-Dump entfaellt"
fi

# --- Control-plane: SQLite with WAL. `.backup` takes a consistent snapshot of a
# database that is being written to; copying the .db file alone would miss the WAL.
log "Control-Plane-Datenbank sichern"
backup_cp_db ct-selfhost_cpdata "$STAGE" || die "sqlite-Backup fehlgeschlagen"

# --- Volumes that hold identity/state. Deliberately enumerated rather than
# globbed: a new volume should be a conscious addition here, not silently
# included (or silently missed) depending on what happens to exist.
# ct-selfhost_shared traegt die Edge-CA (edge-ca-key.pem): ohne sie ist jeder
# angepinnte Client nach einem Restore ungueltig (#496). Sie ist Pflichtmitglied
# (lib-backup.sh); ihr Fehlen darf den Lauf nicht gruen lassen.
REQUIRED_VOLUMES=" ct-selfhost_shared "
for v in ct-selfhost_shared ct-selfhost_keycloak_data \
         help-site_help_agent_state cads-a2a-demo_a2a_demo_agent_state \
         cads-auction-demo_auction_demo_agent_state; do
  if docker volume inspect "$v" >/dev/null 2>&1; then
    log "Volume $v"
    # `tmp/` ausschliessen: Keycloak legt dort seinen gzip-Cache fuer
    # Theme-Ressourcen ab (data/tmp/kc-gzip-cache) -- regenerierbar, aber er
    # war groesser als alle echten Daten dieses Volumes zusammen. Am 16.08.
    # halbierte sich die Snapshot-Groesse, nachdem der Cache geleert wurde:
    # eine Schwankung, die wie ein Backup-Fehler aussieht und keiner war.
    # SQLite-Dateien in den Volumes (tunnel-history, conn-audit) werden per
    # `.backup` konsistent gesichert, nicht roh kopiert (backup_volume).
    backup_volume "$v" "$STAGE/volumes" || die "tar für $v fehlgeschlagen"
  elif [[ "$REQUIRED_VOLUMES" == *" $v "* ]]; then
    die "Pflicht-Volume $v fehlt -- ohne die Edge-CA waere der Snapshot unbrauchbar"
  else
    log "Volume $v fehlt — übersprungen"
  fi
done

# --- Secrets and certificates that live on the host filesystem. Both are core,
# always-present artifacts of a running deployment (the stack cannot be up
# without a readable .env; a BYO-cert container cannot be up without
# $CERT_DIRS) -- unlike the enumerated OPTIONAL volumes loop above (whose
# absence is legitimately possible and is logged, not fatal), a missing one
# here means something is actually wrong on this host. A bare
# `[ -f X ] && cp ...` does NOT trip `set -e` when the guard itself is false
# (verified: `bash -c 'set -e; [ -f /nonexistent ] && echo x; echo reached'`
# prints "reached") -- so this used to silently ship (and, within $KEEP
# nights, force-push over the last known-good copy of) a snapshot missing
# the one thing a restore actually needs. Guard failures are now fatal.
[ -f "$SRC/docker/deploy/.env" ] || die ".env fehlt unter $SRC/docker/deploy/.env -- Snapshot ohne Deploy-Secrets waere nutzlos"
cp "$SRC/docker/deploy/.env" "$STAGE/deploy.env"
[ -d "$CERT_DIRS" ] || die "Zertifikatsverzeichnis $CERT_DIRS fehlt -- Snapshot ohne BYO-Zertifikate waere unvollstaendig"
tar czf "$STAGE/certs.tar.gz" -C "$(dirname "$CERT_DIRS")" "$(basename "$CERT_DIRS")"

# --- Manifest: what a restore needs to reproduce THIS deployment, including the
# source commits. Restoring state onto a different code revision is the failure
# mode this pins down.
{
  echo "{"
  echo "  \"taken_at\": \"$STAMP\","
  echo "  \"keycloak\": $([ "$KEYCLOAK" = "1" ] && echo true || echo false),"
  echo "  \"host\": \"$(hostname)\","
  echo "  \"cads_tunnel_commit\": \"$(git -C "$SRC" rev-parse HEAD 2>/dev/null || echo unknown)\","
  echo "  \"ct_agent_release\": \"$(cat "$SRC/CT_AGENT_RELEASE" 2>/dev/null || echo unknown)\","
  echo "  \"images\": ["
  docker ps --format '{{.Names}}|{{.Image}}' | sed 's/^/    "/; s/$/",/' | sed '$ s/,$//'
  echo "  ]"
  echo "}"
} > "$STAGE/MANIFEST.json"

# --- One archive, one encryption step.
log "verschlüsseln"
tar czf "$TAR" -C "$STAGE" .
gpg --batch --yes --symmetric --cipher-algo AES256 --passphrase-file "$PASSFILE" \
    --output "$TAR.gpg" "$TAR" || die "gpg fehlgeschlagen"
SIZE=$(du -h "$TAR.gpg" | awk '{print $1}')
shred -u "$TAR" 2>/dev/null || rm -f "$TAR"
rm -rf "$STAGE"
log "Snapshot fertig: $TAR.gpg ($SIZE)"

[ "$PUSH" -eq 1 ] || { log "--no-push: Ende"; exit 0; }

# --- Publish: Logik (inkl. Schutz vor dem Ueberschreiben, #911/#947) in
# lib-backup-publish.sh, damit sie getestet werden kann.
# shellcheck source=./lib-backup-publish.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-publish.sh"
CLONE="$WORK/repo"
backup_publish "$REPO_SSH" "$CLONE" "$TAR.gpg" "$STAMP" "$KEEP"
cd /; rm -rf "$CLONE"
find "$WORK" -maxdepth 1 -name '*.tar.gz.gpg' -mtime +2 -delete 2>/dev/null || true
log "fertig"
