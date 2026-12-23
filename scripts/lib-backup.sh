#!/usr/bin/env bash
# Shared between backup-verify.sh and restore-selfhost.sh: the single source of
# truth for which snapshot members a restore actually needs.
#
# Before this, backup-verify.sh's own mandatory list (keycloak.pgdump,
# control-plane.db, MANIFEST.json) and restore-selfhost.sh's hard requirements
# (those plus deploy.env and certs.tar.gz) had silently drifted apart -- verify
# could declare a snapshot "wiederherstellbar" that restore would then refuse
# outright for a member verify never even looked for. Sourcing this one array
# from both scripts means a new mandatory artefact only ever needs adding here.
CADS_BACKUP_REQUIRED_MEMBERS=(
  control-plane.db
  MANIFEST.json
  deploy.env
  certs.tar.gz
  # Edge-CA (edge-ca-key.pem): ohne sie ist jeder angepinnte Client nach einem Restore ungueltig.
  volumes/ct-selfhost_shared.tar.gz
)

# The Keycloak dump belongs to the snapshot only for a deployment that runs Keycloak (the sso
# profile); the base profile has none and must still be backed up, verified and restored. The
# backup records the profile in MANIFEST.json as "keycloak": true|false.
CADS_BACKUP_KEYCLOAK_MEMBER=keycloak.pgdump

# backup_manifest_keycloak < MANIFEST.json: prints 1 or 0. A manifest without the field (taken
# before profiles existed) or one that cannot be read counts as 1: the dump is then required,
# which can only make verify stricter, never let a snapshot without it pass.
backup_manifest_keycloak() {
  python3 -c '
import json, sys
try:
    v = json.load(sys.stdin).get("keycloak", True)
except Exception:
    v = True
print(0 if v is False else 1)
'
}

# backup_required_members KEYCLOAK(0|1): the members a restore needs, one per line.
backup_required_members() {
  printf '%s\n' "${CADS_BACKUP_REQUIRED_MEMBERS[@]}"
  [ "${1:-1}" = "0" ] || printf '%s\n' "$CADS_BACKUP_KEYCLOAK_MEMBER"
}

# backup_keycloak_profile CONTAINER_PRESENT(0|1) ENV_FILE: does this deployment run Keycloak?
# Prints 1 or 0. Returns 1 (and prints nothing) when the two signs disagree -- Keycloak is
# configured in the .env but its database container is gone -- because a snapshot that
# silently left the accounts out is the one failure this decision must not make.
backup_keycloak_profile() {
  local present="$1" envf="$2" configured=0
  grep -Eq '^(KEYCLOAK_PUBLIC_URL|KC_ADMIN_PASSWORD)=..*' "$envf" 2>/dev/null && configured=1
  if [ "$present" = "1" ]; then echo 1; return 0; fi
  [ "$configured" = "0" ] || return 1
  echo 0
}
