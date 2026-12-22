#!/usr/bin/env bash
# Bring `trustEmail` of the identity providers on an ALREADY-RUNNING Keycloak realm
# in line with the committed realm file (#857).
#
# Why this exists: docker/deploy/keycloak/ct-demo-realm.json is only imported at the
# first boot of a realm (IGNORE_EXISTING). #669/#762 turned `trustEmail` off for
# google/github/gitlab in the file, but a realm that was imported earlier keeps its old
# value -- same situation as apply-realm-cli-client.sh / apply-realm-theme.sh.
#
# The decision (#857), also the committed state:
#   google, github, gitlab  trustEmail=false -- Keycloak runs its own VERIFY_EMAIL step.
#   haw-gitlab              trustEmail=true  -- a self-hosted institutional GitLab whose
#                           verified e-mails we trust (see docs/deploy/keycloak-sso.md).
# The desired values are READ from the realm file, so file and live realm cannot drift
# through this script. Only `trustEmail` is changed; nothing else on the IdP is touched.
#
#   ./scripts/apply-realm-trustemail.sh --dry-run   # show what would change, change nothing
#   ./scripts/apply-realm-trustemail.sh             # apply
#
# Idempotent: an IdP that already has the wanted value is left alone (no PUT); an alias
# that does not exist on the realm is reported and skipped. Secrets are never printed:
# the GET returns the client secret masked, and Keycloak keeps the stored secret when the
# masked value is PUT back. Precondition for the operator: outgoing verification mail
# (realm SMTP) works end to end -- with trustEmail=false every new social user must
# confirm by mail.
#
# Reads KEYCLOAK_PUBLIC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD from docker/deploy/.env
# (or the environment). REALM, REALM_FILE, ENV_FILE can be overridden.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT/docker/deploy/.env}"
REALM_FILE="${REALM_FILE:-$ROOT/docker/deploy/keycloak/ct-demo-realm.json}"
REALM="${REALM:-ct-demo}"
DRY=0
case "${1:-}" in --dry-run) DRY=1 ;; "") ;; *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;; esac

log()  { printf '==> %s\n' "$*"; }
ok()   { printf '  ok  %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null || die "jq is required"
command -v curl >/dev/null || die "curl is required"
[ -f "$REALM_FILE" ] || die "$REALM_FILE not found"
env_get() { [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true; }
KEYCLOAK_PUBLIC_URL="${KEYCLOAK_PUBLIC_URL:-$(env_get KEYCLOAK_PUBLIC_URL)}"
KC_ADMIN_USER="${KC_ADMIN_USER:-$(env_get KC_ADMIN_USER)}"
KC_ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-$(env_get KC_ADMIN_PASSWORD)}"
: "${KEYCLOAK_PUBLIC_URL:?set KEYCLOAK_PUBLIC_URL}"
: "${KC_ADMIN_USER:?set KC_ADMIN_USER}"
: "${KC_ADMIN_PASSWORD:?set KC_ADMIN_PASSWORD}"

# alias<space>true|false for every IdP in the committed file; a missing/non-boolean value is an error.
WANT="$(jq -r '.identityProviders[] | "\(.alias) \(.trustEmail)"' "$REALM_FILE")" || die "cannot read identityProviders from $REALM_FILE"
[ -n "$WANT" ] || die "no identityProviders in $REALM_FILE"
printf '%s\n' "$WANT" | grep -Eqv '^[^ ]+ (true|false)$' && die "trustEmail missing or not boolean for an IdP in $REALM_FILE"

log "Authenticating to Keycloak admin ($KEYCLOAK_PUBLIC_URL)"
TOKEN="$(curl -fsS -X POST "$KEYCLOAK_PUBLIC_URL/realms/master/protocol/openid-connect/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "username=$KC_ADMIN_USER" --data-urlencode "password=$KC_ADMIN_PASSWORD" \
  --data-urlencode 'grant_type=password' --data-urlencode 'client_id=admin-cli' \
  | jq -r '.access_token // empty')"
[ -n "$TOKEN" ] || die "could not obtain an admin token"

BASE="$KEYCLOAK_PUBLIC_URL/admin/realms/$REALM/identity-provider/instances"
BODY="$(mktemp)"; trap 'rm -f "$BODY"' EXIT
CHANGED=0
while read -r ALIAS WANTED; do
  CODE="$(curl -sS -o "$BODY" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE/$ALIAS")" || die "GET $ALIAS failed"
  if [ "$CODE" = "404" ]; then ok "$ALIAS: not on realm '$REALM' -- skipped"; continue; fi
  [ "$CODE" = "200" ] || die "GET $ALIAS returned HTTP $CODE"
  CURRENT="$(jq -r '.trustEmail // false' "$BODY")"
  if [ "$CURRENT" = "$WANTED" ]; then ok "$ALIAS: trustEmail=$CURRENT already as committed"; continue; fi
  if [ "$DRY" = 1 ]; then log "$ALIAS: trustEmail $CURRENT -> $WANTED (dry run, not applied)"; CHANGED=$((CHANGED+1)); continue; fi
  log "$ALIAS: trustEmail $CURRENT -> $WANTED"
  jq --argjson v "$WANTED" '.trustEmail = $v' "$BODY" > "$BODY.new"
  CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" \
    -H 'content-type: application/json' --data-binary "@$BODY.new" "$BASE/$ALIAS")"; rm -f "$BODY.new"
  [ "$CODE" = "204" ] || die "PUT $ALIAS returned HTTP $CODE"
  READBACK="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$BASE/$ALIAS" | jq -r '.trustEmail // false')"
  [ "$READBACK" = "$WANTED" ] || die "$ALIAS: reads back trustEmail=$READBACK, expected $WANTED"
  CHANGED=$((CHANGED+1)); ok "$ALIAS: confirmed trustEmail=$WANTED"
done <<< "$WANT"
if [ "$DRY" = 1 ]; then log "dry run: $CHANGED IdP(s) would change"; else log "done: $CHANGED IdP(s) changed"; fi
