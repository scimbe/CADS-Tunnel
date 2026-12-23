#!/usr/bin/env bash
# Create (or bring back in line) the control plane's OWN Keycloak client on an ALREADY-RUNNING
# realm, with least privilege, and write its credentials to docker/deploy/.env.
#
# Why this exists: the control plane used to reach the Keycloak Admin API as the master-realm
# `admin` user (password grant). With brute-force protection on that realm, wrong guesses by a
# stranger at the `admin` login lock the account -- and with it the portal's own automation
# (provisioning, service-account clients, the startup checks). A confidential client with a
# service account has no such login to guess at, and holds only the realm-management roles the
# code in crates/control-plane/src/keycloak_admin.rs actually calls (REQUIRED_REALM_ROLES there;
# the roles below must stay equal to that list -- a unit test compares them).
#
#   ./scripts/apply-realm-service-account.sh --dry-run   # show what would change, change nothing
#   ./scripts/apply-realm-service-account.sh             # create/repair, write .env
#   ./scripts/apply-realm-service-account.sh --rotate    # also issue a NEW secret (old one stops working)
#
# What it makes sure of (idempotent -- a second run changes nothing):
#   * client CLIENT_ID (default ct-cp-admin) in REALM: confidential, client-secret auth, service
#     account on, NO browser login (standard/implicit/direct-grant off);
#   * its service account holds exactly the roles in ROLES from the `realm-management` client and
#     nothing else of that client (extra roles are taken away);
#   * KEYCLOAK_ADMIN_CLIENT_ID / KEYCLOAK_ADMIN_CLIENT_SECRET in ENV_FILE match the client. The
#     secret is read from Keycloak and written straight into the file (mode kept); it is never
#     printed, never put on a command line, and an existing secret is kept unless --rotate.
# The control plane then uses the client_credentials grant and falls back to KC_ADMIN_USER /
# KC_ADMIN_PASSWORD only while these two are not set. After the first successful run the admin
# password can be taken out of the control plane's environment (it stays needed for this script,
# the theme/trustEmail scripts and Keycloak's own bootstrap).
#
# Reads KEYCLOAK_PUBLIC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD from docker/deploy/.env (or the
# environment). REALM, CLIENT_ID, ENV_FILE can be overridden.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT/docker/deploy/.env}"
REALM="${REALM:-ct-demo}"
CLIENT_ID="${CLIENT_ID:-ct-cp-admin}"
# Keep equal to REQUIRED_REALM_ROLES in crates/control-plane/src/keycloak_admin.rs.
ROLES="manage-users manage-clients view-realm view-identity-providers"
DRY=0; ROTATE=0
for a in "$@"; do
  case "$a" in --dry-run) DRY=1 ;; --rotate) ROTATE=1 ;; *) echo "usage: $0 [--dry-run] [--rotate]" >&2; exit 2 ;; esac
done

log()  { printf '==> %s\n' "$*"; }
ok()   { printf '  ok  %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null || die "jq is required"
command -v curl >/dev/null || die "curl is required"
env_get() { [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true; }
KEYCLOAK_PUBLIC_URL="${KEYCLOAK_PUBLIC_URL:-$(env_get KEYCLOAK_PUBLIC_URL)}"
KC_ADMIN_USER="${KC_ADMIN_USER:-$(env_get KC_ADMIN_USER)}"
KC_ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-$(env_get KC_ADMIN_PASSWORD)}"
: "${KEYCLOAK_PUBLIC_URL:?set KEYCLOAK_PUBLIC_URL}"
: "${KC_ADMIN_USER:?set KC_ADMIN_USER}"
: "${KC_ADMIN_PASSWORD:?set KC_ADMIN_PASSWORD}"
[ "$DRY" = 1 ] || [ -f "$ENV_FILE" ] || die "$ENV_FILE not found (the client's credentials are written there)"
KC="${KEYCLOAK_PUBLIC_URL%/}"

TMP="$(mktemp -d)"; chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT

log "Authenticating to Keycloak admin ($KC)"
# Password and token go to curl through files (0600 directory), never on a command line others could read.
printf '%s' "$KC_ADMIN_PASSWORD" > "$TMP/pw"
TOKEN="$(curl -fsS -X POST "$KC/realms/master/protocol/openid-connect/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "username=$KC_ADMIN_USER" --data-urlencode "password@$TMP/pw" \
  --data-urlencode 'grant_type=password' --data-urlencode 'client_id=admin-cli' \
  | jq -r '.access_token // empty')"
[ -n "$TOKEN" ] || die "could not obtain an admin token -- check KC_ADMIN_USER/KC_ADMIN_PASSWORD"
rm -f "$TMP/pw"
printf 'Authorization: Bearer %s' "$TOKEN" > "$TMP/auth"
API="$KC/admin/realms/$REALM"

# kc METHOD PATH [json-file] -> body on stdout, dies on anything but 2xx.
kc() {
  local method="$1" path="$2" data="${3:-}" code
  local args=(-sS -o "$TMP/body" -w '%{http_code}' -X "$method" -H "@$TMP/auth")
  [ -z "$data" ] || args+=(-H 'content-type: application/json' --data-binary "@$data")
  code="$(curl "${args[@]}" "$API$path")" || die "$method $path failed"
  case "$code" in 2??) cat "$TMP/body" ;; *) die "$method $path returned HTTP $code" ;; esac
}

# --- the client -------------------------------------------------------------------------------
DESIRED="$(jq -n --arg id "$CLIENT_ID" '{
  clientId: $id, name: "CADS-Tunnel control plane (admin API)", protocol: "openid-connect",
  enabled: true, publicClient: false, clientAuthenticatorType: "client-secret",
  standardFlowEnabled: false, implicitFlowEnabled: false, directAccessGrantsEnabled: false,
  serviceAccountsEnabled: true, authorizationServicesEnabled: false }')"
ENC_ID="$(jq -rn --arg v "$CLIENT_ID" '$v|@uri')"
CID="$(kc GET "/clients?clientId=$ENC_ID" | jq -r '.[0].id // empty')"
CHANGED=0
if [ -z "$CID" ]; then
  CHANGED=1
  if [ "$DRY" = 1 ]; then
    log "client $CLIENT_ID: would be created (dry run)"
  else
    log "client $CLIENT_ID: creating"
    printf '%s' "$DESIRED" > "$TMP/desired.json"
    kc POST /clients "$TMP/desired.json" >/dev/null
    CID="$(kc GET "/clients?clientId=$ENC_ID" | jq -r '.[0].id // empty')"
    [ -n "$CID" ] || die "client $CLIENT_ID not found after creating it"
  fi
else
  CURRENT="$(kc GET "/clients/$CID")"
  # Only the keys we own are compared; everything else on the client is left as the operator set it.
  DIFF="$(jq -n --argjson cur "$CURRENT" --argjson want "$DESIRED" \
    '[$want | to_entries[] | select(($cur[.key] // false) != .value and ($cur[.key] != .value)) | .key] | join(",")')"
  if [ "$DIFF" = '""' ]; then
    ok "client $CLIENT_ID: settings already as wanted"
  elif [ "$DRY" = 1 ]; then
    log "client $CLIENT_ID: would change ${DIFF//\"/} (dry run)"; CHANGED=1
  else
    log "client $CLIENT_ID: updating ${DIFF//\"/}"
    printf '%s' "$CURRENT" | jq --argjson want "$DESIRED" '. + $want' > "$TMP/desired.json"
    kc PUT "/clients/$CID" "$TMP/desired.json" >/dev/null; CHANGED=1
  fi
fi

# --- Admin API audience scope --------------------------------------------------------------------
# Keycloak releases with the CVE-2026-19688 fix (found on 26.8.4) answer 401 to an admin API call
# whose token lacks the realm's admin audience. Only clients with the built-in `kc-admin-api` client
# scope get it, so a service account of our own needs that scope as a DEFAULT scope. Older
# releases have no such scope; there nothing is needed (and nothing is changed).
if [ -n "$CID" ]; then
  SCOPE_ID="$(kc GET "/client-scopes" | jq -r '.[] | select(.name == "kc-admin-api") | .id' | head -1)"
  if [ -z "$SCOPE_ID" ]; then
    ok "client scope kc-admin-api: not on this Keycloak (older release, not needed)"
  elif kc GET "/clients/$CID/default-client-scopes" | jq -e 'any(.[]; .name == "kc-admin-api")' >/dev/null; then
    ok "client scope kc-admin-api: already a default scope of $CLIENT_ID"
  elif [ "$DRY" = 1 ]; then
    log "client scope kc-admin-api: would be added as a default scope (dry run)"; CHANGED=1
  else
    log "client scope kc-admin-api: adding as a default scope"
    kc PUT "/clients/$CID/default-client-scopes/$SCOPE_ID" >/dev/null; CHANGED=1
  fi
fi

# --- least privilege: exactly ROLES of realm-management on the service account ------------------
if [ -n "$CID" ]; then
  RM="$(kc GET "/clients?clientId=realm-management" | jq -r '.[0].id // empty')"
  [ -n "$RM" ] || die "client realm-management not found in realm $REALM"
  SA="$(kc GET "/clients/$CID/service-account-user" | jq -r '.id // empty')"
  [ -n "$SA" ] || die "client $CLIENT_ID has no service account user"
  HAVE="$(kc GET "/users/$SA/role-mappings/clients/$RM" | jq -r '.[].name' | sort)"
  WANT="$(printf '%s\n' $ROLES | sort)"
  ADD="$(comm -13 <(printf '%s\n' "$HAVE") <(printf '%s\n' "$WANT") | sed '/^$/d')"
  DEL="$(comm -23 <(printf '%s\n' "$HAVE") <(printf '%s\n' "$WANT") | sed '/^$/d')"
  role_reps() { local out='[]' r; for r in "$@"; do out="$(jq --argjson x "$(kc GET "/clients/$RM/roles/$r")" '. + [$x]' <<<"$out")"; done; printf '%s' "$out"; }
  if [ -z "$ADD" ] && [ -z "$DEL" ]; then
    ok "service account: holds exactly $(printf '%s' "$WANT" | tr '\n' ' ')"
  else
    CHANGED=1
    if [ "$DRY" = 1 ]; then
      [ -z "$ADD" ] || log "service account: would get $(printf '%s' "$ADD" | tr '\n' ' ')(dry run)"
      [ -z "$DEL" ] || log "service account: would lose $(printf '%s' "$DEL" | tr '\n' ' ')(dry run)"
    else
      if [ -n "$ADD" ]; then
        log "service account: granting $(printf '%s' "$ADD" | tr '\n' ' ')"
        # shellcheck disable=SC2046
        role_reps $ADD > "$TMP/roles.json"; kc POST "/users/$SA/role-mappings/clients/$RM" "$TMP/roles.json" >/dev/null
      fi
      if [ -n "$DEL" ]; then
        log "service account: removing $(printf '%s' "$DEL" | tr '\n' ' ')"
        # shellcheck disable=SC2046
        role_reps $DEL > "$TMP/roles.json"; kc DELETE "/users/$SA/role-mappings/clients/$RM" "$TMP/roles.json" >/dev/null
      fi
    fi
  fi
fi

# --- credentials into ENV_FILE (never printed) --------------------------------------------------
# env_set KEY: value taken from the variable SECRET_VALUE, not from a command line.
env_set() {
  local key="$1" tmp; tmp="$(mktemp "$ENV_FILE.XXXXXX")"
  cp -p "$ENV_FILE" "$tmp"
  K="$key" V="$SECRET_VALUE" awk 'BEGIN{k=ENVIRON["K"];v=ENVIRON["V"]}
    index($0,k"=")==1 {if(!d){print k"="v; d=1}; next} {print}
    END{if(!d) print k"="v}' "$ENV_FILE" > "$tmp"
  mv "$tmp" "$ENV_FILE"
}
if [ -n "$CID" ]; then
  if [ "$ROTATE" = 1 ] && [ "$DRY" = 0 ]; then
    log "client $CLIENT_ID: issuing a new secret (the old one stops working)"
    kc POST "/clients/$CID/client-secret" >/dev/null; CHANGED=1
  fi
  SECRET="$(kc GET "/clients/$CID/client-secret" | jq -r '.value // empty')"
  [ -n "$SECRET" ] || die "Keycloak returned no secret for $CLIENT_ID"
  if [ "$(env_get KEYCLOAK_ADMIN_CLIENT_ID)" = "$CLIENT_ID" ] && [ "$(env_get KEYCLOAK_ADMIN_CLIENT_SECRET)" = "$SECRET" ]; then
    ok "$ENV_FILE: KEYCLOAK_ADMIN_CLIENT_ID/_SECRET already match the client"
  elif [ "$DRY" = 1 ]; then
    log "$ENV_FILE: would write KEYCLOAK_ADMIN_CLIENT_ID/_SECRET (dry run)"; CHANGED=1
  else
    SECRET_VALUE="$CLIENT_ID" env_set KEYCLOAK_ADMIN_CLIENT_ID
    SECRET_VALUE="$SECRET" env_set KEYCLOAK_ADMIN_CLIENT_SECRET
    log "$ENV_FILE: wrote KEYCLOAK_ADMIN_CLIENT_ID/_SECRET (restart the control plane to use them)"; CHANGED=1
  fi
  # The proof: the credentials work, and the admin API answers for this realm with them.
  if [ "$DRY" = 0 ]; then
    printf '%s' "$SECRET" > "$TMP/secret"
    T2="$(curl -fsS -X POST "$KC/realms/$REALM/protocol/openid-connect/token" \
      --data-urlencode 'grant_type=client_credentials' --data-urlencode "client_id=$CLIENT_ID" \
      --data-urlencode "client_secret@$TMP/secret" | jq -r '.access_token // empty')" || true
    [ -n "$T2" ] || die "the client's own token request failed"
    printf 'Authorization: Bearer %s' "$T2" > "$TMP/auth2"
    CODE="$(curl -sS -o /dev/null -w '%{http_code}' -H "@$TMP/auth2" "$API/users?max=1")"
    [ "$CODE" = 200 ] || die "admin API with the client's token answered HTTP $CODE"
    ok "client_credentials token works and reads realm $REALM"
  fi
fi
if [ "$DRY" = 1 ]; then log "dry run: $CHANGED part(s) would change"; else log "done: $CHANGED part(s) changed"; fi
