#!/usr/bin/env bash
# Legt den Keycloak-Client `tracker-gate` (confidential, Authorization-Code + PKCE) fuer die
# Anmelde-Schranke von https://tracker.bunsenbrenner.org auf dem LAUFENDEN Realm an
# (Admin-REST-API; gleiches Muster wie apply-realm-cli-client.sh -- die Realm-JSON wird nur
# beim ersten Boot importiert). Beruehrt NUR diesen einen Client; bestehende Clients und der
# Identity Provider haw-gitlab werden nicht veraendert.
#
#   examples/tracker/gate-setup.sh        # liest examples/tracker/auth.env (0600, gitignoriert)
#
# Liest KEYCLOAK_PUBLIC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD aus docker/deploy/.env und das
# Client-Secret (OAUTH2_PROXY_CLIENT_SECRET) aus examples/tracker/auth.env. Gibt keine Secrets aus.
# Idempotent: existiert der Client, wird er per PUT auf denselben Stand gebracht.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT/docker/deploy/.env}"   # Worktrees ohne eigene .env: ENV_FILE=<Pfad> setzen
AUTH_ENV="${AUTH_ENV:-$ROOT/examples/tracker/auth.env}"
REALM="${REALM:-ct-demo}"
CLIENT_ID="tracker-gate"
HOST="${TRACKER_HOST:-tracker.bunsenbrenner.org}"
die() { printf "error: %s\n" "$*" >&2; exit 1; }
ok()  { printf "  ok: %s\n" "$*"; }
env_get() { grep -E "^$2=" "$1" | tail -1 | cut -d= -f2-; }
[ -f "$ENV_FILE" ] || die "$ENV_FILE fehlt"
[ -f "$AUTH_ENV" ] || die "$AUTH_ENV fehlt"
KEYCLOAK_PUBLIC_URL="$(env_get "$ENV_FILE" KEYCLOAK_PUBLIC_URL)"
KC_ADMIN_USER="$(env_get "$ENV_FILE" KC_ADMIN_USER)"
KC_ADMIN_PASSWORD="$(env_get "$ENV_FILE" KC_ADMIN_PASSWORD)"
SECRET="$(env_get "$AUTH_ENV" OAUTH2_PROXY_CLIENT_SECRET)"
: "${KEYCLOAK_PUBLIC_URL:?}" "${KC_ADMIN_USER:?}" "${KC_ADMIN_PASSWORD:?}" "${SECRET:?}"
command -v jq >/dev/null || die "jq fehlt"

TOKEN="$(curl -fsS -X POST "$KEYCLOAK_PUBLIC_URL/realms/master/protocol/openid-connect/token" \
  --data-urlencode "username=$KC_ADMIN_USER" --data-urlencode "password=$KC_ADMIN_PASSWORD" \
  --data-urlencode grant_type=password --data-urlencode client_id=admin-cli | jq -r '.access_token // empty')"
[ -n "$TOKEN" ] || die "kein Admin-Token"
ok "Admin-Token erhalten"

REP="$(jq -n --arg cid "$CLIENT_ID" --arg host "$HOST" --arg secret "$SECRET" '{
  clientId: $cid,
  name: "Tracker-Demo Anmelde-Schranke (HAW)",
  description: "oauth2-proxy vor tracker.bunsenbrenner.org; nur HAW-Angehoerige (Login ueber haw-gitlab, E-Mail-Domain wird im Proxy geprueft)",
  protocol: "openid-connect", enabled: true,
  publicClient: false, secret: $secret,
  standardFlowEnabled: true, implicitFlowEnabled: false,
  directAccessGrantsEnabled: false, serviceAccountsEnabled: false,
  fullScopeAllowed: false,
  redirectUris: ["https://\($host)/oauth2/callback"],
  webOrigins: [],
  attributes: {
    "pkce.code.challenge.method": "S256",
    "post.logout.redirect.uris": "https://\($host)/signed-out"
  },
  defaultClientScopes: ["email", "profile"]
}')"

UUID="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$KEYCLOAK_PUBLIC_URL/admin/realms/$REALM/clients?clientId=$CLIENT_ID" | jq -r '.[0].id // empty')"
if [ -n "$UUID" ]; then
  curl -fsS -X PUT "$KEYCLOAK_PUBLIC_URL/admin/realms/$REALM/clients/$UUID" -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$REP" >/dev/null
  ok "Client $CLIENT_ID aktualisiert"
else
  curl -fsS -X POST "$KEYCLOAK_PUBLIC_URL/admin/realms/$REALM/clients" -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$REP" >/dev/null
  ok "Client $CLIENT_ID angelegt"
fi
curl -fsS -H "Authorization: Bearer $TOKEN" "$KEYCLOAK_PUBLIC_URL/admin/realms/$REALM/clients?clientId=$CLIENT_ID" \
  | jq '.[0] | {clientId, enabled, publicClient, standardFlowEnabled, redirectUris, pkce: .attributes["pkce.code.challenge.method"], postLogout: .attributes["post.logout.redirect.uris"]}'
