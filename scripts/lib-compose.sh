# CADS-Tunnel — the one place that decides WHICH compose files make up the self-host stack.
# Sourced by scripts/deploy-selfhost.sh and scripts/restore-selfhost.sh (#1020). Before, the
# overlay list was derived in three places that drifted: `compose_`, the security-downgrade
# check (same grep conditions again), and restore's `down`, which knew only base+frontdoor+sso
# and so left relay, masque-proxy and admin containers outside its teardown -- masque-proxy
# runs `network_mode: service:edge`, so a recreated edge orphans it (found live, 2026-08-26).
# A new overlay is now added here and nowhere else.
#
# Not executable on its own -- `source` it. Pure: reads the env file, runs nothing.

# compose_files ENV_FILE DEPLOY_DIR FRONTDOOR SSO
# Fills two global arrays (bash 3.2-safe, no namerefs):
#   COMPOSE_FILES      the compose file paths, base first
#   COMPOSE_FILE_ARGS  the same as `-f <file>` pairs, ready for `docker compose`
#
# base is always in; frontdoor/sso follow the flags (the front door and Keycloak are opt-in);
# every other overlay is keyed on the deployment's own .env, so a deployment that never opted
# into it stays byte-identical to before:
#   relay   (#330)         CT_RELAY_NODE_PEER        -- a redeploy without it silently dropped the
#                                                      relay gate from the recreated edge
#   masque  (ADR-0024 M4)  CT_MASQUE_PROXY_TOKEN
#   admin   (ADR-0025)     ADMIN_UI_PUBLIC_HOST      -- the overlay's own opt-in signal
compose_files() {
  local env_file="$1" dir="$2" frontdoor="$3" sso="$4"
  COMPOSE_FILES=("$dir/compose.selfhost.yml")
  [ "$frontdoor" = "1" ] && COMPOSE_FILES+=("$dir/compose.frontdoor.yml")
  [ "$sso" = "1" ] && COMPOSE_FILES+=("$dir/compose.sso.yml")
  if grep -q '^CT_RELAY_NODE_PEER=..*' "$env_file" 2>/dev/null; then
    COMPOSE_FILES+=("$dir/compose.relay.yml")
  fi
  if grep -q '^CT_MASQUE_PROXY_TOKEN=..*' "$env_file" 2>/dev/null; then
    COMPOSE_FILES+=("$dir/compose.masque.yml")
  fi
  if grep -q '^ADMIN_UI_PUBLIC_HOST=..*' "$env_file" 2>/dev/null; then
    COMPOSE_FILES+=("$dir/compose.admin.yml")
  fi
  COMPOSE_FILE_ARGS=()
  local f
  for f in "${COMPOSE_FILES[@]}"; do COMPOSE_FILE_ARGS+=(-f "$f"); done
  return 0
}

# compose_files_shell_args: the COMPOSE_FILE_ARGS as one shell-quoted string, for a command
# line that is stored and run later (acme.sh's reloadcmd) or printed for the operator.
compose_files_shell_args() {
  local f out=""
  for f in "${COMPOSE_FILES[@]}"; do out="$out-f '$f' "; done
  printf '%s' "${out% }"
}
