#!/usr/bin/env bash
# Print the compose files the self-host stack is made of, one path per line. Read-only.
#   scripts/compose-files.sh [--frontdoor] [--sso] [ENV_FILE [DEPLOY_DIR]]
# Defaults: docker/deploy/.env and docker/deploy of this checkout. Same resolution as
# deploy-selfhost.sh and restore-selfhost.sh (scripts/lib-compose.sh), including the host-local
# overlays of CT_COMPOSE_SITE_OVERLAYS. Compare with the running stack:
#   docker inspect <edge-container> --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}'
# Exit 1 (reason on stderr) when a listed host-local overlay is relative or missing.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTDOOR=0; SSO=0; POS=()
for a in "$@"; do
  case "$a" in --frontdoor) FRONTDOOR=1 ;; --sso) SSO=1 ;; -h|--help) sed -n '2,9p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;; *) POS+=("$a") ;; esac
done
# shellcheck source=lib-compose.sh
. "$ROOT/scripts/lib-compose.sh"
DIR="${POS[1]:-$ROOT/docker/deploy}"
compose_files "${POS[0]:-$DIR/.env}" "$DIR" "$FRONTDOOR" "$SSO" || exit 1
printf '%s\n' "${COMPOSE_FILES[@]}"
