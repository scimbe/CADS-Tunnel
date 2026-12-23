#!/usr/bin/env bash
# Pre-flight for a deployment: which values that name an operator are missing for the profile of this .env?
#
# Read-only: it reads docker/deploy/.env (or the file given) and prints; it starts nothing, writes nothing and
# calls no docker. Exit 0 = nothing missing, exit 1 = at least one value missing (each is named, with what needs
# it). Run it BEFORE a rollout of scripts that no longer carry an operator's value as a default.
#
#   scripts/check-operator-values.sh                       # docker/deploy/.env of this checkout
#   scripts/check-operator-values.sh /path/to/.env         # another file
#   scripts/check-operator-values.sh --skip-cert           # the deploy runs with --skip-cert: no ACME_EMAIL needed
#   scripts/check-operator-values.sh --with-env            # also count variables of the calling shell
#
# By default ONLY the file counts: cron jobs and later deploys do not see the shell that ran this check, so a
# value that exists only in the environment is reported missing. The profile follows the file: the front door
# when it holds PORTAL_PUBLIC_HOST, DESEC_TOKEN or PORTAL_CERT_DIR; Keycloak when it holds KC_ADMIN_PASSWORD or
# KEYCLOAK_PUBLIC_URL; the bridge dialer when it holds both bridge keys.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib-operator-values.sh
source "$HERE/lib-operator-values.sh"

FILE=""; SKIP_CERT=0; WITH_ENV=0
for a in "$@"; do
  case "$a" in
    --skip-cert) SKIP_CERT=1 ;;
    --with-env)  WITH_ENV=1 ;;
    -h|--help)   awk 'NR>=2 && (/^#/||/^$/){sub(/^# ?/,""); print; next} NR>=2{exit}' "${BASH_SOURCE[0]}"; exit 0 ;;
    -*)          echo "unbekanntes Argument: $a" >&2; exit 2 ;;
    *)           FILE="$a" ;;
  esac
done
FILE="${FILE:-$HERE/../docker/deploy/.env}"
[ -r "$FILE" ] || { echo "kann $FILE nicht lesen" >&2; exit 2; }

if [ "$WITH_ENV" = 0 ]; then
  for v in PORTAL_PUBLIC_HOST CT_CP_DNS_EDGE_IP ACME_EMAIL CT_CHANNEL_BROKER CADS_BACKUP_REPO CADS_RECOVERY_TO \
           KC_SMTP_HOST KC_SMTP_USER DESEC_TOKEN PORTAL_CERT_DIR KC_ADMIN_PASSWORD KEYCLOAK_PUBLIC_URL \
           CT_BRIDGE_HOLDER_KEY CT_BRIDGE_NOISE_KEY; do
    unset "$v"
  done
fi
has() { [ -n "$(operator_value "$1" "$FILE")" ]; }

MISSING=0
need() { # need NAME "what needs it"
  if has "$1"; then
    printf 'ok       %-20s %s\n' "$1" "$2"
  else
    printf 'FEHLT    %-20s %s\n' "$1" "$2"
    MISSING=$((MISSING + 1))
  fi
}

echo "Datei: $FILE ($([ "$WITH_ENV" = 1 ] && echo 'mit Umgebung' || echo 'nur die Datei zaehlt'))"
if has PORTAL_PUBLIC_HOST || has DESEC_TOKEN || has PORTAL_CERT_DIR; then
  echo "Profil: Front Door"
  need PORTAL_PUBLIC_HOST "deploy-selfhost.sh --frontdoor, Zertifikate, edge-watch, Keycloak-Absender"
  need CT_CP_DNS_EDGE_IP  "Compose: Zieladresse selbst angelegter Tunnel-Hostnamen"
  [ "$SKIP_CERT" = 1 ] || need ACME_EMAIL "Zertifikatskonto (nicht noetig mit --skip-cert)"
else
  echo "Profil: Grundprofil (kein Front Door in dieser Datei)"
fi
if has KC_ADMIN_PASSWORD || has KEYCLOAK_PUBLIC_URL; then
  echo "Profil: Keycloak"
  need KC_SMTP_HOST "Keycloak: Mailserver (ohne ihn keine Mails)"
  need KC_SMTP_USER "Keycloak: Konto des Mailservers"
fi
if has CT_BRIDGE_HOLDER_KEY && has CT_BRIDGE_NOISE_KEY; then
  echo "Profil: Agent-Bruecken"
  need CT_CHANNEL_BROKER "Control Plane: Vermittlungsstelle der Bruecken (ohne sie bleibt der Waehler aus)"
fi
echo "Sicherung und Wachen (Cron):"
need CADS_BACKUP_REPO  "backup-selfhost.sh, backup-verify.sh, backup-freshness-check.sh (restore: nur Umgebung)"
need CADS_RECOVERY_TO  "Empfaenger der Alarme und des Wiederherstellungs-Pakets"

if [ "$MISSING" -gt 0 ]; then
  echo "$MISSING Wert(e) fehlen: in $FILE eintragen, bevor die Skripte ausgerollt werden."
  exit 1
fi
echo "nichts fehlt"
