#!/usr/bin/env bash
# Test: Deploy-/Restore-/Cron-Skripte -- (#935) verify_url bricht unter set -e nicht ab;
# (#1020) EINE Compose-Dateiliste fuer deploy und restore; (#946) fehlende .env-Schluessel
# beenden die Skripte nicht mehr still. Kein docker, kein Netz: docker_ und curl sind Shims,
# Funktionen werden aus den echten Skripten herausgeschnitten und ausgefuehrt.
#   bash scripts/deploy-scripts.test.sh
# SCRIPTS_DIR=<pfad> prueft ein anderes scripts-Verzeichnis (Nachweis: auf altem Stand rot).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="${SCRIPTS_DIR:-$HERE}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
# Eine Funktion `name() { ... }` (Beginn in Spalte 0, Ende `}` in Spalte 0) aus einem Skript.
extract_fn() { sed -n "/^$2() {/,/^}/p" "$1"; }

# --- #935: verify_url ---------------------------------------------------------------------
mkdir -p "$T/bin"
printf '#!/bin/sh\nexit 7\n' > "$T/bin/curl"; chmod +x "$T/bin/curl"      # Host nicht erreichbar
{
  echo 'set -euo pipefail'
  echo 'warn() { echo "WARN: $*"; }; ok() { echo "OK: $*"; }'
  extract_fn "$DIR/deploy-selfhost.sh" verify_url
  echo 'verify_url https://unreachable.example/ -k'
  echo 'echo REACHED_AFTER_VERIFY'
} > "$T/verify.sh"
OUT="$(PATH="$T/bin:$PATH" bash "$T/verify.sh" 2>&1)"; RC=$?
check "#935: verify_url mit nicht erreichbarer URL: Skript laeuft weiter" grep -q REACHED_AFTER_VERIFY <<<"$OUT"
check "#935: ... mit Warnung und Code 000" grep -q "WARN: https://unreachable.example/ -> 000" <<<"$OUT"
check "#935: ... und Exit 0" test "$RC" -eq 0

# --- #1020: eine Compose-Dateiliste ---------------------------------------------------------
check "lib-compose.sh existiert" test -f "$DIR/lib-compose.sh"
D="$T/deploy"; mkdir -p "$D"
names() { local out="" f; for f in "${COMPOSE_FILES[@]}"; do out="$out $(basename "$f" .yml | sed 's/^compose\.//')"; done; echo "${out# }"; }
if [ -f "$DIR/lib-compose.sh" ]; then
  # shellcheck disable=SC1091
  . "$DIR/lib-compose.sh"
  : > "$D/env.none"
  compose_files "$D/env.none" "$D" 0 0;  check "nur Basis"                            test "$(names)" = "selfhost"
  compose_files "$D/env.none" "$D" 1 1;  check "Frontdoor + SSO nach Flags"           test "$(names)" = "selfhost frontdoor sso"
  printf 'CT_RELAY_NODE_PEER=abc\nCT_MASQUE_PROXY_TOKEN=tok\nADMIN_UI_PUBLIC_HOST=admin.example\n' > "$D/env.all"
  compose_files "$D/env.all" "$D" 1 1;   check "alle Overlays aus der .env, feste Reihenfolge" test "$(names)" = "selfhost frontdoor sso relay masque admin"
  printf 'CT_MASQUE_PROXY_TOKEN=\nCT_RELAY_NODE_PEER=\n' > "$D/env.empty"
  compose_files "$D/env.empty" "$D" 1 0; check "leere Schluessel schalten kein Overlay ein" test "$(names)" = "selfhost frontdoor"
  # Host-local Overlays (CT_COMPOSE_SITE_OVERLAYS): angehaengt, in Reihenfolge, fail-closed.
  : > "$D/site1.yml"; : > "$D/site2.yml"; mkdir -p "$T/home"; : > "$T/home/pin.yml"
  compose_files "$D/env.none" "$D" 1 0
  BASE_LIST="${COMPOSE_FILES[*]}"
  echo 'CT_COMPOSE_SITE_OVERLAYS=' > "$D/env.siteempty"
  compose_files "$D/env.siteempty" "$D" 1 0
  check "Site-Overlays leer: Liste unveraendert" test "${COMPOSE_FILES[*]}" = "$BASE_LIST"
  echo "CT_COMPOSE_SITE_OVERLAYS=$D/site2.yml:$D/site1.yml" > "$D/env.site"
  compose_files "$D/env.site" "$D" 1 0
  check "Site-Overlays: nach den Repo-Overlays, in der genannten Reihenfolge" test "${COMPOSE_FILES[*]}" = "$BASE_LIST $D/site2.yml $D/site1.yml"
  check "Site-Overlays erscheinen als -f im Argument-Array" bash -c 'printf "%s\n" "$@" | grep -qx -- "-f"' _ "${COMPOSE_FILE_ARGS[@]}"
  check "Site-Overlays stehen im reloadcmd-String" bash -c 'grep -q "site2.yml" <<<"$1"' _ "$(compose_files_shell_args)"
  echo 'CT_COMPOSE_SITE_OVERLAYS=~/pin.yml' > "$D/env.tilde"
  HOME="$T/home" compose_files "$D/env.tilde" "$D" 0 0
  check "Site-Overlays: ~/ wird zu \$HOME" test "${COMPOSE_FILES[1]}" = "$T/home/pin.yml"
  echo "CT_COMPOSE_SITE_OVERLAYS=$D/site1.yml:$D/gibt-es-nicht.yml" > "$D/env.missing"
  MSG="$(compose_files "$D/env.missing" "$D" 0 0 2>&1 >/dev/null)"; RCM=$?
  check "Site-Overlay fehlt: Rueckgabe ungleich 0" test "$RCM" -ne 0
  check "Site-Overlay fehlt: Meldung nennt den Pfad" grep -q "gibt-es-nicht.yml" <<<"$MSG"
  echo "CT_COMPOSE_SITE_OVERLAYS=site1.yml" > "$D/env.rel"
  MSG="$(compose_files "$D/env.rel" "$D" 0 0 2>&1 >/dev/null)"; RCR=$?
  check "relativer Pfad wird abgelehnt (Rueckgabe ungleich 0, Meldung)" bash -c 'test "$1" -ne 0 && grep -q "not an absolute path" <<<"$2"' _ "$RCR" "$MSG"
  # Hilfsmodi (nur lesend): compose-files.sh und restore --print-compose-files.
  OUT="$(bash "$DIR/compose-files.sh" --frontdoor "$D/env.site" "$D" 2>&1)"
  check "compose-files.sh gibt die aufgeloeste Liste aus" test "$OUT" = "$(printf '%s\n' "$D/compose.selfhost.yml" "$D/compose.frontdoor.yml" "$D/site2.yml" "$D/site1.yml")"
  bash "$DIR/compose-files.sh" "$D/env.missing" "$D" >/dev/null 2>&1
  check "compose-files.sh: fehlendes Site-Overlay -> Exit ungleich 0" test "$?" -ne 0
  mkdir -p "$T/rsrc/docker/deploy"; cp "$D/env.site" "$T/rsrc/docker/deploy/.env"
  OUT="$(CADS_TUNNEL_SRC="$T/rsrc" bash "$DIR/restore-selfhost.sh" --print-compose-files 2>&1)"
  check "restore-selfhost.sh --print-compose-files: erzwingt frontdoor+sso, haengt Site-Overlays an, aendert nichts" \
    bash -c 'grep -q compose.sso.yml <<<"$1" && grep -q site1.yml <<<"$1"' _ "$OUT"
  compose_files "$D/env.all" "$D" 0 0
  check "COMPOSE_FILE_ARGS sind -f-Paare" test "${COMPOSE_FILE_ARGS[0]}" = "-f" -a "${COMPOSE_FILE_ARGS[1]}" = "$D/compose.selfhost.yml" -a "${#COMPOSE_FILE_ARGS[@]}" -eq 8

  # deploy-selfhost.sh: compose_ nutzt genau diese Liste (docker_ als Echo-Shim).
  {
    echo 'set -euo pipefail'
    echo "DEPLOY_DIR='$D'; ENV_FILE='$D/env.all'; FRONTDOOR=1; SSO=0"
    echo ". '$DIR/lib-compose.sh'"
    echo 'docker_() { printf "%s\n" "$@"; }'
    extract_fn "$DIR/deploy-selfhost.sh" compose_
    echo 'compose_ up -d'
  } > "$T/compose_.sh"
  GOT="$(bash "$T/compose_.sh" 2>&1 | tr '\n' ' ')"
  check "deploy-selfhost.sh compose_ ruft docker compose mit der Overlay-Liste auf" \
    test "$GOT" = "compose -f $D/compose.selfhost.yml -f $D/compose.frontdoor.yml -f $D/compose.relay.yml -f $D/compose.masque.yml -f $D/compose.admin.yml --env-file $D/env.all up -d "
  # deploy: ein fehlendes Site-Overlay darf nie zu einem Teil-Stack fuehren (auch nicht in `|| true`).
  sed "s|ENV_FILE='$D/env.all'|ENV_FILE='$D/env.missing'|" "$T/compose_.sh" > "$T/compose_missing.sh"
  echo 'compose_ down -v || true; echo AFTER' >> "$T/compose_missing.sh"
  OUT="$(bash "$T/compose_missing.sh" 2>&1)"
  check "deploy compose_: fehlendes Site-Overlay -> kein docker-Aufruf" bash -c '! grep -qx "compose" <<<"$1" && grep -q "gibt-es-nicht.yml" <<<"$1"' _ "$OUT"
fi
check "deploy-selfhost.sh haelt keine eigene Overlay-Auswahl mehr" bash -c '! grep -qE "CT_RELAY_NODE_PEER=\.\.|CT_MASQUE_PROXY_TOKEN=\.\.|ADMIN_UI_PUBLIC_HOST=\.\." "$1"' _ "$DIR/deploy-selfhost.sh"
# restore-selfhost.sh: der `down`-Block laeuft unveraendert gegen einen docker-Shim; ein
# vorhandenes Masque-/Relay-/Admin-Overlay der abzuloesenden .env gehoert zum Abbau.
mkdir -p "$T/src/docker/deploy"
printf 'CT_MASQUE_PROXY_TOKEN=tok\nADMIN_UI_PUBLIC_HOST=admin.example\n' > "$T/src/docker/deploy/.env"
printf '#!/bin/sh\necho "$@" > "$DOCKER_LOG"\n' > "$T/bin/docker"; chmod +x "$T/bin/docker"
{
  echo 'set -euo pipefail'
  echo "SRC='$T/src'; KEYCLOAK=1"
  echo "source '$DIR/lib-compose.sh' 2>/dev/null || true"
  echo 'log() { :; }'
  sed -n '/^log "Stack stoppen/,/down 2>\/dev\/null || true$/p' "$DIR/restore-selfhost.sh"
} > "$T/restore-down.sh"
DOCKER_LOG="$T/docker.log" PATH="$T/bin:$PATH" bash "$T/restore-down.sh" >/dev/null 2>&1
check "#1020: restore-selfhost.sh baut mit frontdoor, sso und den .env-Overlays ab" \
  bash -c 'for w in compose.selfhost.yml compose.frontdoor.yml compose.sso.yml compose.masque.yml compose.admin.yml " down"; do grep -q -- "$w" "$1" || exit 1; done; ! grep -q compose.relay.yml "$1"' _ "$T/docker.log"
check "restore-selfhost.sh bindet lib-compose.sh ein und tut compose down damit" \
  bash -c 'grep -q "lib-compose.sh" "$1" && grep -q "compose_files " "$1" && ! grep -q "compose.sso.yml" "$1"' _ "$DIR/restore-selfhost.sh"

# --- AP-07: Werte, die einen Betreiber nennen, haben keine Vorgabe ----------------------------
# ensure_env und die echten Variablen-Zuweisungen am Kopf von deploy-selfhost.sh laufen gegen eine .env im
# Temp-Verzeichnis: ohne die Werte bricht --frontdoor mit dem Namen des Werts ab, mit ihnen werden sie in der .env
# behalten, ein zweiter Lauf braucht sie nicht mehr.
mkdir -p "$T/ap07/docker/deploy"; : > "$T/ap07/docker/deploy/.env.example"
ap07() { # ap07 <FRONTDOOR> <SKIP_CERT> [VAR=wert ...] -- Ausgabe in $T/ap07.out, Exit-Code als Rueckgabe
  local fd="$1" sc="$2"; shift 2
  {
    echo 'set -euo pipefail'
    echo "ROOT='$T/ap07'; DEPLOY_DIR='$T/ap07/docker/deploy'; ENV_FILE=\"\$DEPLOY_DIR/.env\"; ENV_EXAMPLE=\"\$DEPLOY_DIR/.env.example\"; DESEC_EXAMPLE=/nonexistent"
    echo "FRONTDOOR=$fd; SKIP_CERT=$sc; SSO=0; HELP_SITE=0"
    echo 'log() { :; }; ok() { :; }; warn() { :; }; die() { echo "die: $*" >&2; exit 1; }'
    echo ". '$DIR/lib-operator-values.sh'"
    sed -n '/^PORTAL_PUBLIC_HOST_SET=/,/^HEALTH_TIMEOUT=/p' "$DIR/deploy-selfhost.sh"
    for f in env_get env_set resolve_persisted ensure_env; do extract_fn "$DIR/deploy-selfhost.sh" "$f"; done
    echo 'ensure_env; echo "ok: ensure_env passed"'
  } > "$T/ap07.sh"
  env -i PATH="$PATH" HOME="$T/home" "$@" bash "$T/ap07.sh" > "$T/ap07.out" 2>&1
}
mkdir -p "$T/home"
rm -f "$T/ap07/docker/deploy/.env"
ap07 1 0 DESEC_TOKEN=x; rc=$?
check "AP-07: --frontdoor ohne Betreiberwerte bricht ab" test $rc -ne 0
check "AP-07: ... und nennt PORTAL_PUBLIC_HOST, CT_CP_DNS_EDGE_IP und ACME_EMAIL" bash -c 'grep -q "PORTAL_PUBLIC_HOST" "$1" && grep -q "CT_CP_DNS_EDGE_IP" "$1" && grep -q "ACME_EMAIL" "$1"' _ "$T/ap07.out"
check "AP-07: ... und es wurde kein Betreiberwert erfunden" bash -c '! grep -rqE "bunsenbrenner|scimbe|57\.131" "$1/ap07/docker/deploy"' _ "$T"
rm -f "$T/ap07/docker/deploy/.env"
ap07 1 1 DESEC_TOKEN=x PORTAL_PUBLIC_HOST=portal.example; rc=$?
check "AP-07: mit --skip-cert braucht es ACME_EMAIL nicht, CT_CP_DNS_EDGE_IP weiterhin" bash -c '[ "$1" -ne 0 ] && grep -q "CT_CP_DNS_EDGE_IP" "$2" && ! grep -q "ACME_EMAIL" "$2"' _ "$rc" "$T/ap07.out"
rm -f "$T/ap07/docker/deploy/.env"
ap07 1 0 DESEC_TOKEN=x PORTAL_PUBLIC_HOST=portal.example CT_CP_DNS_EDGE_IP=192.0.2.10 ACME_EMAIL=ops@example.org; rc=$?
check "AP-07: mit allen drei Werten laeuft ensure_env durch" test $rc -eq 0
check "AP-07: ... und behaelt sie in der .env" bash -c 'grep -q "^PORTAL_PUBLIC_HOST=portal.example$" "$1" && grep -q "^CT_CP_DNS_EDGE_IP=192.0.2.10$" "$1" && grep -q "^ACME_EMAIL=ops@example.org$" "$1"' _ "$T/ap07/docker/deploy/.env"
ap07 1 0 DESEC_TOKEN=x; rc=$?
check "AP-07: der zweite Lauf braucht die Werte nicht mehr (aus der .env)" test $rc -eq 0
rm -f "$T/ap07/docker/deploy/.env"
ap07 0 0; rc=$?
check "AP-07: das Grundprofil ohne --frontdoor braucht keinen Betreiberwert" test $rc -eq 0

# --- #946: grep-Pipelines unter pipefail ---------------------------------------------------
# Die SMTP-Zeilen der vier Cron-/Mail-Skripte werden unveraendert ausgefuehrt, gegen eine .env
# OHNE KC_SMTP_*-Schluessel: sie duerfen das Skript nicht beenden.
: > "$T/empty.env"
for f in backup-freshness-check backup-verify edge-watch mail-recovery-bundle; do
  { echo 'set -euo pipefail'; echo "ENVFILE='$T/empty.env'"
    grep -E "^\s*SMTP_[A-Z]+=\\$\\(grep" "$DIR/$f.sh"
    echo 'echo "port=[${SMTP_PORT}]"; echo REACHED'; } > "$T/smtp-$f.sh"
  OUT="$(bash "$T/smtp-$f.sh" 2>&1)"
  check "#946: $f.sh liest fehlende KC_SMTP_*-Schluessel ohne Abbruch" grep -q REACHED <<<"$OUT"
done
# issue-wildcard-cert.sh: fehlendes DESEC_TOKEN -> die Fehlermeldung, nicht stilles Ende.
mkdir -p "$T/w/scripts" "$T/w/docker/deploy"
cp "$DIR/issue-wildcard-cert.sh" "$DIR/lib-operator-values.sh" "$T/w/scripts/"; : > "$T/w/docker/deploy/.env"
OUT="$(bash "$T/w/scripts/issue-wildcard-cert.sh" 2>&1)"
check "#946: issue-wildcard-cert.sh meldet ein fehlendes DESEC_TOKEN" grep -q "DESEC_TOKEN not found" <<<"$OUT"
# Regel fuer kuenftige Aenderungen: keine Zuweisung aus einer grep-Pipeline ohne Rueckfall.
for f in backup-freshness-check backup-verify edge-watch mail-recovery-bundle issue-wildcard-cert; do
  check "#946: $f.sh hat keine ungeschuetzte grep-Pipeline in einer Zuweisung" \
    bash -c '! grep -E "^\s*[A-Za-z_][A-Za-z0-9_]*=\"?\\$\(grep .*\|" "$1" | grep -v "|| "' _ "$DIR/$f.sh"
done

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
echo "alle Pruefungen gruen"
