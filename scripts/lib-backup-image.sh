#!/usr/bin/env bash
# Hilfs-Image fuer Backup, Verify und Restore (#1029).
#
# Vorher lief jeder Schritt in `alpine` mit `apk add -q sqlite` -- der naechtliche
# Lauf brauchte also den Alpine-Paketspiegel und aenderte sein Verhalten mit jeder
# neuen sqlite-Version. Jetzt kommt sqlite3 fertig in einem selbst gebauten Image
# (docker/deploy/backup-helper.Dockerfile: offizielle Alpine-Basis per Digest, Pakete
# mit festen Versionen beim BUILD installiert, Muster wie ct-keycloak-postgres). Zur
# Laufzeit wird nichts installiert und kein Netz benoetigt (--network none).
#
# Fehlt der Tag auf einem Host (frisch aufgebaut), wird er hier einmal gebaut; nur
# dieser Build braucht Netz (Basis-Image, Paketspiegel). Version anheben: Tag hier und
# im Dockerfile gemeinsam aendern, danach scripts/backup-image.test.sh laufen lassen.
BACKUP_HELPER_IMAGE="${CADS_BACKUP_HELPER_IMAGE:-ct-backup-helper:3.54.1-1}"
BACKUP_HELPER_DOCKERFILE="${CADS_BACKUP_HELPER_DOCKERFILE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/docker/deploy/backup-helper.Dockerfile}"

# Baut das Hilfs-Image, falls es lokal fehlt. Ein Fehlschlag ist fatal und sagt, warum.
backup_helper_ensure() {
  docker image inspect "$BACKUP_HELPER_IMAGE" >/dev/null 2>&1 && return 0
  echo "Hilfs-Image $BACKUP_HELPER_IMAGE fehlt -- wird aus $BACKUP_HELPER_DOCKERFILE gebaut" >&2
  docker build -q -t "$BACKUP_HELPER_IMAGE" -f "$BACKUP_HELPER_DOCKERFILE" "$(dirname "$BACKUP_HELPER_DOCKERFILE")" >/dev/null \
    || { echo "FEHLER: Bau von $BACKUP_HELPER_IMAGE fehlgeschlagen (Netz fuer Basis-Image/Pakete noetig)" >&2; return 1; }
}

# backup_helper_run <docker-run-args...> <image> -c <Skript>
# Das Image hat einen unprivilegierten Standardnutzer; die bisherigen Schritte liefen
# als root in einer Shell (Volume-Rechte, chgrp), das bleibt so.
backup_helper_run() {
  backup_helper_ensure || return 1
  docker run --rm --network none --user 0 --entrypoint sh "$@"
}
