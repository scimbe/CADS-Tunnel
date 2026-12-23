#!/usr/bin/env bash
# Volume- und Datenbank-Schritte von Backup und Restore, an einer Stelle, damit
# scripts/backup-restore-roundtrip.test.sh genau den Code ausfuehrt, den der
# naechtliche Lauf und der Notfall-Restore benutzen.
#
# Voraussetzung: lib-backup-image.sh ist geladen (backup_helper_run).
#
# Warum es das gibt: Die Dienste laufen als uid 65532, die Hilfsschritte als root.
# Alles, was root in ein Volume schreibt, gehoert danach root -- und der Dienst
# kann es weder oeffnen noch beschreiben (Datei 0600). restore_cp_db setzt deshalb
# Eigentuemer und Modus ausdruecklich, statt sich auf Voreinstellungen zu verlassen.

# uid:gid, unter der control-plane und edge laufen (compose.selfhost.yml `user:`).
CADS_SERVICE_UID="${CADS_SERVICE_UID:-65532}"
CADS_SERVICE_GID="${CADS_SERVICE_GID:-65532}"

# backup_cp_db <volume> <ausgabeverzeichnis>
# Konsistente Kopie der Control-Plane-Datenbank (online, WAL-sicher). Eine fehlende
# Datenbank ist ein Fehler: `sqlite3 <fehlende Datei> .backup` legt sonst eine leere
# an und sichert sie.
backup_cp_db() {
  backup_helper_run -v "$1":/d -v "$2":/out "$BACKUP_HELPER_IMAGE" -c '
    set -e
    [ -f /d/control-plane.db ] || { echo "control-plane.db fehlt im Volume" >&2; exit 1; }
    sqlite3 -cmd ".timeout 30000" /d/control-plane.db ".backup /out/control-plane.db"
    # root hat die Datenbank evtl. neu geoeffnet: Nebendateien, die dabei entstanden
    # sind, gehoeren dem Dienst, nicht root.
    own=$(stat -c %u:%g /d/control-plane.db)
    # Schliesst der Dienst seine letzte Verbindung, verschwinden sie wieder, auch zwischen
    # Pruefung und chown: das ist kein Fehler, ein anderes Scheitern schon.
    for s in -wal -shm; do
      n=/d/control-plane.db$s
      if [ -e "$n" ]; then chown "$own" "$n" 2>/dev/null || [ ! -e "$n" ]; fi
    done'
}

# backup_volume <volume> <ausgabeverzeichnis>
# Tar des Volumes (ohne tmp/). SQLite-Dateien werden nicht roh kopiert: ein laufender
# Schreiber liefert so ein zerrissenes Abbild, und schrumpft die Datei beim Lesen, bricht
# tar ab ("short read"). Das Volume wird deshalb ohne sie kopiert und jede SQLite-Datei per
# `.backup` aus dem Original ergaenzt. Scheitert das Lesen einer anderen Datei (etwa eine, die
# gerade ersetzt wird), folgen neue Versuche, danach ein Fehler: nie ein stilles Teilarchiv.
backup_volume() {
  local v="$1" out="$2"
  backup_helper_run -v "$v":/d -v "$out":/out "$BACKUP_HELPER_IMAGE" -c "
    set -e
    set -o pipefail
    # Dateien duerfen waehrend der Aufzaehlung und des Lesens verschwinden: dann von vorn.
    list() {
      find /d -path /d/tmp -prune -o -type f \\( -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \\) -print > /cand || return 1
      : > /dbs; echo ./tmp > /skip
      while IFS= read -r f; do
        if [ \"\$(head -c 15 \"\$f\")\" = 'SQLite format 3' ]; then
          printf '%s\n' \"\$f\" >> /dbs
          for s in '' -wal -shm -journal; do printf '%s\n' \"./\${f#/d/}\$s\" >> /skip; done
        fi
      done < /cand
    }
    copy() { rm -rf /stage && mkdir /stage && tar -C /d -X /skip -cf - . | tar -C /stage -xf -; }
    n=1
    until list && copy; do
      [ \$n -lt 5 ] || { echo 'Volume $v: Kopie fuenfmal gescheitert' >&2; exit 1; }
      n=\$((n+1)); sleep 1
    done
    while IFS= read -r f; do
      rel=\${f#/d/}
      sqlite3 -cmd \".timeout 30000\" \"\$f\" \".backup '/stage/\$rel'\"
      own=\$(stat -c %u:%g \"\$f\")
      chown \"\$own\" \"/stage/\$rel\"
      # Nebendateien duerfen zwischen Pruefung und chown verschwinden (siehe backup_cp_db).
      for s in -wal -shm; do
        if [ -e \"\$f\$s\" ]; then chown \"\$own\" \"\$f\$s\" 2>/dev/null || [ ! -e \"\$f\$s\" ]; fi
      done
    done < /dbs
    tar czf \"/out/$v.tar.gz\" -C /stage .
  "
}

# restore_volume <volume> <tar.gz>
# Leert das Volume (auch Punktdateien) und entpackt. Als root entpackt, damit die im
# Archiv gespeicherten Eigentuemer erhalten bleiben (Edge-CA 65532, Keycloak 1000).
restore_volume() {
  local v="$1" f="$2"
  docker volume create "$v" >/dev/null
  backup_helper_run -v "$v":/d -v "$(dirname "$f")":/in "$BACKUP_HELPER_IMAGE" -c \
    "set -e; find /d -mindepth 1 -maxdepth 1 -exec rm -rf {} +; tar xzf '/in/$(basename "$f")' -C /d"
}

# restore_cp_db <volume> <verzeichnis mit control-plane.db>
# Spielt die Datenbank ein und gibt Volume und Inhalt dem Dienstnutzer. Ohne das
# gehoert die Datei root (Datei 0600): der Dienst kann sie nicht lesen, readyz wird
# nie 200. Auch das Verzeichnis muss ihm gehoeren -- SQLite legt -wal/-shm daneben an.
restore_cp_db() {
  backup_helper_run -v "$1":/d -v "$2":/in "$BACKUP_HELPER_IMAGE" -c "
    set -e
    rm -f /d/control-plane.db /d/control-plane.db-wal /d/control-plane.db-shm
    cp /in/control-plane.db /d/control-plane.db
    chown -R $CADS_SERVICE_UID:$CADS_SERVICE_GID /d
    chmod 700 /d
    chmod 600 /d/control-plane.db"
}

# restore_cert_perms <zertifikatsverzeichnis>
# Die Schluessel liegen als 0640 mit Gruppe 65532 auf dem Host (lib-acme.sh, #668).
# `tar x` als normaler Nutzer kann die Gruppe nicht setzen -- ohne diesen Schritt
# liest der Dienst privkey.pem nach einem Restore nicht ("UNUSABLE", Rueckfall auf
# unverschluesselt).
restore_cert_perms() {
  backup_helper_run -v "$1":/c "$BACKUP_HELPER_IMAGE" -c "
    set -e
    find /c -type f -name privkey.pem -exec chgrp $CADS_SERVICE_GID {} +
    find /c -type f -name privkey.pem -exec chmod 640 {} +"
}
