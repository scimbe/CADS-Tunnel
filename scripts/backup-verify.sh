#!/usr/bin/env bash
# Prüft, ob sich die neueste Sicherung tatsächlich AUSWERTEN lässt.
#
# Warum das zusätzlich zu `backup-freshness-check.sh` nötig ist: Jene Prüfung
# schaut auf Alter und Größe. Beides kann stimmen, während die Datei unbrauchbar
# ist -- eine falsche Passphrase, ein abgebrochener Upload, ein beschädigter
# Datenstrom. Man merkt es dann an dem einen Tag, an dem es darauf ankommt.
# "Eine Sicherung existiert" und "eine Sicherung lässt sich zurückspielen" sind
# zwei verschiedene Aussagen, und nur die zweite ist die, die zählt.
#
# Geprüft wird ohne jeden Eingriff in den laufenden Betrieb:
#   1. entschlüsseln           (Passphrase passt, Datenstrom unversehrt)
#   2. Archiv auflisten        (kein abgeschnittener tar-Strom)
#   3. Pflichtdateien da       (siehe lib-backup.sh -- die gleiche Liste, gegen
#                               die auch restore-selfhost.sh prueft; certs.tar.gz
#                               wird zusaetzlich selbst als Archiv gelesen)
#   4. pg_restore --list       (liest das Inhaltsverzeichnis des Dumps; ein
#                               abgeschnittener Dump scheitert hier, ohne dass
#                               irgendetwas eingespielt wird)
#   5. sqlite integrity_check  (die Control-Plane-DB wirklich lesen)
#
# Exit 0 = wiederherstellbar. Exit 1 = Alarm (Mail + Logzeile).
set -euo pipefail

# shellcheck source=./lib-backup.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup.sh"
# shellcheck source=./lib-backup-image.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-backup-image.sh"

# shellcheck source=./lib-operator-values.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-operator-values.sh"

# Nothing here names an operator. The repository and the alarm recipient come from the environment, else
# from this checkout's docker/deploy/.env (one place, no crontab edit); the paths follow the user.
PASSFILE="${CADS_BACKUP_PASSFILE:-${XDG_CONFIG_HOME:-$HOME/.config}/cads-backup/passphrase}"
SRC="${CADS_TUNNEL_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
ENVFILE="$SRC/docker/deploy/.env"
REPO="$(operator_value CADS_BACKUP_REPO "$ENVFILE")"
TO="$(operator_value CADS_RECOVERY_TO "$ENVFILE")"
PGIMAGE="${CADS_PG_IMAGE:-postgres:16-alpine}"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
ALARM=""; ALERTED=0; LASTLINE=0
# Jeder Fehlschlag meldet sich: auch ein unerwarteter Abbruch (set -e) loest die Mail aus.
# Vorher beendeten fehlendes Werkzeug oder fehlende Passphrase das Skript mit `exit 1`
# OHNE Alarm -- die Pruefung lief nicht, und niemand erfuhr es.

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() { [ -n "${ALARM:-}" ] || ALARM="$*"; }

# Alarm: Mail (oder, in Tests, CADS_ALERT_CMD), Logzeile. Meldet genau einmal.
send_alert() {
  [ "$ALERTED" -eq 0 ] || return 0
  ALERTED=1
  log "ALARM: $ALARM"
  export ALARM TO
  if [ -z "$TO" ] && [ -z "${CADS_ALERT_CMD:-}" ]; then
    log "Warnung: CADS_RECOVERY_TO ist nicht gesetzt (Umgebung oder $ENVFILE) -- der Alarm bleibt bei dieser Logzeile"
    return 0
  fi
  if [ -n "${CADS_ALERT_CMD:-}" ]; then
    # shellcheck disable=SC2086
    $CADS_ALERT_CMD || log "Warnung: Alarmkommando fehlgeschlagen"
    return 0
  fi
  if [ ! -r "$ENVFILE" ]; then
    log "Warnung: $ENVFILE nicht lesbar -- keine SMTP-Zugangsdaten, der Alarm bleibt bei dieser Logzeile"
    return 0
  fi
  # `|| true`: a key absent from .env must reach the fallbacks below (Python's `SMTP_PORT or 465`,
  # the explicit error text), not end the script under `set -eo pipefail` (#946).
  SMTP_HOST=$(grep -E '^KC_SMTP_HOST=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_PORT=$(grep -E '^KC_SMTP_PORT=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_USER=$(grep -E '^KC_SMTP_USER=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_PASS=$(grep -E '^KC_SMTP_PASSWORD=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_FROM=$(grep -E '^KC_SMTP_FROM=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  export SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS SMTP_FROM
  python3 - <<'PY' || log "Warnung: Mailversand fehlgeschlagen"
import os, smtplib, ssl
from email.message import EmailMessage
m = EmailMessage()
m["From"] = os.environ["SMTP_FROM"]; m["To"] = os.environ["TO"]
m["Subject"] = "CADS-Tunnel: Sicherung ist NICHT wiederherstellbar"
m.set_content(
    os.environ["ALARM"] + "\n\n"
    "Geprueft wurde die neueste Sicherung: entschluesseln, Archiv lesen, Pflichtdateien,\n"
    "Keycloak-Dump parsen (pg_restore --list), Integritaet der Control-Plane-Datenbank.\n"
    "Es wurde nichts eingespielt und nichts am laufenden Betrieb veraendert.\n\n"
    "Eine Sicherung, die es gibt, und eine, die sich zurueckspielen laesst, sind zwei\n"
    "verschiedene Dinge. Diese Meldung betrifft die zweite.\n\n"
    "Nachsehen:\n"
    "  ./scripts/backup-verify.sh            # von Hand wiederholen\n"
    "  ./scripts/restore-selfhost.sh --list  # vorhandene Staende auflisten\n"
)
port = int(os.environ.get("SMTP_PORT") or 465)
ctx = ssl.create_default_context()
s = smtplib.SMTP_SSL(os.environ["SMTP_HOST"], port, context=ctx, timeout=30) if port == 465 else smtplib.SMTP(os.environ["SMTP_HOST"], port, timeout=30)
if port != 465: s.starttls(context=ctx)
s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"]); s.send_message(m); s.quit()
print("Alarm-Mail gesendet")
PY
}

on_exit() {
  local rc=$?
  rm -rf "$WORK"
  if [ "$rc" -ne 0 ] && [ -z "$ALARM" ]; then
    ALARM="backup-verify.sh brach unerwartet ab (Exit $rc, Zeile $LASTLINE): die Wiederherstellbarkeit ist UNGEPRUEFT."
  fi
  if [ -n "$ALARM" ]; then
    send_alert
    exit 1
  fi
}

trap 'LASTLINE=$LINENO' ERR
trap 'on_exit' EXIT

# Ausfallrichtung: Fehlt ein Werkzeug, ist die Prüfung NICHT gelaufen -- und das
# ist ein Befund, kein Freispruch. Sonst läse sich ein fehlendes gpg wie eine
# bestandene Prüfung.
[ -n "$REPO" ] || fail "CADS_BACKUP_REPO ist nicht gesetzt (Umgebung oder $ENVFILE) -- die Wiederherstellbarkeit ist damit UNGEPRUEFT."
for tool in gpg docker git; do
  command -v "$tool" >/dev/null || fail "$tool fehlt -- die Wiederherstellbarkeit ist damit UNGEPRUEFT."
done
[ -n "$ALARM" ] || [ -r "$PASSFILE" ] || fail "Keine Passphrase unter $PASSFILE -- die Wiederherstellbarkeit ist UNGEPRUEFT."

if [ -z "$ALARM" ] && ! git clone -q --depth 1 "$REPO" "$WORK/r" 2>/dev/null; then
  fail "Das Backup-Repository ist nicht erreichbar -- die Wiederherstellbarkeit konnte nicht geprueft werden."
fi

if [ -z "${ALARM:-}" ]; then
  NEWEST=$(ls -1 "$WORK/r/snapshots"/*.tar.gz.gpg 2>/dev/null | sort | tail -1 || true)
  [ -n "$NEWEST" ] || fail "Im Backup-Repository liegt kein Snapshot, der sich pruefen liesse."
fi

if [ -z "${ALARM:-}" ]; then
  STAMP=$(basename "$NEWEST" .tar.gz.gpg)
  log "pruefe $STAMP"

  # 1. Entschluesseln
  if ! gpg --batch --quiet --decrypt --passphrase-file "$PASSFILE" \
        --output "$WORK/snap.tar.gz" "$NEWEST" 2>"$WORK/gpg.err"; then
    fail "Der neueste Snapshot ($STAMP) laesst sich NICHT entschluesseln: $(tr -d '\n' < "$WORK/gpg.err" | head -c 200). Entweder passt die Passphrase nicht mehr, oder die Datei ist beschaedigt."
  fi
fi

if [ -z "${ALARM:-}" ]; then
  # 2./3. Archiv lesen und Pflichtdateien nachweisen
  if ! tar tzf "$WORK/snap.tar.gz" > "$WORK/list.txt" 2>"$WORK/tar.err"; then
    fail "Der entschluesselte Snapshot ($STAMP) ist kein lesbares Archiv: $(tr -d '\n' < "$WORK/tar.err" | head -c 200)."
  else
    MISSING=""
    # The profile the snapshot says it is (lib-backup.sh): without Keycloak there is no dump to demand.
    KEYCLOAK=$(tar xzOf "$WORK/snap.tar.gz" ./MANIFEST.json 2>/dev/null | backup_manifest_keycloak)
    for f in $(backup_required_members "$KEYCLOAK"); do
      grep -qx -- "./$f" "$WORK/list.txt" || MISSING="$MISSING $f"
    done
    [ -z "$MISSING" ] || fail "Im Snapshot ($STAMP) fehlen Pflichtdateien:$MISSING. Ohne sie ist keine vollstaendige Wiederherstellung moeglich."
  fi
fi

if [ -z "${ALARM:-}" ]; then
  KC_MEMBER=""; [ "${KEYCLOAK:-1}" = "0" ] || KC_MEMBER="./keycloak.pgdump"
  if ! tar xzf "$WORK/snap.tar.gz" -C "$WORK" $KC_MEMBER ./control-plane.db ./certs.tar.gz ./volumes/ct-selfhost_shared.tar.gz 2>"$WORK/xtar.err"; then
    fail "Pflichtdateien des Snapshots ($STAMP) lassen sich nicht entpacken: $(tr -d '\n' < "$WORK/xtar.err" | head -c 200)."
  fi

  # 3b. certs.tar.gz is itself a tar.gz archive (the BYO cert material) -- a
  # snapshot that merely CONTAINS a member by that name but whose content is
  # truncated/corrupt must not pass as restorable either; restore-selfhost.sh
  # extracts it with no further check of its own.
  if [ -f "$WORK/certs.tar.gz" ]; then
    tar tzf "$WORK/certs.tar.gz" > /dev/null 2>"$WORK/certs.err" \
      || fail "certs.tar.gz im Snapshot ($STAMP) ist kein lesbares Archiv: $(tr -d '\n' < "$WORK/certs.err" | head -c 200)."
  fi
fi

if [ -z "${ALARM:-}" ]; then
  # 3c. Die Edge-CA (Volume ct-selfhost_shared) muss lesbar im Snapshot liegen und den
  # CA-Schluessel enthalten -- sonst ist nach einem Restore jeder angepinnte Client ungueltig.
  if ! tar tzf "$WORK/volumes/ct-selfhost_shared.tar.gz" > "$WORK/shared.lst" 2>"$WORK/shared.err"; then
    fail "Das Edge-CA-Volume im Snapshot ($STAMP) ist kein lesbares Archiv: $(tr -d '\n' < "$WORK/shared.err" | head -c 200)."
  elif ! grep -qx './edge-ca-key.pem' "$WORK/shared.lst"; then
    fail "Im Edge-CA-Volume des Snapshots ($STAMP) fehlt edge-ca-key.pem -- nach einem Restore waere jeder angepinnte Client ungueltig."
  fi
fi

if [ -z "${ALARM:-}" ] && [ "${KEYCLOAK:-1}" = "0" ]; then
  log "Profil ohne Keycloak: kein Keycloak-Dump zu pruefen"
elif [ -z "${ALARM:-}" ]; then
  # 4. Den Keycloak-Dump wirklich parsen lassen. `pg_restore --list` liest das
  #    Inhaltsverzeichnis des custom-format-Archivs -- ein abgeschnittener oder
  #    beschaedigter Dump scheitert hier, und es wird nichts eingespielt.
  if ! docker run --rm -v "$WORK/keycloak.pgdump":/d.pgdump:ro "$PGIMAGE" \
        pg_restore --list /d.pgdump > "$WORK/toc.txt" 2>"$WORK/pg.err"; then
    fail "Der Keycloak-Dump im Snapshot ($STAMP) laesst sich nicht lesen: $(tr -d '\n' < "$WORK/pg.err" | head -c 200). Ein Zurueckspielen wuerde scheitern."
  else
    ENTRIES=$(grep -c "TABLE DATA" "$WORK/toc.txt" || true)
    # Ein gueltiges, aber praktisch leeres Inhaltsverzeichnis ist kein brauchbarer
    # Stand -- die Groessenpruefung allein wuerde das nicht bemerken.
    [ "${ENTRIES:-0}" -ge 20 ] || fail "Der Keycloak-Dump im Snapshot ($STAMP) enthaelt nur ${ENTRIES:-0} Tabellen mit Daten -- zu wenig fuer einen vollstaendigen Realm-Stand."
  fi
fi

if [ -z "${ALARM:-}" ]; then
  # 5. Die Control-Plane-Datenbank wirklich lesen (nicht nur ihre Groesse ansehen).
  # Geprueft wird die Integritaet UND das Vorhandensein der Kerntabellen. Die
  # Zeilenzahlen daneben sind zum Ansehen, nicht als Schwelle: `tunnels` steht in
  # diesem Betrieb legitim auf 1 (die Hostnamen-Ansprueche liegen in
  # `mesh_ownership`), und eine Schwelle auf der falschen Tabelle waere ein
  # Dauerfehlalarm oder, schlimmer, ein Dauer-Freispruch.
  OUT=$(backup_helper_run -v "$WORK/control-plane.db":/d.db:ro "$BACKUP_HELPER_IMAGE" -c \
        'sqlite3 /d.db "pragma integrity_check; select count(*) from mesh_ownership; select count(*) from channels; select count(*) from accounts;"' 2>"$WORK/sq.err" || true)
  if ! printf '%s' "$OUT" | grep -q "^ok"; then
    fail "Die Control-Plane-Datenbank im Snapshot ($STAMP) besteht die Integritaetspruefung nicht: $(printf '%s' "$OUT" | head -c 200)$(tr -d '\n' < "$WORK/sq.err" | head -c 120)."
  else
    # Kerntabellen: eine strukturell leere Datei besteht `integrity_check` klaglos --
    # genau der Fall, den die Groessenpruefung ebenfalls nicht sieht.
    # `.tables` statt eines SELECT mit Zeichenketten-Literal: in der einfach
    # gequoteten `sh -c`-Zeile bliebe `\"table\"` woertlich stehen, sqlite3 bekaeme
    # ungueltiges SQL und lieferte NICHTS -- woraufhin alle Kerntabellen als
    # "fehlend" galten. Beim ersten Probelauf genau so passiert: ein Fehlalarm aus
    # dem Zitieren, nicht aus den Daten. Die Sonde darf nicht daran scheitern, wie
    # sie geschrieben ist.
    TABLES=$(backup_helper_run -v "$WORK/control-plane.db":/d.db:ro "$BACKUP_HELPER_IMAGE" -c \
        'sqlite3 /d.db .tables' 2>/dev/null || true)
    CORE_MISSING=""
    for t in tunnels mesh_ownership channels accounts join_tokens; do
      printf '%s\n' $TABLES | grep -qx "$t" || CORE_MISSING="$CORE_MISSING $t"
    done
    # Und wenn die Abfrage selbst nichts liefert, ist das ein Befund und kein
    # Freispruch -- sonst haette eine kaputte Sonde spaeter wie ein Fund ausgesehen.
    [ -n "$TABLES" ] || fail "Die Tabellenliste der Control-Plane-Datenbank im Snapshot ($STAMP) liess sich nicht auslesen -- die Pruefung konnte nicht stattfinden."
    [ -z "$CORE_MISSING" ] || fail "Der Control-Plane-Datenbank im Snapshot ($STAMP) fehlen Kerntabellen:$CORE_MISSING -- die Datei ist lesbar, aber kein vollstaendiger Stand."
    COUNTS=$(printf '%s' "$OUT" | tail -3 | tr '\n' '/')
    KCLOG="kein Keycloak-Dump (Profil ohne Keycloak)"
    [ "${KEYCLOAK:-1}" = "0" ] || KCLOG="Keycloak-Dump: $(grep -c 'TABLE DATA' "$WORK/toc.txt") Tabellen mit Daten"
    log "$KCLOG; Control-Plane: integrity ok, mesh_ownership/channels/accounts = ${COUNTS%/}"
  fi
fi

if [ -z "$ALARM" ]; then
  log "Sicherung ist wiederherstellbar"
  exit 0
fi
exit 1
