#!/usr/bin/env bash
# Wächter für die Edge-Signale, die einen stillen Ausfall anzeigen.
#
# Warum als Cron-Job und nicht als Sitzungsmonitor: Der bisherige #522-Wächter lief
# in einer Assistenten-Sitzung und wäre mit ihr verschwunden -- ein Wächter, dessen
# Ende niemandem auffällt, ist schlechter als keiner, weil sein Schweigen wie
# "alles in Ordnung" aussieht. Dieselbe Klasse, gegen die die geprüften Signale
# selbst gerichtet sind (#539, #541).
#
# Geprüft werden sechs Dinge, jedes davon aus einem echten Vorfall abgeleitet:
#
#   1. Container läuft / Neustartzähler  (verlässliches Down-Signal; ein
#      fehlgeschlagenes `docker exec` allein ist KEINES -- der Vorgänger hat
#      damit am 15.08. zweimal bei gesundem Edge fehlgefeuert)
#   2. /healthz                          (#539: sagt jetzt auch "vorgesehener
#                                         Broker-Loop nie angelaufen")
#   3. Park-Gauge > 80                   (#522: Leichen-Ansammlung, Reaper tot)
#   4. refused-111 im Log                (#522: Auslieferung an toten Park)
#   5. Broker-Loop-Stillstand            (letzter Schlag älter als 60s)
#   6. Die Dienste selbst                (die kanonischen Hostnamen; 1.-5. prüfen
#                                         nur den Prozess, und die realen Ausfälle
#                                         dieses Betriebs liessen den Edge gesund
#                                         und die Tunnel tot)
#   7. Restlaufzeit der Leaf-Zertifikate < 14 Tage (#1041, lib-edge-cert-watch.sh)
#
# Exit 0 = still, Exit 1 = Alarm (Mail + Logzeile).
set -euo pipefail

CONTAINER="${CT_EDGE_CONTAINER:-ct-selfhost-edge-1}"
METRICS="${CT_EDGE_METRICS_URL:-http://localhost:9600}"
PARK_MAX="${CT_EDGE_PARK_MAX:-80}"
BEAT_MAX_AGE="${CT_EDGE_BEAT_MAX_AGE:-60}"
# #599: used at the Park-Gauge check (below, in the same section as PARK_MAX) --
# was previously only assigned much later (section 6), so any run that crossed
# PARK_MAX before SETTLE's original assignment aborted with "SETTLE: unbound
# variable" under `set -u`, silently skipping the rest of that cycle's checks.
# Confirmed live in /var/tmp/cads-edge-watch/cron.log (2026-08-19 ~01:00Z run).
SETTLE="${CT_WATCH_SETTLE_SECS:-90}"
STATE_DIR="${CT_EDGE_WATCH_STATE:-/var/tmp/cads-edge-watch}"
CERT_MIN_DAYS="${CT_EDGE_CERT_MIN_DAYS:-14}"   # #1041: Alarm, wenn die Edge-Leafs weniger Tage halten
RENOTIFY_H="${CT_EDGE_RENOTIFY_H:-6}"     # gleiche Meldung höchstens alle N Stunden
# shellcheck source=./lib-operator-values.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-operator-values.sh"
SRC="${CADS_TUNNEL_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
ENVFILE="$SRC/docker/deploy/.env"
# The recipient names an operator: environment, else .env of this checkout, no default.
TO="$(operator_value CADS_RECOVERY_TO "$ENVFILE")"

mkdir -p "$STATE_DIR"
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
ALARMS=()
# shellcheck source=./lib-edge-cert-watch.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-edge-cert-watch.sh"

command -v docker >/dev/null || { log "FEHLER: docker fehlt -- der Waechter kann nichts pruefen"; exit 1; }

# --- 0. Die Control-Plane ---------------------------------------------------
# Das Runbook schreibt "Alert on: /readyz flapping (DB reachability)" -- bis
# hierher stand das nur da. Der Waechter kannte die CP ueberhaupt nicht, obwohl
# sie unter dem Edge liegt: Ist ihre Datenbank nicht erreichbar, scheitern die
# Kanal-Autorisierung, die Rehydrierung nach einem Neustart (#548) und jede
# dynamische Portalseite -- waehrend `/healthz` und die statische Startseite
# weiter 200 liefern und dieser Waechter still bliebe.
#
# `/readyz` ist bewusst die gepruefte Adresse und nicht `/healthz`: seit #541
# liest sie aus einer echten Tabelle, ist also ein Aussage ueber die DATENBANK
# und nicht nur darueber, dass der Prozess Sockets annimmt.
CP_CONTAINER="${CT_WATCH_CP_CONTAINER:-ct-selfhost-control-plane-1}"
CP_READYZ="${CT_WATCH_CP_READYZ:-http://127.0.0.1:8090/readyz}"
if CP_RUNNING=$(docker inspect -f '{{.State.Running}}' "$CP_CONTAINER" 2>/dev/null); then
  if [ "$CP_RUNNING" != "true" ]; then
    ALARMS+=("Die Control-Plane '$CP_CONTAINER' laeuft nicht (State.Running=$CP_RUNNING) -- Kanal-Autorisierung und Rehydrierung haengen daran.")
  else
    CP_RESTARTS=$(docker inspect -f '{{.RestartCount}}' "$CP_CONTAINER" 2>/dev/null || echo 0)
    CP_PREV_FILE="$STATE_DIR/cp-restarts"
    CP_PREV=$(cat "$CP_PREV_FILE" 2>/dev/null || echo "$CP_RESTARTS")
    if [ "$CP_RESTARTS" -gt "$CP_PREV" ]; then
      # Der Container-Healthcheck der CP probt selbst /readyz, ein anhaltend
      # unbereiter Prozess wird also von Docker neu gestartet. Genau deshalb ist
      # ein STEIGENDER Zaehler das Flapping-Signal aus dem Runbook -- ein
      # Momentan-200 verdeckt es.
      ALARMS+=("Die Control-Plane wurde neu gestartet ($CP_PREV -> $CP_RESTARTS) -- ihr Healthcheck probt /readyz, ein Anstieg ist also das Flapping-Signal fuer die DB-Erreichbarkeit.")
    fi
    printf '%s' "$CP_RESTARTS" > "$CP_PREV_FILE"
    CP_CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$CP_READYZ" 2>/dev/null || true)
    [ -n "$CP_CODE" ] || CP_CODE=000
    [ "$CP_CODE" = "200" ] || \
      ALARMS+=("Control-Plane /readyz antwortet $CP_CODE (erwartet 200) -- die Datenbank ist nicht erreichbar; /healthz und die statische Startseite koennen dabei weiter 200 liefern.")
  fi
else
  # Wie ueberall hier: eine Pruefung, die nicht laufen kann, wird gesagt.
  ALARMS+=("Die Control-Plane '$CP_CONTAINER' existiert nicht -- /readyz konnte NICHT geprueft werden. Kein Freispruch, sondern eine fehlende Pruefung (Name via CT_WATCH_CP_CONTAINER anpassbar).")
fi

# --- 0b. Abgewiesene Anfragen an der Control-Plane (#561) -------------------
# Das Runbook verlangt Alarme bei anhaltenden 429ern auf `/me/issue` und bei
# Webhook-401ern. Beides war bis #561 UNMOEGLICH: alle drei Abweisungswege gaben
# ihren Fehler an den Aufrufer zurueck und hinterliessen sonst nichts -- kein
# Log, kein Zaehler. Die Vorschrift hatte also nichts zu beobachten, was sich
# von "es passiert nichts" nicht unterscheiden liess.
#
# Die beiden Ratenbegrenzer werden nur GEZAEHLT (eine Zeile je Abweisung wuerde
# die Flut, gegen die sie existieren, im Log wiederholen), der Webhook zusaetzlich
# geloggt -- er ist keine Flutflaeche, und eine seiner beiden Ursachen ist ein
# Faelschungsversuch.
CP_STATUS_URL="${CT_WATCH_CP_STATUS:-http://127.0.0.1:8090/status}"
CP_STATUS_JSON=$(curl -s --max-time 10 "$CP_STATUS_URL" 2>/dev/null || true)
CP_REFUSALS=$(printf '%s' "$CP_STATUS_JSON" | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
k=("issue_rate_limited","unauth_write_rate_limited","payment_webhook_rejected")
if not all(x in d for x in k): sys.exit(2)
# uptime_seconds kommt mit: ohne sie liesse sich ein Neustart der CP nicht von
# "keine neuen Abweisungen" unterscheiden.
# #572: ob der unauth-Begrenzer ueberhaupt scharf ist. Ohne diesen Wert ist
# unauth_write_rate_limited=0 nicht von "keine Fluten" zu unterscheiden -- der
# Zaehler ist auf 0 festgenagelt, solange CT_CP_UNAUTH_WRITE_PER_MIN fehlt.
# -1 heisst: die laufende CP kennt das Feld nicht (Stand vor #572).
print(" ".join(str(int(d[x])) for x in k), int(d.get("uptime_seconds", 0)),
      int(d.get("unauth_write_limit_per_min", -1)))
' 2>/dev/null) && CP_REFUSALS_OK=1 || CP_REFUSALS_OK=0

if [ "$CP_REFUSALS_OK" = "1" ]; then
  # Bewusst kein `set --`: die Positionsparameter des Skripts bleiben unberuehrt.
  ISSUE_NOW=$(printf '%s' "$CP_REFUSALS" | cut -d' ' -f1)
  UNAUTH_NOW=$(printf '%s' "$CP_REFUSALS" | cut -d' ' -f2)
  HOOK_NOW=$(printf '%s' "$CP_REFUSALS" | cut -d' ' -f3)
  UP_NOW=$(printf '%s' "$CP_REFUSALS" | cut -d' ' -f4)
  ARMED_NOW=$(printf '%s' "$CP_REFUSALS" | cut -d' ' -f5)
  REF_FILE="$STATE_DIR/cp-refusals"
  # Erster Lauf: den Stand merken und NICHT alarmieren -- die Zaehler sind
  # prozessweite Summen seit Prozessstart, ihr Absolutwert sagt nichts ueber
  # jetzt. Alarmiert wird auf den Zuwachs seit dem letzten Lauf.
  ISSUE_PREV=$ISSUE_NOW; UNAUTH_PREV=$UNAUTH_NOW; HOOK_PREV=$HOOK_NOW; UP_PREV=$UP_NOW
  # `read` meldet bei einer Datei OHNE abschliessendes Zeilenende einen
  # Fehlschlag, obwohl es die Variablen korrekt gesetzt hat. Ein `|| default`
  # daran haette die gelesenen Werte wieder verworfen -- jeder Zuwachs waere
  # dann dauerhaft null gewesen und dieser Waechter haette NIE ausgeloest.
  # Deshalb wird die Datei unten MIT Zeilenende geschrieben und hier nur
  # gelesen, wenn sie existiert.
  if [ -s "$REF_FILE" ]; then
    read -r ISSUE_PREV UNAUTH_PREV HOOK_PREV UP_PREV < "$REF_FILE" || true
    UP_PREV=${UP_PREV:-0}
  fi
  # Ein Neustart der Control-Plane setzt die Zaehler auf null zurueck. Ohne
  # diese Erkennung verschwindet der Zuwachs genau dann, wenn der neue Stand
  # zufaellig wieder den alten erreicht -- am 18.08. real passiert: der Waechter
  # blieb bei zwei abgewiesenen Webhooks still, weil vor dem Rollout ebenfalls
  # zwei gezaehlt worden waren. Eine gefallene Laufzeit ist der eindeutige
  # Beleg; danach zaehlt der volle aktuelle Stand als Zuwachs.
  if [ "${UP_NOW:-0}" -lt "${UP_PREV:-0}" ]; then
    ISSUE_PREV=0; UNAUTH_PREV=0; HOOK_PREV=0
  fi
  # Ein Neustart der CP setzt die Zaehler zurueck; ein negativer Zuwachs ist
  # also kein Fehler, sondern genau das -- dann wird nur neu verankert.
  # Ein negativer Zuwachs bleibt zusaetzlich abgefangen: faellt die Laufzeit
  # einmal nicht (Uhrenspruenge, fehlendes Feld), ist ein gesunkener Zaehler
  # trotzdem nur als Ruecksetzung erklaerbar und nie als Alarm.
  D_ISSUE=$(( ISSUE_NOW - ISSUE_PREV )); [ "$D_ISSUE" -lt 0 ] && D_ISSUE=0
  D_UNAUTH=$(( UNAUTH_NOW - UNAUTH_PREV )); [ "$D_UNAUTH" -lt 0 ] && D_UNAUTH=0
  D_HOOK=$(( HOOK_NOW - HOOK_PREV )); [ "$D_HOOK" -lt 0 ] && D_HOOK=0

  # #572: Der Zuwachs-Alarm auf D_UNAUTH kann NIE ausloesen, solange der
  # Begrenzer nicht scharf ist -- CT_CP_UNAUTH_WRITE_PER_MIN ist ab Werk leer.
  # Eine Regel, die nicht feuern kann, liest sich wie eine, die nichts findet.
  # Gemeldet wird deshalb der WECHSEL, nicht der Zustand: sonst kaeme die
  # gleiche Zeile alle zehn Minuten, obwohl das Ausschalten eine bewusste
  # Betreiberentscheidung sein darf. Bewusst eine eigene Datei -- die vier
  # Felder in $REF_FILE werden mit genau vier Variablen gelesen, ein fuenftes
  # landete stillschweigend in UP_PREV.
  ARM_FILE="$STATE_DIR/cp-unauth-armed"
  ARMED_PREV=$(cat "$ARM_FILE" 2>/dev/null || echo "unbekannt")
  if [ "$ARMED_NOW" != "$ARMED_PREV" ]; then
    case "$ARMED_NOW" in
      -1) ALARMS+=("Die laufende Control-Plane meldet nicht, ob der Flutschutz fuer unauthentisierte Schreibrouten scharf ist (Feld unauth_write_limit_per_min fehlt, Stand vor #572). Der Zaehler daneben ist damit nicht deutbar.") ;;
       0) ALARMS+=("Der Flutschutz fuer unauthentisierte Schreibrouten ist NICHT scharf (CT_CP_UNAUTH_WRITE_PER_MIN ungesetzt, #87/#572). Die 0 bei unauth_write_rate_limited bedeutet deshalb 'keine Kontrolle', nicht 'keine Fluten', und die Zuwachs-Regel unten kann nicht ausloesen. Das ist die Werkseinstellung und eine offene Betreiberentscheidung -- diese Meldung kommt einmal je Wechsel, nicht je Lauf.") ;;
       *) ALARMS+=("Der Flutschutz fuer unauthentisierte Schreibrouten ist jetzt scharf bei $ARMED_NOW Anfragen/IP/Minute (#87/#572). Ab jetzt ist der Zuwachs unten eine echte Aussage.") ;;
    esac
    printf '%s\n' "$ARMED_NOW" > "$ARM_FILE"
  fi

  # Schwellen: die Ratenbegrenzer duerfen vereinzelt greifen (ein hektischer
  # Client, ein Doppelklick) -- erst eine Haeufung im 10-Minuten-Fenster ist das
  # "sustained" aus dem Runbook. Der Webhook dagegen hat KEINE gutartige
  # Erklaerung im laufenden Betrieb: entweder ist das Geheimnis falsch
  # konfiguriert oder jemand faelscht. Deshalb Schwelle 1.
  [ "$D_ISSUE" -ge 20 ] && \
    ALARMS+=("$D_ISSUE abgewiesene /me/issue-Anfragen seit dem letzten Lauf (429) -- entweder laeuft ein Client Amok oder jemand probiert die Issue-Schnittstelle durch (#561).")
  [ "$D_UNAUTH" -ge 20 ] && \
    ALARMS+=("$D_UNAUTH abgewiesene unauthentisierte Schreibzugriffe seit dem letzten Lauf (429, #87) -- der Pro-IP-Begrenzer haelt gerade etwas zurueck.")
  [ "$D_HOOK" -ge 1 ] && \
    ALARMS+=("$D_HOOK Zahlungs-Webhook(s) mit ungueltiger Signatur abgewiesen (401) -- entweder ist das Webhook-Geheimnis falsch konfiguriert ODER jemand faelscht Webhooks. Beide Faelle brauchen eine Antwort; im Log der Control-Plane steht der Grund je Vorfall (#561).")
  printf '%s %s %s %s\n' "$ISSUE_NOW" "$UNAUTH_NOW" "$HOOK_NOW" "$UP_NOW" > "$REF_FILE"
elif [ -n "$CP_STATUS_JSON" ]; then
  # Gleiches Muster wie bei den Edge-Kennzahlen: eine Pruefung, die mangels
  # Feld nicht laufen kann, wird GESAGT. Sonst liest sich ihr Schweigen wie
  # "keine Abweisungen" -- und genau das war der Zustand vor #561.
  ALARMS+=("Die laufende Control-Plane liefert die Abweisungs-Zaehler auf /status nicht (Stand vor #561). 429-Haeufungen und Webhook-401er koennen deshalb NICHT geprueft werden -- kein Freispruch, sondern eine fehlende Pruefung. Abhilfe: Control-Plane neu ausrollen.")
fi

# --- 1. Läuft der Container überhaupt? -------------------------------------
if ! RUNNING=$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null); then
  ALARMS+=("Der Edge-Container '$CONTAINER' existiert nicht mehr.")
elif [ "$RUNNING" != "true" ]; then
  ALARMS+=("Der Edge-Container laeuft nicht (State.Running=$RUNNING).")
else
  RESTARTS=$(docker inspect -f '{{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo 0)
  PREV_FILE="$STATE_DIR/restarts"
  PREV=$(cat "$PREV_FILE" 2>/dev/null || echo "$RESTARTS")
  # Ein Rückgang bedeutet: der Container wurde neu erzeugt (Deploy) -- kein Alarm,
  # nur der neue Bezugspunkt. Ein Anstieg ist ein echter Absturz-Neustart.
  if [ "$RESTARTS" -gt "$PREV" ]; then
    ALARMS+=("Der Edge ist neu gestartet worden (Neustartzaehler $PREV -> $RESTARTS) -- ein Absturz, kein Deploy.")
  fi
  echo "$RESTARTS" > "$PREV_FILE"

  # --- 2..5 brauchen die Metrics/Health-Ebene ------------------------------
  # Ausfallrichtung: Wenn der Container LAEUFT, die Sonde aber nicht antwortet,
  # ist das ein Befund und kein Grund zu schweigen (#539/#541).
  HEALTH=$(docker exec "$CONTAINER" curl -fsS --max-time 5 "$METRICS/healthz" 2>&1 || echo "__UNREACHABLE__")
  if [ "$HEALTH" = "__UNREACHABLE__" ]; then
    ALARMS+=("Der Container laeuft, aber /healthz antwortet nicht -- der Prozess haengt vermutlich.")
  elif ! printf '%s' "$HEALTH" | grep -q "^ok"; then
    ALARMS+=("/healthz meldet einen Fehler: $(printf '%s' "$HEALTH" | head -c 300)")
  else
    # #573: Ein gruenes /healthz sagt jetzt, WORUEBER es gruen ist. Genau das wird
    # hier gebraucht: die beiden Broker sind fest verdrahtet, die Lauscher aber
    # melden sich selbst an. Faellt eine `expect_listener`-Zeile bei einem Umbau
    # weg, schrumpft die Gesundheitspruefung still -- der Lauscher bedient weiter,
    # nichts sieht falsch aus, und erst sein SPAETERER Tod loest dann keinen
    # Neustart mehr aus.
    #
    # Verglichen wird gegen den letzten Lauf, NICHT gegen eine hier gepflegte
    # Liste: eine solche Liste waere selbst die naechste Aufzaehlung, die altert.
    # Alarm nur beim SCHRUMPFEN -- Wachstum ist der Normalfall (ein Betreiber
    # schaltet CT_EDGE_BROWSER_LISTEN zu) und darf nicht stoeren.
    # `|| true` ist hier NICHT kosmetisch: unter `set -euo pipefail` liefert
    # `grep -v` bei leerer Eingabe Exit 1, die Zuweisung scheitert und das
    # GESAMTE Skript bricht ab -- ausgerechnet im interessanten Fall (ein Edge,
    # der die Schleifen nicht nennt). Alle nachfolgenden Pruefungen waeren dann
    # stillschweigend ausgefallen. Beim Trockenlauf aufgefallen, nicht im Kopf.
    LOOPS_NOW=$(printf '%s' "$HEALTH" | sed -n 's/.*checked: //p' | tr ',' '\n' \
                | sed 's/^ *//; s/ *$//' | grep -v '^$' | sort | tr '\n' '|' || true)
    LOOP_FILE="$STATE_DIR/healthz-loops"
    if [ -z "$LOOPS_NOW" ]; then
      # Kein "checked:"-Teil: entweder ein Edge vor #573 oder das Format hat sich
      # geaendert. Beides muss gesagt werden -- sonst liest sich das Fehlen der
      # Pruefung wie ihr Bestehen, und die Schrumpf-Erkennung waere ab sofort tot.
      if [ "$(cat "$LOOP_FILE" 2>/dev/null)" != "__KEINE__" ]; then
        ALARMS+=("/healthz nennt die geprueften Schleifen nicht (Edge vor #573 oder Format geaendert). Die Schrumpf-Erkennung des bewachten Satzes ist damit ausser Betrieb.")
        printf '__KEINE__\n' > "$LOOP_FILE"
      fi
    else
      LOOPS_PREV=$(cat "$LOOP_FILE" 2>/dev/null || echo "")
      if [ -n "$LOOPS_PREV" ] && [ "$LOOPS_PREV" != "__KEINE__" ] && [ "$LOOPS_PREV" != "$LOOPS_NOW" ]; then
        VERLOREN=$(comm -23 <(printf '%s' "$LOOPS_PREV" | tr '|' '\n' | grep -v '^$') \
                            <(printf '%s' "$LOOPS_NOW"  | tr '|' '\n' | grep -v '^$') | tr '\n' ' ')
        [ -n "${VERLOREN// /}" ] && \
          ALARMS+=("Der von /healthz bewachte Satz ist geschrumpft -- nicht mehr dabei: ${VERLOREN}. Diese Schleife(n) koennen den Container jetzt nicht mehr neu starten, wenn sie sterben (#573). Entweder wurde eine expect_listener-Registrierung entfernt oder ein Lauscher wurde auf 'advisory' herabgestuft.")
      fi
      printf '%s\n' "$LOOPS_NOW" > "$LOOP_FILE"
    fi
  fi

  MET=$(docker exec "$CONTAINER" curl -fsS --max-time 5 "$METRICS/metrics" 2>/dev/null || true)
  if [ -z "$MET" ]; then
    [ "$HEALTH" != "__UNREACHABLE__" ] && \
      ALARMS+=("/metrics liefert nichts, obwohl /healthz antwortet -- die Messwerte fehlen, also ist ab hier nichts geprueft.")
  else
    # 3. Park-Gauge (#522) -- und zwar als Aussage ueber LEICHEN, nicht ueber eine Anzahl.
    #
    # Der Zaehler allein kann "viele gesunde Parks" nicht von "der Reaper ist tot"
    # unterscheiden. Am 18.08. hat er deshalb falsch gemeldet: nach vier Deploys kurz
    # hintereinander parken alle Agenten gleichzeitig neu, der Zaehler stand bei 85 -- und
    # fiel in der Minute darauf auf 31, bei fliessenden Reaps. Die Meldung behauptete dabei
    # woertlich, der Reaper arbeite "vermutlich nicht mehr", waehrend er sichtbar raeumte.
    #
    # Was Leichen ausmacht, ist nicht die Hoehe, sondern der STILLSTAND: viele Parks UND
    # keine Reaps seit dem letzten Lauf. Genau das wird jetzt geprueft. Ein grosser Bestand
    # bei laufendem Reaper ist eine grosse Flotte, kein Fehler -- und umgekehrt faellt ein
    # Reaper-Ausfall auch dann auf, wenn er sich unter einem gewachsenen Bestand versteckt.
    #
    # Dazu dasselbe Anlauffenster wie bei den Diensten weiter unten: unmittelbar nach einem
    # Edge-Neustart ist ein Stau normal, und eine Messung darin sagt nichts.
    PARK=$(printf '%s' "$MET" | awk '/^ct_edge_tcp_fallback_parked /{print $2}' | head -1)
    REAPED=$(printf '%s' "$MET" | awk '/^ct_edge_tcp_fallback_reaped_total /{print $2}' | head -1)
    # #775: a direct liveness signal for the reaper tick loop itself, independent of
    # whether there happened to be anything to reap this tick -- exactly the ambiguity
    # the REAP_PREV heuristic below can't resolve on its own. A missing gauge means an
    # edge older than #775 (fall through to the old heuristic unchanged); a present,
    # small value is authoritative and overrides a flat reap counter.
    REAPER_TICK_AGO=$(printf '%s' "$MET" | awk '/^ct_edge_tcp_fallback_reaper_last_tick_seconds_ago /{print $2}' | head -1)
    PARK_AGE=$(( $(date +%s) - $(date -d "$(docker inspect -f '{{.State.StartedAt}}' "$CONTAINER" 2>/dev/null)" +%s 2>/dev/null || date +%s) ))
    REAP_FILE="$STATE_DIR/tcp-reaped"
    REAP_PREV=$(cat "$REAP_FILE" 2>/dev/null || echo "")
    if [ -n "${PARK:-}" ] && [ "${PARK%.*}" -gt "$PARK_MAX" ]; then
      if [ "$PARK_AGE" -lt "$SETTLE" ]; then
        log "Park-Gauge bei $PARK (Schwelle $PARK_MAX), aber der Edge lief erst ${PARK_AGE}s -- nach einem Neustart parken alle Agenten gleichzeitig neu. NICHT bewertet, kein Freispruch."
      elif [ -n "${REAPER_TICK_AGO:-}" ] && [ "${REAPER_TICK_AGO%.*}" -lt 120 ]; then
        log "Park-Gauge bei $PARK (Schwelle $PARK_MAX), Reap-Zaehler steht still, ABER der Reaper-Heartbeat tickte vor ${REAPER_TICK_AGO%.*}s -- Reaper lebt nachweislich, nur nichts zu raeumen. Keine Leichen (#775)."
      elif [ -n "$REAP_PREV" ] && [ "${REAPED%.*}" -le "$REAP_PREV" ]; then
        if [ -n "${REAPER_TICK_AGO:-}" ]; then
          ALARMS+=("Park-Gauge bei $PARK (Schwelle $PARK_MAX) UND seit dem letzten Lauf kein einziger Reap ($REAP_PREV -> ${REAPED%.*}) UND der Reaper-Heartbeat selbst ist ${REAPER_TICK_AGO%.*}s alt -- das ist die Leichen-Signatur, jetzt per Heartbeat bestaetigt: der TCP-Park-Reaper raeumt nicht mehr (#522/#775).")
        else
          ALARMS+=("Park-Gauge bei $PARK (Schwelle $PARK_MAX) UND seit dem letzten Lauf kein einziger Reap ($REAP_PREV -> ${REAPED%.*}) -- das ist die Leichen-Signatur: der TCP-Park-Reaper raeumt nicht mehr (#522). Kein Heartbeat-Gauge vorhanden (Edge aelter als #775) -- Redeploy wuerde eine sichere Unterscheidung ermoeglichen.")
        fi
      elif [ -z "$REAP_PREV" ]; then
        log "Park-Gauge bei $PARK (Schwelle $PARK_MAX); ob Reaps fliessen, ist erst ab dem naechsten Lauf entscheidbar (kein Vorwert)."
      else
        log "Park-Gauge bei $PARK (Schwelle $PARK_MAX), aber die Reaps fliessen ($REAP_PREV -> ${REAPED%.*}) -- grosse Flotte, keine Leichen."
      fi
    fi
    [ -n "${REAPED:-}" ] && printf '%s\n' "${REAPED%.*}" > "$REAP_FILE"

    # 5. Broker-Loop-Stillstand; #539 unterscheidet dabei "nie vorgesehen" von
    #    "vorgesehen, aber nie angelaufen" -- beides steht in den Gauges.
    NOW=$(date +%s)
    # Ein Edge, der das #539-Gauge nicht kennt, ist aelter als der Fix. Ohne diese
    # Pruefung liefe die Schleife unten in `EXP=0` = "nicht vorgesehen" und bliebe
    # still -- ein Waechterzweig, der nicht feuern KANN, sieht aus wie einer, der
    # nichts findet. Genau die Verwechslung, gegen die #539 gebaut wurde.
    if ! grep -q "^ct_edge_channel_broker_loop_expected_since_seconds" <<< "$MET"; then
      ALARMS+=("Der laufende Edge kennt das Gauge 'expected_since' nicht (Stand vor #539). Der Waechter kann einen nie angelaufenen Broker-Loop deshalb NICHT erkennen -- das ist kein Freispruch, sondern eine fehlende Pruefung. Abhilfe: Edge neu ausrollen.")
    fi
    for LOOP in relay rendezvous; do
      LAST=$(printf '%s' "$MET" | awk -v l="$LOOP" '$0 ~ "^ct_edge_channel_broker_loop_last_seen_seconds\\{loop=\""l"\"\\}" {print $2}' | head -1)
      EXP=$(printf '%s' "$MET" | awk -v l="$LOOP" '$0 ~ "^ct_edge_channel_broker_loop_expected_since_seconds\\{loop=\""l"\"\\}" {print $2}' | head -1)
      [ -n "${LAST:-}" ] || continue
      LAST=${LAST%.*}; EXP=${EXP:-0}; EXP=${EXP%.*}
      if [ "$LAST" -gt 0 ]; then
        AGE=$(( NOW - LAST ))
        [ "$AGE" -gt "$BEAT_MAX_AGE" ] && \
          ALARMS+=("Broker-Loop '$LOOP' haengt: letzter Schlag vor ${AGE}s (Grenze ${BEAT_MAX_AGE}s). Channel-Joins ueber diesen Transport bleiben stehen.")
      elif [ "$EXP" -gt 0 ] && [ $(( NOW - EXP )) -gt "$BEAT_MAX_AGE" ]; then
        ALARMS+=("Broker-Loop '$LOOP' ist vorgesehen, aber nie angelaufen (seit $(( NOW - EXP ))s) -- vermutlich belegter Port oder Zertifikatsproblem beim Start (#539).")
      fi
    done
  fi

  # 3b. Restlaufzeit der Leaf-Zertifikate (#1041). Der Edge rotiert sie nicht im
  #     Prozess; ohne diese Pruefung faellt ein ueber 90 Tage laufender Edge erst auf,
  #     wenn alle Clients gleichzeitig abgewiesen werden.
  CERT_ALARM=$(edge_cert_alarm "$MET" "$CERT_MIN_DAYS")
  [ -z "$CERT_ALARM" ] || ALARMS+=("$CERT_ALARM")

  # 4. refused-111-Signatur (#522). Nur das jüngste Fenster ansehen: die Zeilen
  #    sind der Beleg fuer eine Auslieferung an einen toten Park.
  #    Gleiches Anlauffenster wie bei Check 3 (PARK_AGE): unmittelbar nach einem
  #    Edge-Neustart loggt der Prozess selbst ein paar generische
  #    "Connection refused (os error 111)"-Zeilen (Client-Abort waehrend des
  #    eigenen Hochfahrens, nicht park-bezogen) -- 2026-09-09 real als Fehlalarm
  #    beobachtet, zwei Zeilen exakt bei StartedAt+0.5s.
  # Nicht nur "gerade eben neu gestartet" ausklammern, sondern das Anlauffenster
  # aus dem 15-Minuten-Suchfenster HERAUSSCHNEIDEN, egal wie lange der Edge
  # inzwischen schon laeuft -- sonst zaehlen Zeilen aus dem Anlaufen noch bis zu
  # 15 Minuten nach dem Neustart mit (PARK_AGE allein wuerde das nur fuer die
  # ersten $SETTLE Sekunden abdecken).
  STARTED_EPOCH=$(date -d "$(docker inspect -f '{{.State.StartedAt}}' "$CONTAINER" 2>/dev/null)" +%s 2>/dev/null || echo 0)
  SETTLE_END_EPOCH=$(( STARTED_EPOCH > 0 ? STARTED_EPOCH + SETTLE : 0 ))
  FIFTEEN_MIN_AGO_EPOCH=$(( $(date +%s) - 900 ))
  REFUSED_SINCE_EPOCH=$(( SETTLE_END_EPOCH > FIFTEEN_MIN_AGO_EPOCH ? SETTLE_END_EPOCH : FIFTEEN_MIN_AGO_EPOCH ))
  # `--since` nimmt einen Unix-Zeitstempel OHNE fuehrendes "@" (Docker 29: `invalid value for
  # "since"`). Mit dem "@" scheiterte der Aufruf jedes Mal, die Fehlermeldung ging an grep und
  # der Zaehler blieb 0 -- der Alarm war tot. Ein Fehlschlag von `docker logs` ist jetzt selbst
  # ein Befund und kein Freispruch.
  if REFUSED_LOGS=$(docker logs --since "${REFUSED_SINCE_EPOCH}" "$CONTAINER" 2>&1); then
    REFUSED=$(printf '%s\n' "$REFUSED_LOGS" | grep -ciE "os error 111|connection refused|no live park" || true)
    [ "${REFUSED:-0}" -gt 0 ] && \
      ALARMS+=("$REFUSED Zeile(n) mit der refused-111-Signatur in den letzten 15 Minuten (Basiswert 0) -- Browser-Auslieferung an einen toten Park (#522).")
  else
    ALARMS+=("refused-111-Pruefung nicht moeglich: docker logs schlug fehl ($(printf '%s' "$REFUSED_LOGS" | head -c 160)) -- ohne diese Pruefung bleibt eine tote Edge-zu-Agent-Strecke unbemerkt (#522).")
  fi

  # 5. Saettigung der Join-Straftabelle (#551). Das Runbook schreibt vor, auf das
  #    VERHAELTNIS zu alarmieren und nicht auf den Shed-Zaehler -- der bleibt in
  #    genau dem Fall bei null, den man fangen will: Verteilt sich ein Sturm auf
  #    mehr Quellen als die Tabelle fasst, verdraengt sie aelteste zuerst, keine
  #    IP erreicht je ihr Budget, und die Abwehr greift nie. Bis hierher stand
  #    diese Vorschrift nur in der Doku; sie hatte keinen Durchsetzer.
  #    (#984: nur bewertet, wenn /metrics ueberhaupt etwas geliefert hat -- sonst
  #    faellt ein blosses Erreichbarkeits-Problem faelschlich in den "Gauge
  #    unbekannt, Redeploy"-Zweig statt in die bereits vorhandene Meldung oben.)
  if [ -n "$MET" ]; then
    TRACKED=$(printf '%s' "$MET" | awk '/^ct_edge_channel_join_penalty_tracked_ips / {print $2}' | head -1)
    TRACKED_MAX=$(printf '%s' "$MET" | awk '/^ct_edge_channel_join_penalty_tracked_ips_max / {print $2}' | head -1)
    TRACKED=${TRACKED%.*}; TRACKED_MAX=${TRACKED_MAX%.*}
    if [ -n "${TRACKED:-}" ] && [ "${TRACKED_MAX:-0}" -gt 0 ]; then
      # Ganzzahlig gerechnet (kein bc auf diesem Host): 10*belegt >= 9*Kapazitaet.
      if [ $(( TRACKED * 10 )) -ge $(( TRACKED_MAX * 9 )) ]; then
        ALARMS+=("Join-Straftabelle zu $(( TRACKED * 100 / TRACKED_MAX ))% belegt ($TRACKED/$TRACKED_MAX) -- an der Obergrenze verdraengt sie aelteste Eintraege, keine Quell-IP erreicht mehr ihr Budget, und die Pro-IP-Strafe greift dann gar nicht. Ein hoher Wert ist hier eine Warnung, keine Beruhigung (#551).")
      fi
    else
      # Gleiches Muster wie beim #539-Gauge oben: eine Pruefung, die mangels
      # Kennzahl nicht laufen kann, wird GESAGT und nicht verschwiegen -- sonst
      # liest sich ihr Schweigen wie ein Bestehen.
      ALARMS+=("Der laufende Edge kennt 'ct_edge_channel_join_penalty_tracked_ips' nicht (Stand vor #551). Die Saettigung der Join-Straftabelle kann deshalb NICHT geprueft werden -- kein Freispruch, sondern eine fehlende Pruefung. Abhilfe: Edge neu ausrollen.")
    fi
  fi

  # 6. Tote Lauscher, die sich NICHT selbst heilen.
  #    /healthz deckt die gesundheitsentscheidenden Lauscher ab: faellt einer
  #    aus, wird der Container neu gestartet. Genau deshalb braucht er von hier
  #    keine Mail. Der :80-Redirect ist bewusst NICHT gesundheitsentscheidend
  #    (ein verlorener Bequemlichkeits-Redirect rechtfertigt keinen Abriss aller
  #    lebenden Tunnel) -- und damit ist der Waechter der einzige, der seinen
  #    Ausfall je bemerkt. Ein Signal ohne Verbraucher waere hier dasselbe
  #    Schweigen wie vorher, nur mit mehr Kennzahlen.
  #
  #    Kriterium: erwartet (expected_since>0) und nie gesehen (last_seen==0).
  #    Das ist genau die Signatur eines fehlgeschlagenen Bind.
  #    (#984: gleiche Begruendung wie bei Check 5 oben -- nur bewertet, wenn
  #    $MET ueberhaupt etwas enthaelt.)
  if [ -n "$MET" ]; then
    ADVISORY=$(printf '%s' "$MET" | awk '
      /^ct_edge_listener_loop_health_gating\{/ {
        # $NF und nicht $2: die Lauscher-Namen enthalten Leerzeichen (":80 redirect"),
        # damit ist $2 ein Namensfragment und nicht der Wert. Genau daran ist die
        # erste Fassung dieser Regel still vorbeigelaufen.
        if ($NF == 0) { match($0, /listener="[^"]*"/); adv[substr($0, RSTART+10, RLENGTH-11)] = 1 }
      }
      /^ct_edge_listener_loop_expected_since_seconds\{/ {
        match($0, /listener="[^"]*"/); exp_[substr($0, RSTART+10, RLENGTH-11)] = $NF
      }
      /^ct_edge_listener_loop_last_seen_seconds\{/ {
        match($0, /listener="[^"]*"/); seen[substr($0, RSTART+10, RLENGTH-11)] = $NF
      }
      END { for (l in adv) if (exp_[l] > 0 && seen[l] == 0) print l }')
    if [ -n "${ADVISORY:-}" ]; then
      while IFS= read -r l; do
        [ -n "$l" ] || continue
        ALARMS+=("Lauscher '$l' wurde erwartet, ist aber nie angelaufen (fehlgeschlagener Bind). Er ist absichtlich NICHT gesundheitsentscheidend, also startet sich der Container deswegen NICHT neu -- diese Mail ist die einzige Meldung, die es dazu gibt.")
      done <<< "$ADVISORY"
    elif ! grep -q "^ct_edge_listener_loop_health_gating" <<< "$MET"; then
      ALARMS+=("Der laufende Edge kennt 'ct_edge_listener_loop_health_gating' nicht. Nicht-gesundheitsentscheidende Lauscher (z.B. der :80-Redirect) koennen deshalb NICHT geprueft werden -- kein Freispruch, sondern eine fehlende Pruefung. Abhilfe: Edge neu ausrollen.")
    fi
  fi
fi

# --- 6. Die Dienste selbst -------------------------------------------------
# Warum das hier dazugehoert: Alles oben prueft den PROZESS. Genau die Ausfaelle,
# die diesen Betrieb bisher getroffen haben, liessen den Edge gesund und die
# Tunnel tot -- der verlorene Hostname-Anspruch (#502), Agenten mit
# zwischengespeicherter Edge-IP nach einem Recreate, eine fehlgeschlagene
# Rehydrierung. In all diesen Faellen haette dieser Waechter "Edge in Ordnung"
# gemeldet, waehrend die Seiten nicht erreichbar waren. Ein Waechter, der nur den
# Prozess kennt, prueft nicht das, wofuer es die Anlage gibt.
SITES="${CT_WATCH_SITES:-sort=200 help=200 llm-34a13a96=200 game2048=200 a2a-demo=200 auction-demo=200 cookbook=200 flappy-demo=200 devsystem-demo=302}"
# The zone is the deployment's own portal host (environment, else .env); no operator's domain as a default.
ZONE="${CT_WATCH_ZONE:-$(operator_value PORTAL_PUBLIC_HOST "$ENVFILE")}"
if [ -z "$ZONE" ]; then
  ALARMS+=("CT_WATCH_ZONE und PORTAL_PUBLIC_HOST sind nicht gesetzt (Umgebung oder $ENVFILE): die Dienstpruefung kennt keine Adressen und ist UNGEPRUEFT.")
  SITES=""
fi
# SETTLE moved to the top config block (#599) -- was here, now defined before its
# earlier use in the Park-Gauge check.
# Vollstaendige URLs, die keine Demo-Subdomain sind -- und die beiden wichtigsten
# Adressen ueberhaupt: das Portal (das Produkt selbst) und die Realm-Auskunft von
# Keycloak. Letztere ist mit Bedacht die Realm-URL und nicht die Startseite: am
# 16.08. lag die Auth-Ebene ~6 Minuten, weil die Realm-Importdatei den Start
# verhinderte -- ein Zustand, in dem Keycloak durchaus antworten kann, der Realm
# aber fehlt. Ohne diese beiden Zeilen haette der Waechter jenen Ausfall nicht
# gesehen (die Liste oben enthaelt nur die Demo-Tunnel).
URLS="${CT_WATCH_URLS:-${ZONE:+https://$ZONE/=200 https://auth.$ZONE/realms/ct-demo=200}}"

# Nur die kanonischen Namen aus dem Runbook -- Kurznamen wie `llm` haben keinen
# DNS-Eintrag, und ein "konnte nicht aufloesen" darauf waere ein Falschalarm
# (zweimal am 15.08. passiert).
SITES_CHECKED=0
if [ -n "${RUNNING:-}" ] && [ "$RUNNING" = "true" ]; then
  STARTED=$(docker inspect -f '{{.State.StartedAt}}' "$CONTAINER" 2>/dev/null || true)
  AGE=$(( $(date +%s) - $(date -d "${STARTED:-now}" +%s 2>/dev/null || date +%s) ))
  if [ "$AGE" -lt "$SETTLE" ]; then
    # Uebersprungen -- und das wird GESAGT. Nach einem Deploy brauchen die Tunnel
    # rund 25-45 s zur Rehydrierung; eine Messung darin erzeugt einen Falschalarm.
    # Schweigen waere hier aber schlimmer als der Falschalarm, weil es sich wie
    # "geprueft und in Ordnung" liest.
    log "Dienste NICHT geprueft: der Edge lief erst ${AGE}s (Rehydrierung bis ~${SETTLE}s) -- das ist kein Freispruch"
  else
    # Eine gemeinsame Liste "url=code", damit Demo-Tunnel und Kernadressen durch
    # denselben Pruef- und Nachfass-Pfad laufen (zwei Schleifen driften auseinander).
    TARGETS=""
    for ENTRY in $SITES; do
      TARGETS="$TARGETS https://${ENTRY%%=*}.$ZONE/=${ENTRY##*=}"
    done
    TARGETS="$TARGETS $URLS"
    # Wieviele Adressen SOLLTEN geprueft werden. Unten wird mitgezaehlt, wieviele
    # es tatsaechlich wurden, und beides muss uebereinstimmen.
    #
    # Anlass: dieser Waechter meldete "Edge in Ordnung (Dienste geprueft: 0)" mit
    # Exit 0, wenn die Liste zu nichts ausgewertet wurde -- ein Lauf, der NICHTS
    # geprueft hat, las sich exakt wie ein sauberer. Fuer das Deploy-Fenster wird
    # genau dieser Fall weiter oben schon ausdruecklich gesagt ("kein Freispruch");
    # ausserhalb davon fehlte er. Ein leerer Vorgabewert ist durch `:-` abgedeckt,
    # eine Liste aus Leerraum nicht -- und ebensowenig ein kuenftiger Tippfehler in
    # der Zerlegung, der still Eintraege verschluckt.
    TARGETS_EXPECTED=0
    for _E in $TARGETS; do TARGETS_EXPECTED=$((TARGETS_EXPECTED + 1)); done

    DOWN=""
    for ENTRY in $TARGETS; do
      URL="${ENTRY%=*}"; WANT="${ENTRY##*=}"
      # `curl -w '%{http_code}'` gibt bei einem Verbindungsfehler bereits "000" aus. Ein
      # zusaetzliches `|| echo 000` haengte ein zweites an ("000000") -- die Einstufung
      # unten fand darin ihr Muster nicht mehr und riet falsch. Beim ersten Probelauf so
      # aufgefallen.
      GOT=$(curl -s -o /dev/null -w '%{http_code}' --max-time 12 "$URL" 2>/dev/null || true)
      [ -n "$GOT" ] || GOT=000
      [ "$GOT" = "$WANT" ] || DOWN="$DOWN $URL:$GOT(erwartet $WANT)"
      SITES_CHECKED=$((SITES_CHECKED + 1))
    done
    # Zweiter Durchgang mit echtem Abstand statt einer Salve: eine Momentaufnahme
    # unterscheidet einen Aussetzer nicht von einem Ausfall, und dichtes Nachfassen
    # hat am 15.08. einen 70-Prozent-Ausfall komplett verdeckt. Nur was BEIDE Male
    # faellt, ist ein Alarm.
    if [ -n "$DOWN" ]; then
      sleep 30
      STILL=""
      for ENTRY in $TARGETS; do
        URL="${ENTRY%=*}"; WANT="${ENTRY##*=}"
        case "$DOWN" in *" $URL:"*) ;; *) continue;; esac
        GOT=$(curl -s -o /dev/null -w '%{http_code}' --max-time 12 "$URL" 2>/dev/null || true)
        [ -n "$GOT" ] || GOT=000
        [ "$GOT" = "$WANT" ] || STILL="$STILL $URL:$GOT(erwartet $WANT)"
      done
      if [ -n "$STILL" ]; then
        # Der Hinweis muss zur Sache passen. Ein ausgefallener Demo-Tunnel und eine
        # ausgefallene Kernadresse haben nichts miteinander zu tun, und ein Text, der
        # bei einem Keycloak-Ausfall nach dem Hostname-Anspruch suchen laesst, schickt
        # den Betreiber in die falsche Richtung -- schlechter als gar kein Hinweis.
        HINT=""
        for U in $URLS; do
          case "$STILL" in *" ${U%=*}:"*) HINT="Betroffen ist eine KERNADRESSE (Portal bzw. Keycloak-Realm), nicht ein Demo-Tunnel: zuerst Keycloak-Start und Realm-Import pruefen (eine unbrauchbare Realm-Datei verhindert den Start).";; esac
        done
        # Der Hinweis muss zur ART des Fehlschlags passen, nicht nur zur Adresse.
        # Am 17.08. schlug der Waechter zum ersten Mal echt an (llm-34a13a96 lieferte
        # zweimal 500) und riet zu "verlorener Hostname-Anspruch / veraltete Edge-IP /
        # fehlgeschlagene Rehydrierung" -- lauter Ursachen, die eine 000 erzeugen und
        # niemals eine 500. Eine 5xx heisst das Gegenteil: der Tunnel HAT zugestellt,
        # und der Origin dahinter hat mit einem Fehler geantwortet. Wer daraufhin am
        # Tunnel sucht, sucht an der falschen Stelle.
        case "$STILL" in
          *":000("*)
            HINT="$HINT${HINT:+ }Mindestens ein Ziel antwortet gar nicht (000): das ist die Transportebene — verlorener Hostname-Anspruch, ein Agent mit veralteter Edge-IP, oder eine fehlgeschlagene Rehydrierung." ;;
        esac
        case "$STILL" in
          *":5"[0-9][0-9]"("*)
            HINT="$HINT${HINT:+ }Mindestens ein Ziel antwortet mit 5xx: der Tunnel hat ZUGESTELLT und der Origin dahinter meldet einen Fehler. Nicht am Tunnel suchen, sondern beim Dienst hinter dem Agenten (er gehoert oft einem Peer, nicht diesem Host)." ;;
        esac
        # Alles andere (z. B. 302 statt 200) ist weder Transport noch Origin-Fehler,
        # sondern meist eine Gate-/Weiterleitungsaenderung.
        case "$STILL" in
          *":000("*|*":5"[0-9][0-9]"("*) ;;
          *) HINT="$HINT${HINT:+ }Der Code weicht ab, ist aber weder 000 noch 5xx — meist eine geaenderte Weiterleitung oder ein Login-Gate; erwarteten Wert in CT_WATCH_SITES pruefen." ;;
        esac
        ALARMS+=("Dienste nicht erreichbar (zweimal im Abstand von 30s geprueft):$STILL. ${HINT:-Der Edge selbst laeuft.}")
      else
        log "voruebergehender Aussetzer, beim zweiten Durchgang wieder erreichbar:$DOWN"
      fi
    fi
    # Die Deckungspruefung: hat der Durchlauf ueberhaupt das geprueft, was er
    # pruefen sollte? Das Ergebnis "alles in Ordnung" ist nur so viel wert wie die
    # Zahl der Adressen dahinter.
    if [ "$SITES_CHECKED" -ne "$TARGETS_EXPECTED" ]; then
      ALARMS+=("Die Dienstpruefung hat $SITES_CHECKED von $TARGETS_EXPECTED Adressen geprueft. Eine Abweichung heisst, dass die Liste nicht zu dem ausgewertet wurde, was sie soll -- das Ergebnis dieses Laufs traegt nicht. Listen: CT_WATCH_SITES / CT_WATCH_URLS.")
    elif [ "$TARGETS_EXPECTED" -eq 0 ]; then
      ALARMS+=("Die Dienstpruefung hatte NICHTS zu pruefen (leere Liste). Kein Freispruch, sondern eine ausgefallene Pruefung -- CT_WATCH_SITES/CT_WATCH_URLS pruefen.")
    fi
  fi
fi

# --- Plattenplatz ---------------------------------------------------------------
# 2026-12-21: Die Platte des Einzelhosts stand kurz bei 462 MB frei (alte Images und
# Build-Cache). Voll heisst: SQLite der CP und Docker-Logs schreiben nicht mehr, Builds
# und Image-Pulls scheitern mitten im Rollout. Geprueft werden / und Dockers Datenwurzel
# (oft dasselbe Dateisystem, dann nur einmal). Prozent wird auf ganze Zahl gerundet, damit
# die Mail-Daempfung unten nicht bei jedem Lauf eine "neue" Meldung sieht.
DISK_MIN_PCT="${CT_WATCH_DISK_MIN_FREE_PCT:-15}"
DISK_PATHS="/ $(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)"
DISK_SEEN=""
for dp in $DISK_PATHS; do
  [ -e "$dp" ] || continue
  read -r dfs dsize davail < <(df -Pk "$dp" 2>/dev/null | awk 'NR==2 {print $1, $2, $4}') || true
  [ -n "${dsize:-}" ] && [ "$dsize" -gt 0 ] || { ALARMS+=("Plattenplatz fuer '$dp' konnte NICHT geprueft werden (df ohne Ergebnis) -- kein Freispruch."); continue; }
  case " $DISK_SEEN " in *" $dfs "*) continue ;; esac
  DISK_SEEN="$DISK_SEEN $dfs"
  dpct=$(( davail * 100 / dsize ))
  if [ "$dpct" -lt "$DISK_MIN_PCT" ]; then
    ALARMS+=("Plattenplatz knapp: '$dp' ($dfs) hat nur noch ${dpct} % frei ($(( davail / 1048576 )) GiB), Schwelle ${DISK_MIN_PCT} % (CT_WATCH_DISK_MIN_FREE_PCT). Zuerst ungenutzte Images und Build-Cache pruefen (docker system df).")
  fi
done

if [ "${#ALARMS[@]}" -eq 0 ]; then
  log "Edge in Ordnung (Dienste geprueft: $SITES_CHECKED)"
  rm -f "$STATE_DIR/last-alarm"
  exit 0
fi

BODY=$(printf '%s\n' "${ALARMS[@]}")
log "ALARM: $(printf '%s' "$BODY" | tr '\n' ' ')"

# Wiederholungen dämpfen: dieselbe Meldung nicht alle 10 Minuten erneut senden.
# Der Alarm bleibt im Log und im Exit-Code -- gedämpft wird nur die Mail.
SIG=$(printf '%s' "$BODY" | cksum | awk '{print $1}')
LAST_FILE="$STATE_DIR/last-alarm"
if [ -r "$LAST_FILE" ]; then
  read -r LAST_SIG LAST_TS < "$LAST_FILE" || true
  if [ "${LAST_SIG:-}" = "$SIG" ] && [ $(( $(date +%s) - ${LAST_TS:-0} )) -lt $(( RENOTIFY_H * 3600 )) ]; then
    log "(gleiche Meldung wie zuletzt, Mail unterdrueckt bis ${RENOTIFY_H}h vergangen sind)"
    exit 1
  fi
fi
echo "$SIG $(date +%s)" > "$LAST_FILE"

if [ -z "$TO" ]; then
  log "Warnung: CADS_RECOVERY_TO ist nicht gesetzt (Umgebung oder $ENVFILE) -- der Alarm bleibt bei dieser Logzeile"
elif [ -r "$ENVFILE" ]; then
  # `|| true`: a key absent from .env must reach the fallbacks below (Python's `SMTP_PORT or 465`,
  # the explicit error text), not end the script under `set -eo pipefail` (#946).
  SMTP_HOST=$(grep -E '^KC_SMTP_HOST=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_PORT=$(grep -E '^KC_SMTP_PORT=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_USER=$(grep -E '^KC_SMTP_USER=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_PASS=$(grep -E '^KC_SMTP_PASSWORD=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  SMTP_FROM=$(grep -E '^KC_SMTP_FROM=' "$ENVFILE" | cut -d= -f2- | tr -d '"' || true)
  export SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS SMTP_FROM TO BODY
  python3 - <<'PY' || log "Warnung: Mailversand fehlgeschlagen"
import os, smtplib, ssl
from email.message import EmailMessage
m = EmailMessage()
m["From"] = os.environ["SMTP_FROM"]; m["To"] = os.environ["TO"]
m["Subject"] = "CADS-Tunnel: Edge meldet eine Stoerung"
m.set_content(
    os.environ["BODY"] + "\n\n"
    "Geprueft wird der laufende Edge (Containerzustand, /healthz, Messwerte, Log-Signaturen).\n"
    "Diese Meldung wiederholt sich fruehestens nach 6 Stunden, solange sich nichts aendert.\n\n"
    "Nachsehen:\n"
    "  docker logs --tail 200 ct-selfhost-edge-1\n"
    "  docker exec ct-selfhost-edge-1 curl -s localhost:9600/healthz\n"
    "  tail /var/tmp/cads-edge-watch/cron.log\n"
)
port = int(os.environ.get("SMTP_PORT") or 465)
ctx = ssl.create_default_context()
s = smtplib.SMTP_SSL(os.environ["SMTP_HOST"], port, context=ctx, timeout=30) if port == 465 else smtplib.SMTP(os.environ["SMTP_HOST"], port, timeout=30)
if port != 465: s.starttls(context=ctx)
s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"]); s.send_message(m); s.quit()
print("Alarm-Mail gesendet")
PY
fi
exit 1
