#!/usr/bin/env bash
# Test (#1041): edge-watch.sh alarmiert, wenn die Leaf-Zertifikate des Edge in
# weniger als 14 Tagen ablaufen (oder abgelaufen sind), und schweigt davon sonst.
# Docker/curl sind Shims; kein Netz, kein Container.
#   bash scripts/edge-watch-cert.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

mkdir -p "$T/bin" "$T/state" "$T/src"
cat > "$T/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  inspect) case "$*" in
      *State.Running*) echo true;; *RestartCount*) echo 0;; *StartedAt*) echo 2020-01-01T00:00:00Z;; esac;;
  exec) case "$*" in
      *healthz*) echo "ok (checked: relay, rendezvous)";; *metrics*) cat "$METFILE";; esac;;
  info|logs) :;;
esac
exit 0
SH
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
case "$*" in *readyz*) printf 200;; *) exit 22;; esac
SH
chmod +x "$T/bin/docker" "$T/bin/curl"

run_watch() { # run_watch <metrics-datei>  -> Ausgabe in $T/out
  METFILE="$1" PATH="$T/bin:$PATH" CT_EDGE_WATCH_STATE="$T/state" CADS_TUNNEL_SRC="$T/src" \
    CT_WATCH_ZONE=zone.example CT_WATCH_SITES="" CT_WATCH_URLS="" CT_WATCH_SETTLE_SECS=1 bash "$HERE/edge-watch.sh" >"$T/out" 2>&1
}
mkmet() { # mkmet <datei> <sekunden|->
  { echo "ct_edge_active_tunnels 1"
    [ "$2" = "-" ] || echo "ct_edge_leaf_cert_seconds_left $2"; } > "$1"
}
D=86400
mkmet "$T/m90" $((90*D)); mkmet "$T/m13" $((13*D+100)); mkmet "$T/m14" $((14*D+100))
mkmet "$T/mneg" -3600; mkmet "$T/mold" -

run_watch "$T/m90"
check "90 Tage Restlaufzeit: kein Zertifikatsalarm" bash -c '! grep -q "Leaf-Zertifikate" "$1"' _ "$T/out"
run_watch "$T/m14"
check "14 Tage + x: kein Alarm (Schwelle ist < 14 Tage)" bash -c '! grep -q "Leaf-Zertifikate" "$1"' _ "$T/out"
rm -f "$T/state/last-alarm"
run_watch "$T/m13"
check "13 Tage: Alarm mit Tagen und Handlungsanweisung" bash -c 'grep -q "ALARM:.*laufen in 13 Tag(en) ab" "$1" && grep -q "neu starten" "$1"' _ "$T/out"
check "13 Tage: Exit-Weg ist Alarm (Logzeile ALARM)" grep -q "ALARM:" "$T/out"
run_watch "$T/m13"
check "gleicher Alarm: Mail-Daempfung greift (gleiche Meldung)" grep -q "gleiche Meldung wie zuletzt" "$T/out"
rm -f "$T/state/last-alarm"
run_watch "$T/mneg"
check "abgelaufen: Alarm 'ABGELAUFEN'" grep -q "ABGELAUFEN" "$T/out"
rm -f "$T/state/last-alarm"
run_watch "$T/mold"
check "Gauge fehlt (alter Edge): fehlende Pruefung wird gemeldet" grep -q "kennt 'ct_edge_leaf_cert_seconds_left' nicht" "$T/out"
run_watch "$T/m90"
CT_EDGE_CERT_MIN_DAYS=100 METFILE="$T/m90" PATH="$T/bin:$PATH" CT_EDGE_WATCH_STATE="$T/state" CADS_TUNNEL_SRC="$T/src" \
  CT_WATCH_ZONE=zone.example CT_WATCH_SITES="" CT_WATCH_URLS="" CT_WATCH_SETTLE_SECS=1 bash "$HERE/edge-watch.sh" >"$T/out" 2>&1
check "Schwelle per CT_EDGE_CERT_MIN_DAYS einstellbar" grep -q "Schwelle 100 Tage" "$T/out"

# --- AP-07: die Zone ist kein Betreiberwert mit Vorgabe
rm -f "$T/state/last-alarm"
METFILE="$T/m90" PATH="$T/bin:$PATH" CT_EDGE_WATCH_STATE="$T/state" CADS_TUNNEL_SRC="$T/src" CT_WATCH_SETTLE_SECS=999999999 \
  bash "$HERE/edge-watch.sh" >"$T/out" 2>&1
check "Zone weder gesetzt noch in der .env: Alarm nennt CT_WATCH_ZONE und PORTAL_PUBLIC_HOST" grep -q "CT_WATCH_ZONE und PORTAL_PUBLIC_HOST sind nicht gesetzt" "$T/out"
check "... und keine fremde Adresse wurde geprueft" bash -c '! grep -q "bunsenbrenner" "$1"' _ "$T/out"
rm -f "$T/state/last-alarm"; mkdir -p "$T/src/docker/deploy"; echo "PORTAL_PUBLIC_HOST=portal.example" > "$T/src/docker/deploy/.env"
METFILE="$T/m90" PATH="$T/bin:$PATH" CT_EDGE_WATCH_STATE="$T/state" CADS_TUNNEL_SRC="$T/src" CT_WATCH_SETTLE_SECS=999999999 CT_WATCH_SITES="" \
  bash "$HERE/edge-watch.sh" >"$T/out" 2>&1   # SETTLE hoch: die Adressen selbst werden hier nicht abgefragt (kein Nachfass-Warten)
check "Zone aus PORTAL_PUBLIC_HOST der .env: kein Alarm wegen fehlender Zone" bash -c '! grep -q "CT_WATCH_ZONE und PORTAL_PUBLIC_HOST sind nicht gesetzt" "$1"' _ "$T/out"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; cat "$T/out" | head -20; exit 1; }
