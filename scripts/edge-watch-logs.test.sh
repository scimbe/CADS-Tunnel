#!/usr/bin/env bash
# Test: die refused-111-Pruefung von edge-watch.sh ruft `docker logs --since` mit einem Zeitstempel
# auf, den Docker annimmt (ohne "@"), zaehlt die Signatur und meldet einen Fehlschlag von
# `docker logs` als Befund. Der docker-Shim lehnt ein "--since" ab, das kein reiner Unix-
# Zeitstempel ist -- wie der echte Daemon (Docker 29: `invalid value for "since"`).
#   bash scripts/edge-watch-logs.test.sh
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
      *healthz*) echo "ok (checked: relay, rendezvous)";; *metrics*) echo "ct_edge_active_tunnels 1"; echo "ct_edge_leaf_cert_seconds_left 9999999";; esac;;
  logs)
    since=""; while [ $# -gt 0 ]; do [ "$1" = "--since" ] && since="$2"; shift; done
    case "$since" in
      ""|*[!0-9]*) echo "invalid value for \"since\": failed to parse value as time or duration: \"$since\"" >&2; exit 1;;
    esac
    [ "${LOGFAIL:-0}" = 1 ] && { echo "Error response from daemon: boom" >&2; exit 1; }
    cat "$LOGFILE";;
  info) :;;
esac
exit 0
SH
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
case "$*" in *readyz*) printf 200;; *) exit 22;; esac
SH
chmod +x "$T/bin/docker" "$T/bin/curl"
run_watch() { rm -f "$T/state/last-alarm"
  PATH="$T/bin:$PATH" CT_EDGE_WATCH_STATE="$T/state" CADS_TUNNEL_SRC="$T/src" \
    CT_WATCH_SITES="" CT_WATCH_URLS="" CT_WATCH_SETTLE_SECS=1 bash "$HERE/edge-watch.sh" >"$T/out" 2>&1; }

printf 'ok line\nread: Connection refused (os error 111)\nno live park for host\nConnection refused\n' > "$T/log3"
LOGFILE="$T/log3" run_watch
check "3 Signaturzeilen: Alarm mit Zaehler 3" grep -q "ALARM:.*3 Zeile(n) mit der refused-111-Signatur" "$T/out"
printf 'all fine\n' > "$T/log0"
LOGFILE="$T/log0" run_watch
check "keine Signaturzeile: kein refused-Alarm" bash -c '! grep -q "refused-111" "$1"' _ "$T/out"
LOGFILE="$T/log0" LOGFAIL=1 run_watch
check "docker logs scheitert: Alarm 'nicht moeglich' statt Stille" grep -q "refused-111-Pruefung nicht moeglich" "$T/out"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; head -20 "$T/out"; exit 1; }
