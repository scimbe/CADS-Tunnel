#!/usr/bin/env bash
# Record the ct-wrap demo (docs/ct-wrap/demo-drehbuch.md) on a testbed. Everything on screen
# is a real process: a control plane and an edge of this checkout, a PostgreSQL server as the
# legacy service, the `ct-agent` under test on both sides, `psql` as the legacy application.
# Nothing is replayed from a file and no output is written by this script on behalf of a
# program; lines this script prints itself start with "#".
#
#   scripts/ct-wrap-e2e/demo-aufnahme.sh [terminal|browser|all]        default: all
#
#   terminal   asciinema recording of scenes 1 to 6      -> $DEMO_OUT/ct-wrap-demo.cast
#   browser    Playwright video of scene 7 (expose --web) -> $DEMO_OUT/ct-wrap-demo-browser.webm
#
# Next to each recording: <name>.facts.txt with what was measured during the take (channel
# id, suite, hop key exchange, seconds from `expose revoke` to the end of the member's
# session) and the checks the take must pass. Exit 0 only if every check holds; a take that
# fails a check is not a demo, the recording is kept under <name>.failed.* for the diagnosis.
#
# Environment:
#   CT_AGENT_REPO   checkout of scimbe/ct-agent (default: ../ct-agent next to this repository)
#   CT_AGENT_BIN    the ct-agent to show (default: $CT_AGENT_REPO/target/release/ct-agent)
#   DEMO_OUT        where the recordings go (default: <repo>/target/ct-wrap-demo)
#   DEMO_PORT_BASE  first of 20 loopback ports (default 23900; outside ip_local_port_range)
#   DEMO_PG_IMAGE   image of the legacy service (default postgres:16)
#   DEMO_PACE       factor on every pause, 0 for a dry run without pauses (default 1)
#   GATES_WEB_ENV   file that puts node and wasm-bindgen on PATH (browser part)
#
# Needs: asciinema, docker, psql, python3, curl, openssl; for the browser part node >= 22,
# wasm-bindgen and the Chromium of the playwright-core pinned in ct-agent wasm/tests.
# Every process runs on 127.0.0.1 under a timeout and is killed when the script ends; the
# PostgreSQL container and its data are removed.
set -euo pipefail
self=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
here=$(dirname "$self")

# ---- the take itself: runs inside asciinema ---------------------------------------------
if [ "${1:-}" = "--play" ]; then
  # shellcheck disable=SC1090
  . "$2"
  cd "$DEMO_WORK"
  pace=${DEMO_PACE:-1}
  nap() { [ "$pace" = 0 ] || sleep "$(python3 -c "print($1*$pace)")"; }
  facts=$DEMO_WORK/facts.env; : >"$facts"
  fact() { printf '%s=%q\n' "$1" "$2" >>"$facts"; }
  # What `start` puts into the background gets a session of its own (setsid), so the end of
  # the recording terminal does not reach it: it ends here, with the take.
  rm -f "$DEMO_WORK"/*.pid
  trap 'for p in "$DEMO_WORK"/*.pid; do [ -f "$p" ] && kill -TERM -- "-$(cat "$p")" 2>/dev/null; done' EXIT
  # The pauses give the narration of each scene its time (docs/ct-wrap/demo-drehbuch.md).
  title() { nap 1.2; printf '\n\033[1;36m# %s\033[0m\n' "$*"; nap 1.5; }
  # show <role> <command line>: print the prompt, type the line, then run exactly that line
  # in the role's environment (its own HOME; the provider also has the testbed's addresses).
  show() {
    local role=$1 line=$2 i
    sleep 0.6 # output of the background processes first, then the next prompt
    printf '\033[1;32m%s\033[0m$ ' "$role"
    for ((i = 0; i < ${#line}; i++)); do printf '%s' "${line:i:1}"; [ "$pace" = 0 ] || sleep 0.02; done
    nap 0.5; printf '\n'
  }
  as() { # role: the environment of that side
    case $1 in
      anbieter) echo "env -i HOME=$DEMO_WORK/home-p PATH=$DEMO_WORK/bin:/usr/bin:/bin TERM=$TERM PGPASSWORD=$DEMO_PG_PASSWORD CT_WRAP_CONTROL_PLANE=$DEMO_CP CT_WRAP_EDGE=$DEMO_RELAY CT_WRAP_EDGE_CA=$DEMO_CA CT_OIDC_TOKEN_FILE=$DEMO_TOKEN" ;;
      nutzer) echo "env -i HOME=$DEMO_WORK/home-u PATH=$DEMO_WORK/bin:/usr/bin:/bin TERM=$TERM PGPASSWORD=$DEMO_PG_PASSWORD" ;;
    esac
  }
  run() { # role, command line -> runs in the foreground, returns its status
    show "$1" "$2"
    local rc=0
    # shellcheck disable=SC2046
    $(as "$1") bash -c "$2" || rc=$?
    return $rc
  }
  start() { # role, name, command line -> runs in the background, output on screen and in a log
    show "$1" "$3 &"
    # shellcheck disable=SC2046
    setsid $(as "$1") bash -c "exec $3" > >(tee "$DEMO_WORK/$2.log") 2>&1 &
    echo $! >"$DEMO_WORK/$2.pid"
  }
  await() { # log, pattern, seconds
    local i; for i in $(seq 1 $(($3 * 10))); do grep -qE -- "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1
  }
  PG="host=127.0.0.1 port=$DEMO_PG dbname=lager user=lager"
  VIA="host=127.0.0.1 port=$DEMO_LOCAL dbname=lager user=lager"

  title "Szene 1: der Altdienst. PostgreSQL ohne TLS, nur auf Loopback des Anbieters."
  run anbieter "psql \"$PG\" -c 'select artikel, bestand from lager order by 1' -c 'show ssl'" || true
  nap 9

  title "Szene 2: expose. Ein Befehl auf dem Host des Dienstes."
  start anbieter expose "ct-agent expose 127.0.0.1:$DEMO_PG --name lager"
  await "$DEMO_WORK/expose.log" '^ctw1-' 60 || true
  nap 16

  title "Szene 3: Einladung. Ein Code für genau eine Person."
  run anbieter "ct-agent expose invite lager --label alice --valid 1h | tee code.txt" || true
  CODE=$(grep -m1 -E '^ctw1-' "$DEMO_WORK/code.txt" || true)
  nap 14

  title "Szene 4: wrap. Ein Befehl auf dem Rechner der Nutzerin."
  start nutzer wrap "ct-agent wrap '$CODE' --name lager --map lager=$DEMO_LOCAL"
  await "$DEMO_WORK/wrap.log" 'pq_e2e_established' 60 || true
  # shellcheck disable=SC2046
  for _ in $(seq 1 50); do $(as nutzer) ct-agent wrap status lager --json 2>/dev/null | grep -q '"connected"' && break; sleep 0.2; done
  nap 12
  run nutzer "ct-agent wrap status" || true
  nap 8

  title "Szene 5: die Altanwendung. psql, unverändert, spricht über den Kanal."
  run nutzer "psql \"$VIA\" -c 'select artikel, bestand from lager order by 1'" && fact through_channel yes || fact through_channel no
  run nutzer "psql \"$VIA\" -c \"update lager set bestand = bestand - 1 where artikel = 'Schraube M4' returning artikel, bestand\"" || true
  nap 12

  title "Szene 6: Widerruf. Der Anbieter entzieht den Zugang."
  run anbieter "ct-agent expose members lager" || true
  nap 5
  # shellcheck disable=SC2046
  MID=$($(as anbieter) ct-agent expose members lager --json 2>/dev/null | python3 -c 'import json,sys; print(next((m["id"] for m in json.load(sys.stdin) if m.get("label")=="alice" and m["state"]=="member"), ""))' || true)
  WPID=$(cat "$DEMO_WORK/wrap.pid")
  T0=$(date +%s.%N)
  run anbieter "ct-agent expose revoke lager ${MID:0:12}" || true
  for _ in $(seq 1 400); do kill -0 "$WPID" 2>/dev/null || break; sleep 0.05; done
  T1=$(date +%s.%N)
  rc=0; wait "$WPID" 2>/dev/null || rc=$?
  kill -0 "$WPID" 2>/dev/null && fact wrap_ended no || fact wrap_ended yes
  fact revoke_seconds "$(python3 -c "print(f'{$T1-$T0:.2f}')")"
  fact wrap_exit "$rc"
  printf '\033[1;36m# gemessen: wrap endete %s s nach dem Widerruf, Exit-Status %s\033[0m\n' "$(python3 -c "print(f'{$T1-$T0:.2f}')")" "$rc"
  nap 6
  run nutzer "psql \"$VIA\" -c 'select count(*) from lager'" && fact after_revoke_query yes || fact after_revoke_query no
  nap 4
  rc=0; run nutzer "ct-agent wrap run lager --map lager=$DEMO_LOCAL; echo \"Exit-Status \$?\"" || rc=$?
  nap 8
  exit 0
fi

# ---- the frame around the take ------------------------------------------------------------
what=${1:-all}
case $what in terminal | browser | all) ;; *) echo "usage: demo-aufnahme.sh [terminal|browser|all]" >&2; exit 64 ;; esac
repo=$(cd "$here/../.." && pwd)
export GATES_OUT=${DEMO_OUT:-$repo/target/ct-wrap-demo}/work GATES_PORT_BASE=${DEMO_PORT_BASE:-23900} PROC_TIMEOUT=${PROC_TIMEOUT:-1200}
DEMO_OUT=${DEMO_OUT:-$repo/target/ct-wrap-demo}
GATE=DEMO
# shellcheck source=gates/lib.sh
. "$here/gates/lib.sh"
need_agent
status=0
verdict() { # name facts-file: print the checks, set status
  if grep -q '^RED ' "$2"; then status=1; echo "take $1: RED"; else echo "take $1: ok"; fi
  sed 's/^/  /' "$2"
}

terminal() {
  local need
  for need in asciinema docker psql python3 curl openssl; do
    command -v "$need" >/dev/null || { echo "demo-aufnahme.sh: $need not found" >&2; exit 2; }
  done
  local CP EDGE CHAN PGPORT LOCAL
  CP=$(port 0 0); EDGE=$(port 0 1); CHAN=$(port 0 2); PGPORT=$(port 0 5); LOCAL=$(port 0 6)
  bed_up "$CP" "$EDGE" "$CHAN"
  mkdir -p "$OUT/bin" "$OUT/home-p" "$OUT/home-u"
  cp "$CT_AGENT_BIN" "$OUT/bin/ct-agent"
  # The legacy service: a stock PostgreSQL, password authentication, no TLS, loopback only.
  local pw name="ct-wrap-demo-pg-$$"
  pw=$(python3 -c 'import secrets; print(secrets.token_hex(12))')
  docker run -d --rm --name "$name" -e POSTGRES_USER=lager -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=lager \
    -p "127.0.0.1:$PGPORT:5432" "${DEMO_PG_IMAGE:-postgres:16}" >/dev/null
  CLEANUP_HOOKS+=("docker rm -f -v $name >/dev/null 2>&1")
  local i
  for i in $(seq 1 120); do
    PGPASSWORD=$pw psql "host=127.0.0.1 port=$PGPORT dbname=lager user=lager" -qc 'select 1' >/dev/null 2>&1 && break; sleep 0.5
  done
  PGPASSWORD=$pw psql "host=127.0.0.1 port=$PGPORT dbname=lager user=lager" -q >/dev/null <<'SQL'
create table lager (artikel text primary key, bestand int not null);
insert into lager values ('Schraube M4', 1200), ('Mutter M4', 950), ('Scheibe 4,3', 3100);
SQL
  (umask 077; cat >"$OUT/play.env" <<EOF
DEMO_WORK=$OUT
DEMO_CP=$BED_CP
DEMO_RELAY=$BED_RELAY
DEMO_CA=$BED_CA
DEMO_TOKEN=$BED/provider.jwt
DEMO_PG=$PGPORT
DEMO_LOCAL=$LOCAL
DEMO_PG_PASSWORD=$pw
EOF
  )
  local cast=$DEMO_OUT/ct-wrap-demo.cast facts=$DEMO_OUT/ct-wrap-demo.facts.txt
  rm -f "$cast" "$facts" "$DEMO_OUT"/ct-wrap-demo.failed.*
  TERM=xterm-256color asciinema rec --overwrite --cols 118 --rows 34 --title "ct-wrap: expose, Einladung, wrap, Altanwendung, Widerruf" \
    -c "bash '$self' --play '$OUT/play.env'" "$cast" >/dev/null
  # Nothing the take started may outlive it (the provider's `expose` ran in a session of its
  # own). Look first, then make sure.
  local left="" p
  sleep 1
  for p in "$OUT"/*.pid; do
    [ -f "$p" ] || continue
    if kill -0 "$(cat "$p")" 2>/dev/null; then left="$left $(basename "$p" .pid)"; kill -KILL -- "-$(cat "$p")" 2>/dev/null || true; fi
  done
  # What the take has to show, read from the logs of the real processes.
  # shellcheck disable=SC1091
  . "$OUT/facts.env"
  local ev; ev=$(grep -m1 pq_e2e_established "$OUT/wrap.log" || true)
  {
    echo "recorded $(date -u +%FT%TZ) on $(uname -sm), ct-agent $("$CT_AGENT_BIN" --version 2>/dev/null | head -1), CADS-Tunnel $(git -C "$repo" rev-parse --short HEAD), ct-agent repo $(git -C "$CT_AGENT_REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
    echo "event: $ev"
    echo "revoke_seconds=${revoke_seconds:-} wrap_exit=${wrap_exit:-}"
    chk() { if eval "$2"; then echo "ok  $1"; else echo "RED $1"; fi; }
    chk "the session is suite ct-e2e/1 through the edge relay, hop key exchange X25519MLKEM768" "echo '$ev' | grep 'suite=ct-e2e/1' | grep 'path=relay' | grep -q 'hop_key_exchange=X25519MLKEM768'"
    chk "psql read the table through the channel" "[ '${through_channel:-}' = yes ]"
    chk "the member's wrap ended after the revocation with exit status 77 within 10 s (${revoke_seconds:-?} s, status ${wrap_exit:-?})" "[ '${wrap_ended:-}' = yes ] && [ '${wrap_exit:-}' = 77 ] && python3 -c 'import sys; sys.exit(0 if float(\"${revoke_seconds:-99}\") <= 10 else 1)'"
    chk "after the revocation psql reaches nothing" "[ '${after_revoke_query:-}' = no ]"
    chk "the recording holds neither the database password nor the testbed's admin token" "! grep -q -F -e '$pw' -e '$(cat "$BED/admin")' '$cast'"
    chk "no process of the take is left running when it has ended (left:${left:- none})" "[ -z '$left' ]"
  } >"$facts"
  verdict terminal "$facts"
  if grep -q '^RED ' "$facts"; then mv "$cast" "$DEMO_OUT/ct-wrap-demo.failed.cast"; mv "$facts" "$DEMO_OUT/ct-wrap-demo.failed.facts.txt"; fi
}

browser() {
  if [ -n "${GATES_WEB_ENV:-}" ]; then . "$GATES_WEB_ENV"; fi
  local need
  for need in node wasm-bindgen python3; do
    command -v "$need" >/dev/null || { echo "demo-aufnahme.sh: $need not found (GATES_WEB_ENV)" >&2; exit 2; }
  done
  local tests=$CT_AGENT_REPO/wasm/tests bundle=$OUT/web-bundle
  [ -d "$tests/node_modules/playwright-core" ] || (cd "$tests" && npm ci --no-audit --no-fund >/dev/null)
  "$CT_AGENT_REPO/wasm/web/build.sh" "$bundle" >"$OUT/web-build.log" 2>&1
  local facts=$DEMO_OUT/ct-wrap-demo-browser.facts.txt video=$DEMO_OUT/ct-wrap-demo-browser.webm
  rm -f "$facts" "$video" "$DEMO_OUT"/ct-wrap-demo-browser.failed.*
  set +e
  DEMO_TESTS=$tests DEMO_AGENT=$CT_AGENT_BIN DEMO_BUNDLE=$bundle DEMO_APP_PORT=$(port 0 10) DEMO_WEB_PORT=$(port 0 11) \
    DEMO_WORK=$OUT/browser DEMO_VIDEO=$video DEMO_PACE=${DEMO_PACE:-1} timeout 600 node "$here/demo-browser.mjs" >"$facts" 2>"$OUT/browser.err"
  local rc=$?
  set -e
  [ "$rc" = 0 ] || echo "RED demo-browser.mjs ended with status $rc: $(tail -2 "$OUT/browser.err" | tr '\n' ' ' | cut -c1-300)" >>"$facts"
  [ -s "$video" ] || echo "RED no video was written" >>"$facts"
  verdict browser "$facts"
  if grep -q '^RED ' "$facts"; then
    [ -f "$video" ] && mv "$video" "$DEMO_OUT/ct-wrap-demo-browser.failed.webm"
    mv "$facts" "$DEMO_OUT/ct-wrap-demo-browser.failed.facts.txt"
  fi
}

mkdir -p "$DEMO_OUT"
case $what in
  terminal) terminal ;;
  browser) browser ;;
  all) terminal; browser ;;
esac
ls -l "$DEMO_OUT" | grep -E 'ct-wrap-demo' || true
exit $status
