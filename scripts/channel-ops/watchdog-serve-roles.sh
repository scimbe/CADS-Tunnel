#!/usr/bin/env bash
# watchdog-serve-roles.sh — detect a hung/dead bare-host `serve-role.sh` process for a demo
# and restart it. A hung process is NOT distinguishable from a healthy-but-idle one by process
# liveness alone (ct-agent's own process stays running even when its handler calls are
# silently stalling — see CADS-Tunnel#214's degradation writeup), so health is judged by an
# actual end-to-end build against the real, live page — the same thing a real user hitting a
# hang would see — not by pinging the process.
#
# Usage (one demo per invocation):
#   DEMO_URL=https://flappy-demo.bunsenbrenner.org BUILD_PATH=/crew/build \
#   BUILD_BODY='{"prompt":"watchdog health check"}' \
#   ROLES="SAFETY:safety_check:safety-check-handler.sh PHYSICS:text_generation:physics-handler.sh ART:text_generation:art-handler.sh" \
#   SERVE_PREFIX=SERVE_FLAPPY HANDLERS_DIR=/path/to/CADS-flappy-demo/handlers \
#   SHARED_ENV=/path/to/shared.env CT_AGENT=/path/to/ct-agent \
#     ./watchdog-serve-roles.sh
#
# SHARED_ENV holds, per role, ${SERVE_PREFIX}_<ROLE>_HOLDER_KEY / _NOISE_KEY / _GRANT, and the
# operator PUBLIC key serve-role.sh requires (ct-agent >= 0.7.40), first match wins:
#   ${SERVE_PREFIX}_<ROLE>_OPERATOR_PUBKEY, ${SERVE_PREFIX}_OPERATOR_PUBKEY, OPERATOR_PUBKEY
# (as a last resort OPERATOR_PUBKEY from the watchdog's own environment). A role whose values
# are incomplete is SKIPPED -- and its running process is left alone, not killed.
#
#   ./watchdog-serve-roles.sh --selftest   # verify inputs resolve, no network calls
set -euo pipefail

die() { printf 'watchdog: %s\n' "$*" >&2; exit 1; }
log() { printf '[%s] watchdog %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }

# Value of KEY in SHARED_ENV, "" if absent. A grep without a match must not end the script:
# under `set -eo pipefail` the failing pipeline used to abort the loop below mid-way -- after
# it had killed a role, and before the remaining roles were restarted (#946).
shared_get() { grep "^$1=" "$SHARED_ENV" | tail -1 | cut -d= -f2- || true; }

# The operator public key for ROLE (see the usage header for the lookup order).
operator_pubkey_for() {
  local v val
  for v in "${SERVE_PREFIX}_${1}_OPERATOR_PUBKEY" "${SERVE_PREFIX}_OPERATOR_PUBKEY" OPERATOR_PUBKEY; do
    val="$(shared_get "$v")"
    if [ -n "$val" ]; then printf '%s' "$val"; return 0; fi
  done
  printf '%s' "${OPERATOR_PUBKEY:-}"
}
is_hex64() { printf '%s' "$1" | grep -qE '^[0-9a-fA-F]{64}$'; }

: "${ROLES:?set ROLES, e.g. 'SAFETY:safety_check:safety-check-handler.sh PHYSICS:text_generation:physics-handler.sh'}"
: "${SERVE_PREFIX:?set SERVE_PREFIX, e.g. SERVE_FLAPPY or SERVE_COOKBOOK (matches shared.env var prefix)}"
: "${HANDLERS_DIR:?set HANDLERS_DIR, the demo repo handlers directory}"
: "${SHARED_ENV:?set SHARED_ENV, the operator env file with holder/noise/grant material}"
CT_AGENT="${CT_AGENT:-ct-agent}"
REQUIRE_PEER_GRANT="${REQUIRE_PEER_GRANT:-1}"
CT_AGENT_EDGE_BROKER="${CT_AGENT_EDGE_BROKER:-57.131.133.91:4435}"
CT_AGENT_EDGE_RELAY="${CT_AGENT_EDGE_RELAY:-57.131.133.91:4436}"
# #988: a shared /tmp default let any other local user pre-create a symlink or
# directory at these predictable paths -- a planted log symlink lets them
# truncate/overwrite a file of the operator's choosing, and a planted pidfile
# can steer the kill below at another of the operator's processes whose
# command line happens to contain a `channel` argument (see the kill loop's
# own #321 safeguard, which this closes the other half of). Defaulting to a
# per-user directory and refusing to use it unless we own it (same posture
# backup-selfhost.sh already uses for $WORK) closes both.
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}/ct-serve"
LOG_DIR="${SERVE_LOG_DIR:-$STATE_HOME/logs}"

if [ "${1:-}" = "--selftest" ] || [ "${WATCHDOG_SELFTEST:-0}" = "1" ]; then
  command -v "$(printf '%s' "$CT_AGENT" | awk '{print $1}')" >/dev/null 2>&1 || die "ct-agent not resolvable"
  [ -f "$SHARED_ENV" ] || die "SHARED_ENV=$SHARED_ENV not found"
  [ -d "$HANDLERS_DIR" ] || die "HANDLERS_DIR=$HANDLERS_DIR not found"
  for entry in $ROLES; do
    role="${entry%%:*}"; rest="${entry#*:}"; handler="${rest#*:}"
    [ -x "$HANDLERS_DIR/$handler" ] || die "handler $HANDLERS_DIR/$handler (role $role) not executable"
    is_hex64 "$(operator_pubkey_for "$role")" \
      || die "no 64-hex OPERATOR_PUBKEY for role $role (${SERVE_PREFIX}_${role}_OPERATOR_PUBKEY, ${SERVE_PREFIX}_OPERATOR_PUBKEY or OPERATOR_PUBKEY in $SHARED_ENV)"
  done
  echo "watchdog: selftest passed — ct-agent, shared env, and all handlers resolvable"
  exit 0
fi

: "${DEMO_URL:?set DEMO_URL, e.g. https://flappy-demo.bunsenbrenner.org}"
: "${BUILD_PATH:?set BUILD_PATH, e.g. /crew/build}"
: "${BUILD_BODY:?set BUILD_BODY, e.g. '{\"prompt\":\"watchdog health check\"}'}"

# A real build is the only trustworthy health signal (see header). "built" appearing anywhere
# in the streamed NDJSON response means every role answered; an "unreachable"/timeout/hang means
# at least one didn't. Bounded wait so a genuinely stuck watchdog run can't itself hang forever.
HEALTH_TIMEOUT="${WATCHDOG_HEALTH_TIMEOUT:-45}"
RESULT="$(timeout "$HEALTH_TIMEOUT" curl -fsS --max-time "$HEALTH_TIMEOUT" -X POST "$DEMO_URL$BUILD_PATH" \
  -H 'content-type: application/json' -d "$BUILD_BODY" 2>/dev/null || true)"

if printf '%s' "$RESULT" | grep -q '"stage":"built"'; then
  log "healthy — build completed for $DEMO_URL$BUILD_PATH"
  exit 0
fi

log "UNHEALTHY — build did not complete within ${HEALTH_TIMEOUT}s for $DEMO_URL$BUILD_PATH, restarting all roles"

# Kill every currently-running serve process for this demo's roles (matched by holder-key env
# value baked into each process's command line is not visible via ps; instead we track PIDs
# this script itself started via a pidfile per role, falling back to a best-effort pattern kill
# if no pidfile exists yet, e.g. on first run).
PIDFILE_DIR="${WATCHDOG_PIDFILE_DIR:-$STATE_HOME/pids}"
mkdir -p "$LOG_DIR" "$PIDFILE_DIR"
chmod 700 "$LOG_DIR" "$PIDFILE_DIR"
[ -O "$LOG_DIR" ] || die "$LOG_DIR gehört nicht $(id -un) -- abgebrochen (#988)"
[ -O "$PIDFILE_DIR" ] || die "$PIDFILE_DIR gehört nicht $(id -un) -- abgebrochen (#988)"

for entry in $ROLES; do
  role="${entry%%:*}"
  rest="${entry#*:}"
  service="${rest%%:*}"
  handler="${rest#*:}"
  pidfile="$PIDFILE_DIR/${SERVE_PREFIX}_${role}.pid"

  # Everything the replacement needs is checked BEFORE the running process is stopped: a role
  # that cannot be restarted must not be killed first (#938).
  holder_var="${SERVE_PREFIX}_${role}_HOLDER_KEY"
  noise_var="${SERVE_PREFIX}_${role}_NOISE_KEY"
  grant_var="${SERVE_PREFIX}_${role}_GRANT"
  holder="$(shared_get "$holder_var")"
  noise="$(shared_get "$noise_var")"
  grant="$(shared_get "$grant_var")"
  [ -n "$holder" ] && [ -n "$noise" ] && [ -n "$grant" ] \
    || { log "role=$role SKIPPED — missing $holder_var/$noise_var/$grant_var in $SHARED_ENV"; continue; }
  operator_pubkey="$(operator_pubkey_for "$role")"
  is_hex64 "$operator_pubkey" \
    || { log "role=$role SKIPPED — no 64-hex OPERATOR_PUBKEY (${SERVE_PREFIX}_${role}_OPERATOR_PUBKEY, ${SERVE_PREFIX}_OPERATOR_PUBKEY or OPERATOR_PUBKEY in $SHARED_ENV)"; continue; }

  if [ -f "$pidfile" ]; then
    oldpid="$(cat "$pidfile" 2>/dev/null || true)"
    if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
      # #321: kill -0 only proves the PID is alive, not that it's still OUR
      # serve-role.sh process — once a process dies, the OS can reuse its PID
      # for anything (a build, an editor, an unrelated service). Verify the
      # cmdline still names serve-role.sh before signaling it, so a PID-reuse
      # race can never kill an unrelated process on the operator host.
      #
      # #(this finding): the ORIGINAL #321 check above matched 'serve-role\.sh'
      # literally — but serve-role.sh's own last line is `exec env ... $CT_AGENT
      # channel`, and `exec` replaces the process image IN PLACE (same PID, new
      # argv) rather than forking. The instant that line runs — which is nearly
      # this process's entire lifetime, not a brief window — /proc/<pid>/cmdline
      # no longer contains "serve-role.sh" at all; it's `env`'s own argv
      # mid-chain, or (steady state, the case this check actually hits every
      # real time) plain `<CT_AGENT> channel`. Verified empirically: a stand-in
      # for this exact nohup-env-serve-role.sh-exec-env-ct_agent chain shows
      # cmdline `<ct-agent path> channel`, zero occurrences of "serve-role.sh".
      # So the ORIGINAL check matched NOTHING for any genuinely healthy,
      # long-running process this script itself started — every real restart
      # attempt fell into the "PID reuse" branch below and skipped killing the
      # actually-hung process, silently defeating this watchdog's entire
      # purpose (it would still spawn a NEW process alongside the never-killed
      # hung one). Match on what's actually still there post-exec instead: the
      # literal "channel" subcommand token serve-role.sh's exec line always
      # passes as ct-agent's last argv — present for the process's whole life,
      # whether mid-exec-chain or steady state — OR the original serve-role.sh
      # string, kept as a belt-and-suspenders match for the brief pre-exec
      # window (the shell still literally running serve-role.sh's own body).
      if tr '\0' ' ' < "/proc/$oldpid/cmdline" 2>/dev/null | grep -qE 'serve-role\.sh|(^| )channel( |$)'; then
        log "role=$role stopping stale serve pid=$oldpid"
        kill "$oldpid" 2>/dev/null || true
        sleep 1
        kill -9 "$oldpid" 2>/dev/null || true
      else
        log "role=$role pidfile pid=$oldpid is alive but is no longer serve-role.sh (PID reuse) — not killing, clearing stale pidfile"
      fi
    fi
  fi

  log "role=$role restarting (service=$service handler=$handler)"
  nohup env \
    CT_AGENT="$CT_AGENT" \
    CT_AGENT_EDGE_BROKER="$CT_AGENT_EDGE_BROKER" \
    CT_AGENT_EDGE_RELAY="$CT_AGENT_EDGE_RELAY" \
    HOLDER_KEY="$holder" NOISE_KEY="$noise" GRANT="$grant" \
    OPERATOR_PUBKEY="$operator_pubkey" REQUIRE_PEER_GRANT="$REQUIRE_PEER_GRANT" \
    SERVICE="$service" HANDLER_CMD="$HANDLERS_DIR/$handler" \
    "$(dirname "$0")/serve-role.sh" > "$LOG_DIR/serve-${role}.log" 2>&1 &
  newpid=$!
  disown
  # A replacement that dies at once (a missing setting, a refused key) must not be recorded as
  # the role's process: the next run would then treat a dead pid as ours (#938).
  sleep "${WATCHDOG_START_GRACE:-1}"
  if kill -0 "$newpid" 2>/dev/null; then
    echo "$newpid" > "$pidfile"
    log "role=$role started pid=$newpid"
  else
    rm -f "$pidfile"
    log "role=$role FAILED — the new process exited immediately, see $LOG_DIR/serve-${role}.log"
  fi
done

sleep "${WATCHDOG_RECHECK_DELAY:-5}"
RECHECK="$(timeout "$HEALTH_TIMEOUT" curl -fsS --max-time "$HEALTH_TIMEOUT" -X POST "$DEMO_URL$BUILD_PATH" \
  -H 'content-type: application/json' -d "$BUILD_BODY" 2>/dev/null || true)"
if printf '%s' "$RECHECK" | grep -q '"stage":"built"'; then
  log "recovered — build completed after restart"
  exit 0
else
  log "STILL UNHEALTHY after restart — this is a NEW problem, not the known bare-host degradation pattern; escalate"
  exit 1
fi
