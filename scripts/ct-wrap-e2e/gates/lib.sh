#!/usr/bin/env bash
# Shared testbed functions of the ct-wrap gates (sourced by g*.sh, never run on its own).
#
# Environment:
#   CT_AGENT_REPO    checkout of scimbe/ct-agent (required)
#   CT_AGENT_BIN     the ct-agent binary under test (default: $CT_AGENT_REPO/target/release/ct-agent)
#   GATES_OUT        where logs and evidence go (default: <repo>/target/ct-wrap-gates)
#   GATES_PORT_BASE  first port of the block the gates use (default 24000; 40 ports per gate).
#                    The block must lie outside the kernel range for outgoing connections
#                    (ip_local_port_range): inside it any other process can hold a port of
#                    the gate for a moment, and the gate is then red for no fault of the
#                    product (integration round 4, G13: "Address already in use").
#   GATES_REMOTE     ssh target of the second node for the two-node gates (G9, G15, G16)
#   GATES_REMOTE_IP  address of the second node as seen from this one
#   GATES_REMOTE_SSH_OPTS  extra ssh options for the second node
#   GATES_NET_IMAGE  image with tcpdump, tshark and openssl 3.5 (built by net/build.sh)
#   CT_BED_BIN       directory with ct-control-plane, ct-edge and ct-client to run the bed
#                    with, instead of a cargo build of this checkout -- the binaries taken
#                    out of a built image (image.sh), so that what a gate tests is what the
#                    image pipeline produced
#
# Every process a gate starts runs under `timeout` in its own session and is killed when the
# gate ends. A gate prints its findings as "ok ..." / "RED ..." lines, ends with one line
# "RESULT <gate> GREEN|RED" and writes <out>/result.tsv.
set -euo pipefail

GATES_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$GATES_DIR/../../.." && pwd)
export PATH="$HOME/.cargo/bin:$PATH"
: "${GATE:?lib.sh: set GATE before sourcing}"
CT_AGENT_REPO=${CT_AGENT_REPO:-$(cd "$REPO/.." && pwd)/ct-agent}
CT_AGENT_BIN=${CT_AGENT_BIN:-$CT_AGENT_REPO/target/release/ct-agent}
GATES_OUT=${GATES_OUT:-$REPO/target/ct-wrap-gates}
OUT=$GATES_OUT/$GATE
GATES_PORT_BASE=${GATES_PORT_BASE:-24000}
GATES_NET_IMAGE=${GATES_NET_IMAGE:-ct-wrap-gates-net:1}
PROC_TIMEOUT=${PROC_TIMEOUT:-900}

rm -rf "$OUT"
mkdir -p "$OUT"
: >"$OUT/pids"
: >"$OUT/result.tsv"
RED=0

# port <gate number> <k>: the k-th port of this gate's block of 40.
port() { echo $((GATES_PORT_BASE + $1 * 40 + $2)); }

# ports_guard: refuse to start on ports the testbed does not own. Exit 2 (testbed), never a
# finding against the product: (a) the blocks of all gates must lie outside the range the
# kernel takes ports for outgoing connections from, (b) no socket of this node may listen
# inside the block of this gate.
ports_guard() {
  local lo hi first last n busy
  first=$GATES_PORT_BASE; last=$((GATES_PORT_BASE + 23 * 40 - 1))
  if [ "$first" -lt 1024 ] || [ "$last" -gt 65535 ]; then
    echo "testbed: GATES_PORT_BASE=$GATES_PORT_BASE: the gates need the ports $first..$last" >&2; exit 2
  fi
  if read -r lo hi 2>/dev/null </proc/sys/net/ipv4/ip_local_port_range && [ "$first" -le "$hi" ] && [ "$last" -ge "$lo" ]; then
    echo "testbed: GATES_PORT_BASE=$GATES_PORT_BASE: the ports $first..$last overlap the range for outgoing connections of this node ($lo..$hi); choose a base outside it" >&2; exit 2
  fi
  n=${GATE//[^0-9]/}; [ -n "$n" ] || return 0
  n=$((10#$n)); first=$((GATES_PORT_BASE + n * 40)); last=$((first + 39))
  command -v ss >/dev/null || return 0
  busy=$(ss -Hltnu 2>/dev/null | awk '{print $5}' | grep -oE '[0-9]+$' | awk -v a="$first" -v b="$last" '$1 >= a && $1 <= b' | sort -un | tr '\n' ' ')
  if [ -n "$busy" ]; then
    echo "testbed: $GATE: port(s) ${busy% } of its block $first..$last are in use on this node (a gate still running, or a foreign service); nothing started" >&2; exit 2
  fi
}
ports_guard

LABEL=$GATE
declare -A RED_BY=()
RED_BY[$GATE]=0
# section <label>: findings from here on count for another gate (one script, two gates).
section() { LABEL=$1; : "${RED_BY[$1]:=0}"; }
ok() { echo "ok   $*"; printf '%s\tok\t%s\n' "$LABEL" "$*" >>"$OUT/result.tsv"; }
bad() { echo "RED  $*"; printf '%s\tred\t%s\n' "$LABEL" "$*" >>"$OUT/result.tsv"; RED_BY[$LABEL]=1; RED=1; }
note() { echo "note $*"; printf '%s\tnote\t%s\n' "$LABEL" "$*" >>"$OUT/result.tsv"; }
# check "<text>" <command...>: ok if the command succeeds, RED otherwise.
check() { local text=$1; shift; if "$@"; then ok "$text"; else bad "$text"; fi; }

need_agent() {
  [ -x "$CT_AGENT_BIN" ] || { echo "no ct-agent binary at $CT_AGENT_BIN (cargo build --release -p ct-agent in $CT_AGENT_REPO)" >&2; exit 2; }
}

# spawn <name> <command...>: start in the background, log to $OUT/<name>.log.
spawn() {
  local name=$1; shift
  setsid timeout "$PROC_TIMEOUT" "$@" </dev/null >"$OUT/$name.log" 2>&1 &
  echo "$! $name" >>"$OUT/pids"
  disown "$!" 2>/dev/null || true
}

# stop <name> [signal]: signal the process group of a spawned process.
stop() {
  local pid
  pid=$(awk -v n="$1" '$2==n {p=$1} END {print p}' "$OUT/pids")
  [ -n "$pid" ] && kill "-${2:-TERM}" -- "-$pid" 2>/dev/null || true
}

CLEANUP_HOOKS=()
cleanup() {
  local hook pid
  for hook in "${CLEANUP_HOOKS[@]:-}"; do [ -n "$hook" ] && eval "$hook" || true; done
  while read -r pid _; do kill -TERM -- "-$pid" 2>/dev/null || true; done <"$OUT/pids"
  sleep 0.3
  while read -r pid _; do kill -KILL -- "-$pid" 2>/dev/null || true; done <"$OUT/pids"
}
trap cleanup EXIT

finish() {
  local label
  for label in $(printf '%s\n' "${!RED_BY[@]}" | sort -V); do
    if [ "${RED_BY[$label]}" = 0 ]; then echo "RESULT $label GREEN"; else echo "RESULT $label RED"; fi
  done
  exit "$RED"
}

wait_tcp() { # host port [seconds]
  local i
  for i in $(seq 1 $(( ${3:-15} * 10 ))); do
    (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

wait_log() { # file pattern [seconds]
  local i
  for i in $(seq 1 $(( ${3:-15} * 10 ))); do
    grep -qE -- "$2" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# The two state directories of a gate: the provider's and the user's.
P_STATE=$OUT/provider
U_STATE=$OUT/user
agent_p() { CT_AGENT_STATE_DIR=$P_STATE "$CT_AGENT_BIN" "$@"; }
agent_u() { CT_AGENT_STATE_DIR=$U_STATE "$CT_AGENT_BIN" "$@"; }

stub() { # name dir tcp-port [udp-port]
  # A stub of the gate before this one can still hold the port for a moment (ports_guard
  # keeps foreign sockets out of the block). Try again before giving up.
  local try
  for try in 1 2 3 4 5 6; do
    spawn "$1" python3 "$GATES_DIR/tools/stub.py" --dir "$2" --tcp "$3" ${4:+--udp "$4"}
    sleep 0.3
    if ! grep -q 'Address already in use' "$OUT/$1.log" 2>/dev/null && wait_tcp 127.0.0.1 "$3" 5; then return 0; fi
    stop "$1"; sleep 2
  done
  echo "stub $1 did not start on port $3" >&2; tail -3 "$OUT/$1.log" >&2; exit 2
}
stub_stat() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+"/stats.json"))[sys.argv[2]])' "$1" "$2"; }

# channel_up <name> <listen-port> <service-spec>...: expose init + run, invite, wrap join.
# Options before the name: --via PORT (members dial this port instead of the listener, e.g. a
# relay; the byte store then gets its own port, listen+1), --init "<extra init options>".
# Leaves the invite fingerprint in $FINGERPRINT. Does not start `wrap run`.
channel_up() {
  local via="" extra=""
  while [ "${1#--}" != "$1" ]; do
    case $1 in
      --via) via=$2; shift 2 ;;
      --init) extra=$2; shift 2 ;;
      *) echo "channel_up: $1" >&2; exit 2 ;;
    esac
  done
  local name=$1 listen=$2; shift 2
  local services=() s
  for s in "$@"; do services+=(--service "$s"); done
  local plane=()
  if [ -n "$via" ]; then
    plane=(--advertise "127.0.0.1:$via" --plane-listen "127.0.0.1:$((listen + 1))" --plane-url "http://127.0.0.1:$((listen + 1))")
  else
    plane=(--advertise "127.0.0.1:$listen")
  fi
  # shellcheck disable=SC2086
  agent_p expose init "$name" --listen "127.0.0.1:$listen" "${plane[@]}" "${services[@]}" $extra >"$OUT/expose-init.log" 2>&1 \
    || { cat "$OUT/expose-init.log" >&2; return 1; }
  FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
  spawn "expose-$name" env CT_AGENT_STATE_DIR="$P_STATE" ${EXPOSE_ENV:-} "$CT_AGENT_BIN" expose run "$name"
  wait_log "$OUT/expose-$name.log" 'session listener' || { cat "$OUT/expose-$name.log" >&2; return 1; }
  member_join "$name" "$name"
}

# member_join <expose-name> <local-name> [label] [state-dir]: invite + join.
member_join() {
  local code
  code=$(agent_p expose invite "$1" --label "${3:-$2}" 2>>"$OUT/invite.log" | grep -E '^ctw1-' | tail -1)
  [ -n "$code" ] || { echo "no invite code" >&2; cat "$OUT/invite.log" >&2; return 1; }
  CT_AGENT_STATE_DIR=${4:-$U_STATE} "$CT_AGENT_BIN" wrap join "$code" --name "$2" --fingerprint "$FINGERPRINT" >>"$OUT/join.log" 2>&1 \
    || { cat "$OUT/join.log" >&2; return 1; }
}

# wrap_up <name> <options of wrap run...>: start `wrap run`, wait for the session.
wrap_up() {
  local name=$1; shift
  spawn "wrap-$name" env CT_AGENT_STATE_DIR="$U_STATE" ${WRAP_ENV:-} "$CT_AGENT_BIN" wrap run "$name" "$@"
  wait_log "$OUT/wrap-$name.log" 'pq_e2e_established' 20 || { cat "$OUT/wrap-$name.log" >&2; return 1; }
}

# ---- a control plane and an edge of this checkout (release, feature ct-wrap) -----------

BED_BIN=${CT_BED_BIN:-$REPO/target/release}
BED_ISSUER=https://oidc.ct-wrap-gates.invalid/realms/gates
# bed_build: the three binaries with the feature the profile needs. cargo decides whether
# there is anything to do, so a binary built without the feature is never taken for one with.
bed_build() {
  if [ -n "${CT_BED_BIN:-}" ]; then
    local b
    for b in ct-control-plane ct-edge ct-client; do
      [ -x "$CT_BED_BIN/$b" ] || { echo "testbed: CT_BED_BIN=$CT_BED_BIN has no executable $b" >&2; exit 2; }
    done
    return 0
  fi
  (cd "$REPO" && cargo build -q --locked --release -p ct-control-plane -p ct-edge -p ct-client --features ct-wrap) >&2
}
# bed_keys: the testbed's own secrets, random per run and never printed -- the admin token
# edge and control plane share (hex, $BED/admin), and the RSA key of the testbed's realm
# ($BED/oidc.key; the control plane gets the public half, CT_OIDC_PUBKEY_PATH).
bed_keys() {
  BED=$OUT/bed; mkdir -p "$BED"
  (umask 077; python3 -c 'import os; print(os.urandom(32).hex())' >"$BED/admin"
   openssl genrsa -out "$BED/oidc.key" 2048 2>/dev/null)
  openssl rsa -in "$BED/oidc.key" -pubout -out "$BED/oidc.pub.pem" 2>/dev/null
}
# bed_token <subject> <file>: an access token of the testbed's realm for that account.
bed_token() { (umask 077; python3 "$GATES_DIR/tools/testjwt.py" "$BED/oidc.key" "$BED_ISSUER" "$1" >"$2"); }
# bed_up <cp-port> <edge-port> <channel-port>: control plane and edge on loopback ports of
# the gate. The edge's channel relay listens on <channel-port>+1; its CA is $BED_CA.
# Leaves $BED_CP (URL), $BED_RELAY (host:port), $BED_CA (DER file) and a provider token in
# $BED/provider.jwt.
bed_up() {
  local cp=$1 edge=$2 chan=$3
  bed_build; bed_keys
  spawn cp env CT_CP_EDGE_ADMIN_TOKEN="$(cat "$BED/admin")" CT_CONTROL_PLANE_LISTEN="127.0.0.1:$cp" CT_CONTROL_PLANE_DB="$BED/cp.db" \
    CT_ADMIN_SUPER_EMAIL=gates@ct-wrap.invalid CT_OIDC_ISSUER="$BED_ISSUER" CT_OIDC_PUBKEY_PATH="$BED/oidc.pub.pem" "$BED_BIN/ct-control-plane"
  wait_tcp 127.0.0.1 "$cp" 20 || { cat "$OUT/cp.log" >&2; exit 2; }
  spawn edge env CT_EDGE_ADMIN_TOKEN="$(cat "$BED/admin")" CT_EDGE_LISTEN="127.0.0.1:$edge" CT_EDGE_CHANNEL_LISTEN="127.0.0.1:$chan" \
    CT_EDGE_CERT_OUT="$BED/edge-cert.der" CT_EDGE_CP_URL="http://127.0.0.1:$cp" CT_CONTROL_PLANE_URL="http://127.0.0.1:$cp" "$BED_BIN/ct-edge"
  wait_log "$OUT/edge.log" 'listening on' 20 || { cat "$OUT/edge.log" >&2; exit 2; }
  for _ in $(seq 1 100); do [ -s "$BED/edge-cert.der" ] && break; sleep 0.1; done
  bed_token provider "$BED/provider.jwt"
  BED_CP=http://127.0.0.1:$cp; BED_RELAY=127.0.0.1:$((chan + 1)); BED_CA=$BED/edge-cert.der
}
# invite_code <log>: the invite code `ct-agent expose <service>` printed (waits for it).
invite_code() {
  local i
  for i in $(seq 1 ${2:-400}); do grep -m1 -E '^ctw1-' "$1" 2>/dev/null && return 0; sleep 0.1; done
  return 1
}

# quic_peer <args of ctwrap_quic_peer>: a foreign QUIC client (crates/common/examples).
quic_peer() {
  local bin=$REPO/target/release/examples/ctwrap_quic_peer
  [ -x "$bin" ] || (cd "$REPO" && cargo build -q --locked --release -p ct-common --features ct-wrap --example ctwrap_quic_peer) >&2
  timeout 30 "$bin" "$@"
}

# ---- packet capture and analysis (docker: this account has no root) -------------------

net_image() {
  docker image inspect "$GATES_NET_IMAGE" >/dev/null 2>&1 || bash "$GATES_DIR/net/build.sh"
}

# capture_start <name> <interface> <filter>: tcpdump into $OUT/<name>.pcap.
capture_start() {
  net_image
  local cid
  cid=$(docker run -d --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN -u 0 -v "$OUT:/out" \
    "$GATES_NET_IMAGE" timeout "$PROC_TIMEOUT" tcpdump -i "$2" -U -s 0 -w "/out/$1.pcap" "$3")
  echo "$cid" >"$OUT/$1.cid"
  CLEANUP_HOOKS+=("docker kill $cid >/dev/null 2>&1")
  local i
  for i in $(seq 1 50); do [ -s "$OUT/$1.pcap" ] && break; sleep 0.1; done
  sleep 0.5
}
capture_stop() {
  sleep 1
  docker kill -s INT "$(cat "$OUT/$1.cid")" >/dev/null 2>&1 || true
  local i
  for i in $(seq 1 50); do docker inspect "$(cat "$OUT/$1.cid")" >/dev/null 2>&1 || break; sleep 0.1; done
  docker run --rm -u 0 -v "$OUT:/out" "$GATES_NET_IMAGE" chown "$(id -u):$(id -g)" "/out/$1.pcap" 2>/dev/null || true
}
# net <command...>: run a tool of the net image with $OUT mounted at /out (host network).
net() { net_image; docker run --rm -i --network host -v "$OUT:/out" "$GATES_NET_IMAGE" "$@"; }

# contains_bytes <file> <ascii token>: whether the token occurs anywhere in the file.
contains_bytes() { python3 -c 'import sys; sys.exit(0 if sys.argv[2].encode() in open(sys.argv[1],"rb").read() else 1)' "$1" "$2"; }

# ---- second node -----------------------------------------------------------------------

remote_need() {
  : "${GATES_REMOTE:?this gate needs GATES_REMOTE (ssh target of the second node)}"
  : "${GATES_REMOTE_IP:?this gate needs GATES_REMOTE_IP}"
  REMOTE_DIR=ct-wrap-gates-$GATE-$$
}
# GATES_REMOTE_SSH_OPTS: extra ssh options (e.g. "-o UserKnownHostsFile=... -o StrictHostKeyChecking=accept-new").
# shellcheck disable=SC2086
rsh() { ssh -o BatchMode=yes -o ConnectTimeout=10 ${GATES_REMOTE_SSH_OPTS:-} "$GATES_REMOTE" "$@"; }
# remote_setup: copy the binary and the tools into a fresh directory in the remote home.
remote_setup() {
  rsh "mkdir -p $REMOTE_DIR/tools $REMOTE_DIR/state"
  # shellcheck disable=SC2086
  scp -q -o BatchMode=yes ${GATES_REMOTE_SSH_OPTS:-} "$CT_AGENT_BIN" "$GATES_REMOTE:$REMOTE_DIR/ct-agent"
  # shellcheck disable=SC2086
  scp -q -o BatchMode=yes ${GATES_REMOTE_SSH_OPTS:-} "$GATES_DIR"/tools/*.py "$GATES_REMOTE:$REMOTE_DIR/tools/"
  CLEANUP_HOOKS+=("remote_cleanup")
}
# remote_ports_free <port>...: stop before anything is started if one of this gate's ports is
# taken on the second node (TCP or UDP, any address). Without this a provider that cannot
# bind its byte store dies behind the gate's back and the gate ends without a result.
remote_ports_free() {
  local busy
  busy=$(rsh "ss -Hlntu" | awk '{n=split($5,a,":"); print a[n]}' | sort -u | grep -x -F -f <(printf '%s\n' "$@") | tr '\n' ' ' || true)
  if [ -n "$busy" ]; then
    bad "port(s) ${busy}of this gate's block are already in use on the second node ($GATES_REMOTE_IP): nothing was started there; choose another GATES_PORT_BASE (now $GATES_PORT_BASE)"
    finish
  fi
}
# remote_spawn <name> <command line>: start under timeout in the remote directory, in its
# own session, whose id goes to the pids file.
remote_spawn() {
  local name=$1; shift
  rsh "cd $REMOTE_DIR && { CT_AGENT_STATE_DIR=\$PWD/state setsid bash -c 'echo \$\$ >>pids; exec timeout $PROC_TIMEOUT $*' </dev/null >$name.log 2>&1 & }"
}
remote_agent() { rsh "cd $REMOTE_DIR && CT_AGENT_STATE_DIR=\$PWD/state ./ct-agent $*"; }
# remote_cleanup: kill what this gate started there, remove its directory, and list every
# process of this account that still runs from it (expected: none).
remote_cleanup() {
  rsh "bash -s" >"$OUT/remote-leftovers.txt" 2>&1 <<REMOTE || true
if [ -d $REMOTE_DIR ]; then
  for p in \$(cat $REMOTE_DIR/pids 2>/dev/null); do kill -TERM -- -\$p 2>/dev/null; done
  sleep 0.7
  for p in \$(cat $REMOTE_DIR/pids 2>/dev/null); do kill -KILL -- -\$p 2>/dev/null; done
  sleep 0.3
  for p in /proc/[0-9]*; do
    [ "\$(stat -c %u \$p 2>/dev/null)" = "\$(id -u)" ] || continue
    case "\$(readlink \$p/cwd 2>/dev/null)" in *$REMOTE_DIR*) echo "left: \${p#/proc/} \$(tr '\\0' ' ' <\$p/cmdline)";; esac
  done
  rm -rf $REMOTE_DIR
fi
REMOTE
}
