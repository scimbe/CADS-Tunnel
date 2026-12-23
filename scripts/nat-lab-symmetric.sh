# scripts/nat-lab-symmetric.sh — #863: symmetric-NAT scenario of scripts/nat-lab.sh.
# SOURCED by scripts/nat-lab.sh when NAT_LAB_SCENARIO=symmetric (not run on its own).
#
# One REAL channel pair (ct-agent channel, brokered through the edge's relay, with
# CT_CHANNEL_DIRECT_UPGRADE=1) in two network namespaces, each behind its OWN NAT router
# namespace, plus the public host nsR running ct-edge + ct-control-plane:
#
#   nsA 10.0.1.2 -- natA [10.0.1.1 | 203.0.113.10] --+
#                                                     br0 (a bare L2 switch) -- nsR 203.0.113.1 (+ .2)
#   nsB 10.0.2.2 -- natB [10.0.2.1 | 203.0.113.20] --+
#
# Two phases, SAME topology and SAME rules; the only difference is the mapping policy of the
# two NAT routers' SNAT rule:
#
#   control    plain SNAT: the source port is kept when free = ENDPOINT-INDEPENDENT mapping.
#              natA additionally forwards every inbound UDP datagram to nsA (a DMZ host / full
#              cone), so the advertised reflexive candidate IS dialable. Expected: the in-band
#              upgrade succeeds ("cutting over"). If it does not, the lab cannot show an upgrade
#              at all and the verdict of the next phase would mean nothing -> the run fails.
#   symmetric  SNAT --random-fully: every new flow (= every new destination) gets a fresh random
#              source port = ENDPOINT-DEPENDENT mapping (RFC 4787 sec. 4.1, "symmetric NAT").
#              The edge's 'W' echo reports the port nsA's socket has TOWARD THE EDGE; the peer
#              dials exactly that address, but the mapping toward the peer is another port, which
#              nobody forwards. Expected: the pair stays on the relay, data keeps flowing.
#
# Asserted per phase (every assertion fatal):
#   * the mapping really is what the phase claims: one inner UDP socket (fixed source port) sends
#     to two different public destinations; the two observers must see the SAME source port
#     (control) / two DIFFERENT source ports (symmetric) - for both NATs;
#   * the direct dial falls back to the edge relay (initiator and acceptor log it);
#   * the upgrade was really attempted: initiator logs "offering direct candidate <natA-public>",
#     responder logs "peer offered direct candidate <natA-public>";
#   * control: "cutting over from relay" on both sides; symmetric: "staying on relay" on both
#     sides, and NO "cutting over";
#   * after the upgrade attempt is settled a second payload goes both ways byte-identical
#     (the session survived the attempt), neither member hit the timeout (rc != 124), no panic
#     in any log.
#
# Binaries (not built here; the scenario needs the REAL agent, which lives in scimbe/ct-agent):
#   NAT_LAB_BIN_DIR  directory with ct-edge and ct-control-plane (cargo build --release of THIS
#                    repo: -p ct-edge -p ct-control-plane)
#   CT_AGENT_BIN     the ct-agent release binary pinned by CT_AGENT_RELEASE
# A missing binary is exit 2 (testbed problem), never a skip: a skipped scenario must not read green.

SYM_REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SYM_OUT=$(mktemp -d)
BIN_DIR=${NAT_LAB_BIN_DIR:-}
AGENT=${CT_AGENT_BIN:-}
SYM_TIMEOUT=${NAT_LAB_SYMMETRIC_TIMEOUT:-90} # per member, seconds; hitting it (rc 124) fails the run
for b in "$BIN_DIR/ct-edge" "$BIN_DIR/ct-control-plane" "$AGENT"; do
  [ -f "$b" ] && [ -x "$b" ] || {
    echo "nat-lab[symmetric]: missing executable '$b' - set NAT_LAB_BIN_DIR (ct-edge, ct-control-plane) and CT_AGENT_BIN (ct-agent)" >&2
    exit 2
  }
done

NAT_A_PUB=203.0.113.10
NAT_B_PUB=203.0.113.20
RELAY_PUB=203.0.113.1
RELAY_PUB2=203.0.113.2 # second address of nsR: the second destination of the mapping probe
EDGE_PORT=4433         # ct-edge QUIC listener = the 'W' reflexive echo
CHAN_PORT=4440         # broker (UDP); the edge's relay listens on CHAN_PORT+1
CP_PORT=8081
PROBE_SPORT=40000      # fixed inner source port of the mapping probe

sym_pass=0 sym_fail=0
sym_ok() { echo "PASS: $1"; sym_pass=$((sym_pass + 1)); }
sym_bad() { echo "FAIL: $1"; sym_fail=$((sym_fail + 1)); }
sym_check() { local text=$1; shift; if "$@" >/dev/null 2>&1; then sym_ok "$text"; else sym_bad "$text"; fi; }

PIDS=()
sym_teardown() {
  set +e
  local p
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -TERM -- "-$p" 2>/dev/null; done
  sleep 0.3
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -KILL -- "-$p" 2>/dev/null; done
  PIDS=()
  for ns in nsA nsB natA natB nsR; do ip netns del "$ns" 2>/dev/null; done
  for l in vRbr bnatA bnatB br0; do ip link del "$l" 2>/dev/null; done
}
sym_final() { local rc=$?; sym_teardown; [ "${NAT_LAB_KEEP:-0}" = 1 ] || rm -rf "$SYM_OUT"; exit $rc; }
trap sym_final EXIT
sym_teardown

# --- topology: one router namespace per NAT, joined by a bridge -------------------------------
# $1 = mapping: "cone" (plain SNAT) | "symmetric" (SNAT --random-fully)
sym_topology() {
  local mapping=$1 snat_extra=""
  [ "$mapping" = symmetric ] && snat_extra="--random-fully"
  ip link add br0 type bridge
  ip link set br0 up
  ip netns add nsR
  ip link add vR type veth peer name vRbr
  ip link set vR netns nsR
  ip link set vRbr master br0
  ip link set vRbr up
  ip netns exec nsR ip addr add "${RELAY_PUB}/24" dev vR
  ip netns exec nsR ip addr add "${RELAY_PUB2}/24" dev vR
  ip netns exec nsR ip link set vR up
  ip netns exec nsR ip link set lo up
  local host nat net pub
  for spec in "nsA natA 1 $NAT_A_PUB" "nsB natB 2 $NAT_B_PUB"; do
    read -r host nat net pub <<<"$spec"
    ip netns add "$nat"
    ip netns add "$host"
    ip link add "w${nat}" type veth peer name "b${nat}"
    ip link set "w${nat}" netns "$nat"
    ip link set "b${nat}" master br0
    ip link set "b${nat}" up
    ip netns exec "$nat" ip addr add "${pub}/24" dev "w${nat}"
    ip netns exec "$nat" ip link set "w${nat}" up
    ip netns exec "$nat" ip link set lo up
    ip link add "l${nat}" type veth peer name "h${host}"
    ip link set "l${nat}" netns "$nat"
    ip link set "h${host}" netns "$host"
    ip netns exec "$nat" ip addr add "10.0.${net}.1/24" dev "l${nat}"
    ip netns exec "$nat" ip link set "l${nat}" up
    ip netns exec "$host" ip addr add "10.0.${net}.2/24" dev "h${host}"
    ip netns exec "$host" ip link set "h${host}" up
    ip netns exec "$host" ip link set lo up
    ip netns exec "$host" ip route add default via "10.0.${net}.1"
    ip netns exec "$nat" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
    # shellcheck disable=SC2086 # snat_extra is either empty or one flag
    ip netns exec "$nat" iptables -t nat -A POSTROUTING -s "10.0.${net}.0/24" -o "w${nat}" -j SNAT --to-source "$pub" $snat_extra
    # a home-router filter: unsolicited NEW traffic to the router itself is dropped
    ip netns exec "$nat" iptables -A INPUT -i "w${nat}" -m conntrack --ctstate NEW -j DROP
  done
  # natA only: every inbound UDP datagram goes to nsA (DMZ host). This takes the NAT's FILTERING
  # out of the picture for the initiator, so that the phases differ in the MAPPING alone.
  ip netns exec natA iptables -t nat -A PREROUTING -i wnatA -p udp -j DNAT --to-destination 10.0.1.2
}

# --- mapping probe: does the NAT map per destination? -----------------------------------------
# One inner UDP socket with a pinned source port sends to two destinations (nsR has two public
# addresses); each destination's observer reports the source address:port it saw. Pinning the port
# is what makes the answer mean something: without it two different ports would prove nothing.
sym_probe() { # $1 = namespace of the host -> prints "ip1:port1 ip2:port2"
  local ns=$1 out; out=$(mktemp -p "$SYM_OUT")
  ip netns exec nsR python3 - "$RELAY_PUB" "$RELAY_PUB2" >"$out" <<'PY' &
import select, socket, sys
socks = []
for i, ip in enumerate(sys.argv[1:3]):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 9500 + i))
    socks.append(s)
seen = {}
end = __import__("time").time() + 6
while len(seen) < 2 and __import__("time").time() < end:
    r, _, _ = select.select(socks, [], [], 0.5)
    for s in r:
        _, (sip, sport) = s.recvfrom(64)
        seen[s.getsockname()[0]] = f"{sip}:{sport}"
print(" ".join(seen.get(ip, "none") for ip in sys.argv[1:3]))
PY
  local obs=$!
  sleep 0.5
  ip netns exec "$ns" python3 - "$RELAY_PUB" "$RELAY_PUB2" "$PROBE_SPORT" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[3])))
for i, ip in enumerate(sys.argv[1:3]):
    s.sendto(b"x", (ip, 9500 + i))
PY
  wait "$obs" 2>/dev/null || true
  cat "$out"
  rm -f "$out"
}

# $1 = phase (cone|symmetric)
sym_assert_mapping() {
  local phase=$1 ns pub got a b
  for spec in "nsA $NAT_A_PUB" "nsB $NAT_B_PUB"; do
    read -r ns pub <<<"$spec"
    got=$(sym_probe "$ns"); a=${got%% *}; b=${got##* }
    echo "  mapping probe ${ns} (inner socket port ${PROBE_SPORT}) -> ${RELAY_PUB} seen as ${a}, -> ${RELAY_PUB2} seen as ${b}"
    if [ "$phase" = cone ]; then
      sym_check "control: ${ns} mapping is endpoint-INDEPENDENT (same public port ${PROBE_SPORT} toward both destinations)" \
        test "$a" = "${pub}:${PROBE_SPORT}" -a "$b" = "${pub}:${PROBE_SPORT}"
    else
      sym_check "symmetric: ${ns} mapping is endpoint-DEPENDENT (two destinations see two different source ports of ONE inner socket)" \
        bash -c "[ '${a%%:*}' = '$pub' ] && [ '${b%%:*}' = '$pub' ] && [ '${a##*:}' != '${b##*:}' ] && [ '${a##*:}' != none ] && [ '${b##*:}' != none ]"
    fi
  done
}

# --- the real stack: edge + control plane in nsR, a brokered channel pair behind the NATs -----
sym_wait_log() { # file pattern seconds
  local i
  for i in $(seq 1 $((${3:-15} * 10))); do grep -Eq "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  return 1
}
sym_spawn() { # name ns command... ; ns "-" = root namespace
  local name=$1 ns=$2; shift 2
  if [ "$ns" = - ]; then setsid timeout 300 "$@" </dev/null >"$SYM_OUT/$name.log" 2>&1 &
  else setsid timeout 300 ip netns exec "$ns" "$@" </dev/null >"$SYM_OUT/$name.log" 2>&1 &
  fi
  PIDS+=("$!")
}

sym_stack_up() {
  local bed=$SYM_OUT/bed; mkdir -p "$bed"
  (umask 077
   python3 -c 'import os; print(os.urandom(32).hex())' >"$bed/admin"
   openssl genrsa -out "$bed/oidc.key" 2048 2>/dev/null)
  openssl rsa -in "$bed/oidc.key" -pubout -out "$bed/oidc.pub.pem" 2>/dev/null
  local issuer=https://oidc.nat-lab.invalid/realms/lab admin; admin=$(cat "$bed/admin")
  sym_spawn cp nsR env CT_CP_EDGE_ADMIN_TOKEN="$admin" CT_CONTROL_PLANE_LISTEN="0.0.0.0:${CP_PORT}" \
    CT_CONTROL_PLANE_DB="$bed/cp.db" CT_ADMIN_SUPER_EMAIL=lab@nat-lab.invalid CT_OIDC_ISSUER="$issuer" \
    CT_OIDC_PUBKEY_PATH="$bed/oidc.pub.pem" "$BIN_DIR/ct-control-plane"
  sym_spawn edge nsR env CT_EDGE_ADMIN_TOKEN="$admin" CT_EDGE_LISTEN="${RELAY_PUB}:${EDGE_PORT}" \
    CT_EDGE_CHANNEL_LISTEN="${RELAY_PUB}:${CHAN_PORT}" CT_EDGE_CERT_OUT="$bed/edge-cert.der" \
    CT_EDGE_CP_URL="http://127.0.0.1:${CP_PORT}" CT_CONTROL_PLANE_URL="http://127.0.0.1:${CP_PORT}" "$BIN_DIR/ct-edge"
  sym_wait_log "$SYM_OUT/edge.log" 'listening on' 25 || { echo "nat-lab[symmetric]: edge did not start:" >&2; tail -5 "$SYM_OUT/edge.log" >&2; return 1; }
  local i; for i in $(seq 1 100); do [ -s "$bed/edge-cert.der" ] && break; sleep 0.1; done
  python3 "$SYM_REPO/scripts/ct-wrap-e2e/gates/tools/testjwt.py" "$bed/oidc.key" "$issuer" owner-nat-lab >"$bed/owner.jwt"
}

# $1 = phase
sym_run_pair() {
  local phase=$1 bed=$SYM_OUT/bed w=$SYM_OUT/$1; mkdir -p "$w"
  eval "$("$AGENT" channel init | grep '^export ' | sed 's/CT_CHANNEL_/A_/')"
  eval "$("$AGENT" channel init | grep '^export ' | sed 's/CT_CHANNEL_/B_/')"
  local opout opkey oppub
  opout=$("$AGENT" channel operator-init)
  opkey=$(echo "$opout" | sed -n 's/^export CT_CHANNEL_OPERATOR_KEY=//p'); oppub=$(echo "$opout" | sed -n 's/^#   operator_pubkey = //p')
  local prov
  prov=$(ip netns exec nsR env CT_AGENT="$AGENT" CT_AGENT_CP_URL="http://127.0.0.1:${CP_PORT}" OIDC_TOKEN="$(cat "$bed/owner.jwt")" \
    OPERATOR_KEY="$opkey" OPERATOR_PUBKEY="$oppub" SIDE_A_NAME=ini SIDE_A_HOLDER_KEY="$A_HOLDER_KEY" SIDE_A_NOISE_KEY="$A_NOISE_KEY" \
    SIDE_A_NOISE_PUBKEY="$A_NOISE_PUBKEY" SIDE_B_NAME=acc SIDE_B_HOLDER_KEY="$B_HOLDER_KEY" SIDE_B_NOISE_KEY="$B_NOISE_KEY" \
    SIDE_B_NOISE_PUBKEY="$B_NOISE_PUBKEY" GRANT_TTL_SECS=600 bash "$SYM_REPO/scripts/channel-ops/provision-link-channel.sh" 2>"$w/provision.err") \
    || { echo "nat-lab[symmetric]: provisioning failed: $(tail -2 "$w/provision.err" | cut -c1-200)" >&2; return 1; }
  local ga gb
  ga=$(echo "$prov" | sed -n 's/^ini_GRANT=//p'); gb=$(echo "$prov" | sed -n 's/^acc_GRANT=//p')
  [ -n "$ga" ] && [ -n "$gb" ] || { echo "nat-lab[symmetric]: provisioning gave no grants" >&2; return 1; }

  # payloads: chunk 1 goes right away (relay), chunk 2 only after the upgrade attempt has settled
  local d; for d in a1 a2 b1 b2; do head -c 65536 /dev/urandom >"$w/$d.bin"; done
  cat "$w/a1.bin" "$w/a2.bin" >"$w/a2b.expect"; cat "$w/b1.bin" "$w/b2.bin" >"$w/b2a.expect"
  # chunk 2 waits until BOTH members logged how the attempt ended (or 45 s)
  settle() { local i; for i in $(seq 1 450); do
      grep -Eq 'staying on relay|cutting over' "$w/a.err" 2>/dev/null && grep -Eq 'staying on relay|cutting over' "$w/b.err" 2>/dev/null && break; sleep 0.1; done; sleep 2; }
  local common=("CT_CHANNEL_BROKER=${RELAY_PUB}:${CHAN_PORT}" "CT_CHANNEL_RELAY=${RELAY_PUB}:$((CHAN_PORT + 1))" \
    "CT_AGENT_CP_URL=http://${RELAY_PUB}:${CP_PORT}" "CT_CHANNEL_DIRECT_UPGRADE=1" "CT_CHANNEL_REFLEXIVE_EDGE=${RELAY_PUB}:${EDGE_PORT}" \
    "PATH=$PATH" "HOME=$HOME")
  : >"$w/a.err"; : >"$w/b.err"
  local ra rb
  ( set +e +o pipefail; (cat "$w/b1.bin"; settle; cat "$w/b2.bin"; sleep 4) | ip netns exec nsB env -i "${common[@]}" CT_AGENT_STATE_DIR="$w/b-state" \
      CT_CHANNEL_ROLE=accept CT_CHANNEL_LISTEN=0.0.0.0:7001 CT_CHANNEL_ADVERTISE="${NAT_B_PUB}:7001" CT_CHANNEL_HOLDER_KEY="$B_HOLDER_KEY" \
      CT_CHANNEL_NOISE_KEY="$B_NOISE_KEY" CT_CHANNEL_GRANT="$gb" setsid timeout "$SYM_TIMEOUT" "$AGENT" channel >"$w/b.out" 2>"$w/b.err"; echo $? >"$w/b.rc" ) &
  local pb=$!
  sleep 1.5
  ( set +e +o pipefail; (cat "$w/a1.bin"; settle; cat "$w/a2.bin"; sleep 4) | ip netns exec nsA env -i "${common[@]}" CT_AGENT_STATE_DIR="$w/a-state" \
      CT_CHANNEL_ROLE=initiate CT_CHANNEL_LISTEN=0.0.0.0:7001 CT_CHANNEL_ADVERTISE="${NAT_A_PUB}:7001" CT_CHANNEL_HOLDER_KEY="$A_HOLDER_KEY" \
      CT_CHANNEL_NOISE_KEY="$A_NOISE_KEY" CT_CHANNEL_GRANT="$ga" setsid timeout "$SYM_TIMEOUT" "$AGENT" channel >"$w/a.out" 2>"$w/a.err"; echo $? >"$w/a.rc" ) &
  local pa=$!
  wait "$pa" || true; wait "$pb" || true
  ra=$(cat "$w/a.rc" 2>/dev/null || echo ?); rb=$(cat "$w/b.rc" 2>/dev/null || echo ?)

  echo "  members exited: initiator rc=${ra}, acceptor rc=${rb} (124 = timeout); received $(wc -c <"$w/b.out") B at the acceptor, $(wc -c <"$w/a.out") B at the initiator"
  echo "  --- upgrade-relevant log lines (initiator, then acceptor) ---"
  grep -h -E 'falling back|going straight|#104 upgrade' "$w/a.err" | sed 's/^/  [A] /'
  grep -h -E 'falling back|going straight|#104 upgrade' "$w/b.err" | sed 's/^/  [B] /'

  sym_check "${phase}: initiator fell back from the direct dial to the edge relay" grep -Eq 'falling back to the edge relay' "$w/a.err"
  sym_check "${phase}: acceptor fell back to the edge relay" grep -Eq 'falling back to the edge relay|going straight to the edge relay' "$w/b.err"
  sym_check "${phase}: the upgrade was really attempted - initiator offered ${NAT_A_PUB}:<port> in-band" grep -q "offering direct candidate ${NAT_A_PUB}:" "$w/a.err"
  sym_check "${phase}: responder received the offer (${NAT_A_PUB}:<port>)" grep -q "peer offered direct candidate ${NAT_A_PUB}:" "$w/b.err"
  if [ "$phase" = cone ]; then
    sym_check "control: the upgrade succeeds under endpoint-independent mapping (cutting over, both sides)" \
      bash -c "grep -q 'cutting over from relay' '$w/a.err' && grep -q 'cutting over from relay' '$w/b.err'"
  else
    sym_check "symmetric: the pair STAYS on the relay (both sides log 'staying on relay')" \
      bash -c "grep -q 'staying on relay' '$w/a.err' && grep -q 'staying on relay' '$w/b.err'"
    sym_check "symmetric: no member cut over to a direct path" bash -c "! grep -q 'cutting over' '$w/a.err' '$w/b.err'"
  fi
  sym_check "${phase}: data after the upgrade attempt: $(wc -c <"$w/a2b.expect") B initiator->acceptor byte-identical" cmp -s "$w/a2b.expect" "$w/b.out"
  sym_check "${phase}: data after the upgrade attempt: $(wc -c <"$w/b2a.expect") B acceptor->initiator byte-identical" cmp -s "$w/b2a.expect" "$w/a.out"
  sym_check "${phase}: no hang - both members ended before the ${SYM_TIMEOUT}s bound (rc ${ra}/${rb}, not 124)" \
    bash -c "[ '$ra' != 124 ] && [ '$rb' != 124 ] && [ '$ra' != '?' ] && [ '$rb' != '?' ]"
  sym_check "${phase}: no panic in agents, edge or control plane" bash -c "! grep -qi 'panicked' '$w/a.err' '$w/b.err' '$SYM_OUT/edge.log' '$SYM_OUT/cp.log'"
}

echo "== nat-lab scenario: symmetric NAT + channel pair + CT_CHANNEL_DIRECT_UPGRADE=1 (ct-agent $("$AGENT" --version 2>/dev/null | awk '{print $2}')) =="
for phase in cone symmetric; do
  echo "-- phase: ${phase} --"
  sym_teardown
  sym_topology "$phase"
  sym_check "${phase}: nsA reaches the public host" ip netns exec nsA ping -c1 -W1 "$RELAY_PUB"
  sym_check "${phase}: nsB reaches the public host" ip netns exec nsB ping -c1 -W1 "$RELAY_PUB"
  sym_assert_mapping "$phase"
  if sym_stack_up && sym_run_pair "$phase"; then :; else sym_bad "${phase}: stack or pair could not be run"; fi
  # the symmetric phase proves nothing if the control phase could not upgrade
  if [ "$phase" = cone ] && ! grep -q 'cutting over from relay' "$SYM_OUT/cone/a.err" 2>/dev/null; then
    echo "INCONCLUSIVE: the control phase did not upgrade; this lab cannot show a direct path, so the symmetric verdict would prove nothing"
    sym_bad "control phase did not upgrade - run aborted before the symmetric phase"
    break
  fi
done

echo "== nat-lab[symmetric]: ${sym_pass} passed, ${sym_fail} failed =="
[ "$sym_fail" -eq 0 ]
