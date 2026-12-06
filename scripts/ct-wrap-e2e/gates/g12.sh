#!/usr/bin/env bash
# G12 target policy.
#  Provider side: 169.254.0.0/16 is never a target, another host only with --allow-remote, a
#  service that trusts every local client only with --accept-loopback-trust.
#  Member side (SOCKS entrance of `wrap run`): names that are not services of the channel,
#  address literals (the provider's loopback, a neighbour port, 169.254.169.254) get no
#  connection; the neighbour service on the provider's host sees no connection at all.
#  A member whose grant does not verify reaches no stream.
#  Engine level: ct-agent's policy and forward tests (a member asking for a target the
#  manifest does not name).
GATE=G12; . "$(dirname "$0")/lib.sh"; . "$GATES_DIR/legacy.sh"
need_agent
N=12; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4); NEIGHBOUR=$(port $N 5); SOCKS=$(port $N 6); REDIS=$(port $N 10)

init() { agent_p expose init "$@" 2>&1; }
refused() { # text, then init arguments: must fail with exit code 64
  local text=$1 out rc; shift
  set +e; out=$(init "$@"); rc=$?; set -e
  if [ "$rc" = 64 ]; then ok "$text (exit 64: $(echo "$out" | head -1 | cut -c1-110))"; else bad "$text: exit $rc: $(echo "$out" | head -2 | tr '\n' ' ')"; fi
  agent_p expose remove "${1}" --yes >/dev/null 2>&1 || true
}
refused "expose refuses the cloud metadata address" p1 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "meta=169.254.169.254:80"
refused "expose refuses it with --allow-remote too" p2 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "meta=169.254.169.254:80" --allow-remote
refused "expose refuses a link-local neighbour" p3 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "ll=169.254.10.10:22" --allow-remote
refused "expose refuses another host without --allow-remote" p4 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "far=192.0.2.10:5432"
set +e; out=$(init p5 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "far=192.0.2.10:5432" --allow-remote); rc=$?; set -e
check "expose accepts another host with --allow-remote (exit $rc)" [ "$rc" = 0 ]
agent_p expose remove p5 --yes >/dev/null 2>&1 || true
refused "expose refuses a well-known trusting port (redis 6379) without --accept-loopback-trust" p6 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "cache=127.0.0.1:6379"

# A real unauthenticated redis on an unusual port: found by the probe when `expose run` starts.
LEGACY_REDIS_AUTH="" legacy_start redis-open "$REDIS"
init p7 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "cache=127.0.0.1:$REDIS" >"$OUT/p7-init.log" 2>&1 || true
set +e; CT_AGENT_STATE_DIR=$P_STATE timeout 20 "$CT_AGENT_BIN" expose run p7 >"$OUT/p7-run.log" 2>&1; rc=$?; set -e
if [ "$rc" = 64 ]; then
  ok "expose run refuses an unauthenticated redis on port $REDIS"
else
  # Not part of G12's definition (decision 11 asks for a heuristic): recorded, not counted.
  note "FINDING: an unauthenticated redis on a port other than 6379 is exposed without --accept-loopback-trust (exit $rc; the probe in native/src/wrap/policy.rs only looks at ports 6379 and 11211)"
fi
agent_p expose remove p7 --yes >/dev/null 2>&1 || true

stub svc "$OUT/svc" "$SVC"
stub neighbour "$OUT/neighbour" "$NEIGHBOUR"
channel_up g12 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
wrap_up g12 --socks "$SOCKS"
N0=$(stub_stat "$OUT/neighbour" connections)
socks() { python3 "$GATES_DIR/tools/socks.py" "$SOCKS" "$@" 2>&1 | tr '\n' ' '; }
R=$(socks legacy.g12.wrap.internal 80 "canary via-socks")
check "SOCKS: the channel's service name is served ($R)" bash -c "echo '$R' | grep -q 'answer ack via-socks'"
denied() { local r; r=$(socks "$2" "$3" "canary x"); if echo "$r" | grep -q -E '^reply 0 '; then bad "SOCKS: $1 was granted ($r)"; else ok "SOCKS: $1 is refused ($r)"; fi; }
denied "a name that is no service of the channel" nope.g12.wrap.internal 80
denied "a service name of another channel" legacy.other.wrap.internal 80
denied "the provider's loopback as an address, service port" 127.0.0.1 "$SVC"
denied "the provider's loopback as an address, neighbour port" 127.0.0.1 "$NEIGHBOUR"
denied "localhost by name, neighbour port" localhost "$NEIGHBOUR"
denied "the cloud metadata address" 169.254.169.254 80
denied "an internet name" example.com 443
check "the neighbour service on the provider's host saw no connection (before $N0, after $(stub_stat "$OUT/neighbour" connections))" [ "$N0" = "$(stub_stat "$OUT/neighbour" connections)" ]

# A member whose stored grant no longer verifies.
stop wrap-g12; sleep 1
C0=$(stub_stat "$OUT/svc" connections)
cp "$U_STATE/wrap/join/g12/grant.bin" "$OUT/grant.bin.orig"
python3 -c 'import sys; p=sys.argv[1]; d=bytearray(open(p,"rb").read()); d[len(d)//2]^=1; open(p,"wb").write(d)' "$U_STATE/wrap/join/g12/grant.bin"
set +e; CT_AGENT_STATE_DIR=$U_STATE timeout 25 "$CT_AGENT_BIN" wrap run g12 >"$OUT/wrap-badgrant.log" 2>&1; rc=$?; set -e
check "a member with a grant that does not verify gets no session (exit $rc: $(tail -1 "$OUT/wrap-badgrant.log" | cut -c1-110))" bash -c "! grep -q pq_e2e_established '$OUT/wrap-badgrant.log' && [ $rc != 0 ]"
check "and the service saw no new connection (before $C0, after $(stub_stat "$OUT/svc" connections))" [ "$C0" = "$(stub_stat "$OUT/svc" connections)" ]

if (cd "$CT_AGENT_REPO" && timeout 2400 cargo test --locked -p ct-agent --lib -- wrap::policy wrap::fwd wrap::e2e_tests::only_the_grant) >"$OUT/engine.log" 2>&1; then
  ok "ct-agent policy and forward engine: $(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$OUT/engine.log" | tail -1) tests"
else
  bad "ct-agent policy/forward tests failed: $(grep FAILED "$OUT/engine.log" | head -3 | tr '\n' ' ')"
fi
finish
