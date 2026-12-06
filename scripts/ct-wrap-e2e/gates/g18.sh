#!/usr/bin/env bash
# G18 host test before a merge: the release binaries of this checkout as real processes on
# this node -- control plane and edge on ports of their own -- and the product against them.
#  (1) ct-control-plane and ct-edge (release) start on loopback ports of this gate; the edge
#      announces the hybrid key exchange.
#  (2) Existing path, unchanged: an agent built from the ct-agent checkout onboards with a
#      join token, ct-client makes a round trip through the edge (the classical tunnel).
#  (3) ct-wrap against this control plane: `ct-agent expose` publishes its channel at the
#      control plane, `wrap join` fetches the manifest and redeems there, the session runs
#      over the edge.
#  (4) The edge admits a legacy-forward member on grant v2 (crate test with a real broker).
# Not run here: a Kubernetes node and prod-smoke.sh before/after a host change -- nothing
# was rolled out, production hosts were not touched.
GATE=G18; . "$(dirname "$0")/lib.sh"
need_agent
N=18; CP=$(port $N 0); EDGE=$(port $N 1); CHAN=$(port $N 2); ORIGIN=$(port $N 3); LISTEN=$(port $N 5); SVC=$(port $N 6); LOCAL=$(port $N 7)
BIN=$REPO/target/release
for b in ct-control-plane ct-edge ct-client; do
  [ -x "$BIN/$b" ] || (cd "$REPO" && cargo build -q --locked --release -p "$b" --features ct-wrap) >&2
done
mkdir -p "$OUT/bed"; cd "$OUT/bed"
# The testbed's own admin token: random per run, never printed.
ADMIN=$(python3 -c 'import os; print(os.urandom(32).hex())')
spawn cp env CT_CP_EDGE_ADMIN_TOKEN="$ADMIN" CT_CONTROL_PLANE_LISTEN="127.0.0.1:$CP" CT_CONTROL_PLANE_DB="$OUT/bed/cp.db" CT_ADMIN_SUPER_EMAIL=gates@ct-wrap.invalid "$BIN/ct-control-plane"
wait_tcp 127.0.0.1 "$CP" 20 || { cat "$OUT/cp.log" >&2; exit 2; }
spawn edge env CT_EDGE_ADMIN_TOKEN="$ADMIN" CT_EDGE_LISTEN="127.0.0.1:$EDGE" CT_EDGE_CHANNEL_LISTEN="127.0.0.1:$CHAN" CT_EDGE_CERT_OUT="$OUT/bed/edge-cert.der" CT_EDGE_CP_URL="http://127.0.0.1:$CP" CT_CONTROL_PLANE_URL="http://127.0.0.1:$CP" "$BIN/ct-edge"
wait_log "$OUT/edge.log" 'listening on' 20 || { cat "$OUT/edge.log" >&2; exit 2; }
check "control plane answers /healthz ($(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz"))" [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz")" = 200 ]
grep -h -E 'listening on|TLS key exchange' "$OUT/edge.log" "$OUT/cp.log" | sed 's/^/     /'
check "edge and control plane offer X25519MLKEM768 first" bash -c "grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/edge.log' && grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/cp.log'"
check "nothing of this testbed listens outside loopback" bash -c "! ss -Hlntu 2>/dev/null | grep -E ':($CP|$EDGE|$CHAN)\b' | grep -v -E '127\.0\.0\.1:'"

# (2) the classical tunnel, unchanged.
spawn origin python3 "$GATES_DIR/tools/echo.py" "$ORIGIN"
wait_tcp 127.0.0.1 "$ORIGIN"
TOKEN=$(curl -fsS --max-time 10 -X POST "http://127.0.0.1:$CP/enroll/issue" -H 'content-type: application/json' -H "x-ct-admin-token: $ADMIN" -d '{"tenant":"t1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null || true)
if [ -n "$TOKEN" ]; then
  spawn agent env CT_AGENT_STATE_DIR="$OUT/bed/agent-state" CT_AGENT_CP_URL="http://127.0.0.1:$CP" CT_AGENT_JOIN_TOKEN="$TOKEN" CT_AGENT_ID=gate-agent CT_AGENT_EDGE="127.0.0.1:$EDGE" CT_AGENT_ORIGIN="127.0.0.1:$ORIGIN" CT_AGENT_EDGE_CERT="$OUT/bed/edge-cert.der" CT_AGENT_CAPABILITY_OUT="$OUT/bed/capability.bin" CT_AGENT_ONBOARD_TIMEOUT_SECS=30 CT_AGENT_EDGE_CERT_WAIT_SECS=30 "$CT_AGENT_BIN" onboard
  for _ in $(seq 1 60); do [ -s "$OUT/bed/capability.bin" ] && break; sleep 0.5; done
  if [ -s "$OUT/bed/capability.bin" ]; then
    sleep 1
    set +e; RT=$(CT_CLIENT_CAPABILITY="$OUT/bed/capability.bin" CT_CLIENT_EDGE_CERT="$OUT/bed/edge-cert.der" CT_CLIENT_PAYLOAD=hello-gate-18 timeout 30 "$BIN/ct-client" 2>&1); set -e
    echo "$RT" >"$OUT/client.log"
    check "classical tunnel: agent onboarded, ct-client round trip through the edge ($(echo "$RT" | grep -o -E 'round-trip OK.*|via=[a-z]+' | head -1))" bash -c "grep -q 'round-trip OK' '$OUT/client.log'"
  else
    bad "classical tunnel: the agent did not register: $(grep -v -i -E 'token|secret' "$OUT/agent.log" | tail -3 | tr '\n' ' ' | cut -c1-300)"
  fi
  stop agent
else
  bad "classical tunnel: /enroll/issue gave no join token"
fi

# (3) ct-wrap against this control plane and edge.
stub svc "$OUT/svc" "$SVC"
set +e
agent_p expose init g18 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --plane-url "http://127.0.0.1:$CP" --service "legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/expose-init.log" 2>&1; irc=$?
set -e
FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
ID=$(agent_p expose show g18 2>/dev/null | awk '$1=="channel" {print $2; exit}')
note "expose init with the control plane as the channel's store: exit $irc, channel ${ID:-none}"
JOINED=1
if [ "$irc" = 0 ]; then
  spawn expose-g18 env CT_AGENT_STATE_DIR="$P_STATE" "$CT_AGENT_BIN" expose run g18
  wait_log "$OUT/expose-g18.log" 'session listener' 15 || true
  grep -h -i -E 'store|plane|publish|manifest|listen' "$OUT/expose-g18.log" | head -5 | sed 's/^/     /' | cut -c1-240
  CODE=$(agent_p expose invite g18 --label member 2>"$OUT/invite.log" | grep -E '^ctw1-' | tail -1 || true)
  note "control plane, its own route: GET /wrap/v1/channels/<id>/manifest -> HTTP $(curl -s -o "$OUT/cp-manifest.txt" -w '%{http_code}' "http://127.0.0.1:$CP/wrap/v1/channels/$ID/manifest") $(head -c 100 "$OUT/cp-manifest.txt" | tr -d '\n')"
  note "control plane, the route the agent asks: GET /ct-wrap/v1/channels/<id>/manifest -> HTTP $(curl -s -o "$OUT/cp-manifest2.txt" -w '%{http_code}' "http://127.0.0.1:$CP/ct-wrap/v1/channels/$ID/manifest") $(head -c 100 "$OUT/cp-manifest2.txt" | tr -d '\n')"
  if [ -n "$CODE" ]; then
    set +e; agent_u wrap join "$CODE" --name g18 --fingerprint "$FINGERPRINT" >"$OUT/join.log" 2>&1; JOINED=$?; set -e
    sed 's/^/     /' "$OUT/join.log" | cut -c1-240
  else
    sed 's/^/     /' "$OUT/invite.log" | cut -c1-240
  fi
fi
check "ct-wrap against the real control plane: expose publishes, wrap join redeems (init exit $irc, join exit $JOINED)" [ "$irc" = 0 -a "$JOINED" = 0 ]
if "$CT_AGENT_BIN" wrap run --help 2>&1 | grep -q -i -E 'edge|relay'; then
  ok "wrap run has an edge-mediated transport"
else
  bad "the session of ct-wrap does not run over the edge: ct-agent expose/wrap know only the direct QUIC path (no option for an edge or relay in \`wrap run --help\`)"
fi

# (4) the edge's admission on grant v2.
cd "$REPO"
if timeout 2400 cargo test --locked -p ct-edge --test wrap_legacy_forward_e2e >"$OUT/edge-e2e.log" 2>&1; then
  ok "ct-edge wrap_legacy_forward_e2e: $(grep -E '^test result' "$OUT/edge-e2e.log" | head -1)"
else
  bad "ct-edge wrap_legacy_forward_e2e failed: $(grep -E 'FAILED|panicked' "$OUT/edge-e2e.log" | head -3 | tr '\n' ' ')"
fi
bad "no run on a Kubernetes node, and prod-smoke.sh before/after a host change was not run (nothing was rolled out; production hosts untouched)"
finish
