#!/usr/bin/env bash
# G18 host test before a merge: the release binaries of this checkout as real processes on
# this node -- control plane and edge on ports of their own -- and the product against them.
#  (1) ct-control-plane and ct-edge (release) start on loopback ports of this gate; the edge
#      announces the hybrid key exchange.
#  (2) Existing path, unchanged: an agent built from the ct-agent checkout onboards with a
#      join token, ct-client makes a round trip through the edge (the classical tunnel).
#  (3) ct-wrap against this control plane and edge, one command per side: `ct-agent expose
#      <service>` publishes its channel at the control plane, `ct-agent wrap <code>` fetches
#      the manifest and redeems there, the session runs through the edge's channel relay,
#      and a revocation reaches the control plane and ends the member's process.
#  (4) The edge admits a legacy-forward member on grant v2 (crate test with a real broker).
# Not run here: a Kubernetes node and prod-smoke.sh before/after a host change -- nothing
# was rolled out, production hosts were not touched.
GATE=G18; . "$(dirname "$0")/lib.sh"
need_agent
N=18; CP=$(port $N 0); EDGE=$(port $N 1); CHAN=$(port $N 2); ORIGIN=$(port $N 3); LISTEN=$(port $N 5); SVC=$(port $N 6); LOCAL=$(port $N 7)
BIN=$BED_BIN
bed_up "$CP" "$EDGE" "$CHAN"; cd "$BED"
ADMIN=$(cat "$BED/admin")
check "control plane answers /healthz ($(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz"))" [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz")" = 200 ]
grep -h -E 'listening on|TLS key exchange' "$OUT/edge.log" "$OUT/cp.log" | sed 's/^/     /'
check "edge and control plane offer X25519MLKEM768 first" bash -c "grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/edge.log' && grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/cp.log'"
check "nothing of this testbed listens outside loopback" bash -c "! ss -Hlntu 2>/dev/null | grep -E ':($CP|$EDGE|$CHAN|$((CHAN + 1)))\b' | grep -v -E '127\.0\.0\.1:'"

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

# (3) ct-wrap against this control plane and this edge, one command per side. The provider
# has no listener a member could dial (no --listen, no --advertise): what it publishes at the
# control plane names the edge's relay and nothing else, so a session exists only through
# the edge. --map is here because both sides share this host and the service's port is taken.
stub svc "$OUT/svc" "$SVC"
spawn expose-g18 env CT_AGENT_STATE_DIR="$P_STATE" CT_OIDC_TOKEN_FILE="$BED/provider.jwt" "$CT_AGENT_BIN" expose "127.0.0.1:$SVC" --name g18 --control-plane "$BED_CP" --edge "$BED_RELAY" --edge-ca "$BED_CA"
CODE=$(invite_code "$OUT/expose-g18.log" || true)
# The publication is reported after the code is printed (see image-bed.sh): wait for it.
wait_log "$OUT/expose-g18.log" 'channel published at|cannot publish' 30 || true
ID=$(agent_p expose show g18 2>/dev/null | awk '$1=="channel" && !n++ {print $2}')
grep -h -E 'published|relay|cannot' "$OUT/expose-g18.log" | head -4 | sed 's/^/     /' | cut -c1-240
check "expose printed an invite code after publishing at the control plane (channel ${ID:-none})" bash -c "[ -n '$CODE' ] && grep -q 'channel published at' '$OUT/expose-g18.log'"
code=$(curl -s -o "$OUT/cp-manifest.json" -w '%{http_code}' "$BED_CP/wrap/v1/channels/$ID/manifest")
python3 -c '
import json, sys
m = bytes.fromhex(json.load(open(sys.argv[1]))["manifest"])
print("bytes", len(m), "relay-entry", ("relay://" + sys.argv[2]).encode() in m)
' "$OUT/cp-manifest.json" "$BED_RELAY" >"$OUT/cp-manifest.txt" 2>&1 || true
check "the control plane serves the channel's manifest on its own route (HTTP $code; $(cat "$OUT/cp-manifest.txt")) and the relay is in it" bash -c "[ '$code' = 200 ] && grep -q 'relay-entry True' '$OUT/cp-manifest.txt'"
check "one contract: GET /ct-wrap/v1/channels/<id>/manifest -> HTTP $(curl -s -o /dev/null -w '%{http_code}' "$BED_CP/ct-wrap/v1/channels/$ID/manifest") at the control plane, and nothing in ct-agent asks for that route" bash -c "! grep -rq '/ct-wrap/v1' '$CT_AGENT_REPO/native/src'"
if [ -n "$CODE" ]; then
  spawn wrap-g18 env CT_AGENT_STATE_DIR="$U_STATE" "$CT_AGENT_BIN" wrap "$CODE" --name g18 --map "g18=$LOCAL"
  wait_log "$OUT/wrap-g18.log" 'pq_e2e_established' 30 || true
  REPLY=""
  for _ in $(seq 1 100); do
    REPLY=$(printf 'canary g18\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL" 2>/dev/null || true)
    [ "$REPLY" = "ack g18" ] && break; sleep 0.2
  done
  check "one command per side: the member's bytes reach the provider's service and the answer comes back ($REPLY)" [ "$REPLY" = "ack g18" ]
  grep -h pq_e2e_established "$OUT/wrap-g18.log" | head -1 | sed 's/^/     /' | cut -c1-320
  check "the session runs over this edge's relay ($BED_RELAY), hop key exchange X25519MLKEM768" bash -c "grep pq_e2e_established '$OUT/wrap-g18.log' | grep 'path=relay' | grep 'peer=$BED_RELAY' | grep -q 'hop_key_exchange=X25519MLKEM768'"
  for _ in $(seq 1 30); do
    agent_u wrap status g18 --json >"$OUT/status.json" 2>/dev/null || true
    grep -q '"connected"' "$OUT/status.json" && break; sleep 0.2
  done
  check "wrap status: connected, path relay, the member's hop ends at $BED_RELAY" python3 -c 'import json,sys; l=json.load(open(sys.argv[1]))[0]["running"]["link"]; sys.exit(0 if (l["state"],l["path"],l["detail"])==("connected","relay",sys.argv[2]) else 1)' "$OUT/status.json" "$BED_RELAY"
  grep -h -E 'channel-join|relay' "$OUT/edge.log" | tail -4 | sed 's/^/     /' | cut -c1-240
  # The grant: signed on the provider's host, stored at the control plane as bytes.
  agent_p expose members g18 --json >"$OUT/members.json" 2>/dev/null || true
  MID=$(python3 -c 'import json,sys; print(next(m["id"] for m in json.load(open(sys.argv[1])) if m["state"]=="member"))' "$OUT/members.json" 2>/dev/null || true)
  check "the provider's journal has the member (id ${MID:-none}); an operator key exists in the provider's state and nowhere else in this testbed" bash -c "[ -n '$MID' ] && [ \$(find '$OUT' -name 'operator.key' | wc -l) = 1 ] && find '$P_STATE' -name operator.key | grep -q ."
  # Revocation through the control plane: the provider's signed list is published there,
  # the member's process ends with 77.
  WPID=$(awk '$2=="wrap-g18" {print $1}' "$OUT/pids")
  T0=$(date +%s.%N)
  agent_p expose revoke g18 "$MID" >"$OUT/revoke.log" 2>&1 || true
  for _ in $(seq 1 300); do kill -0 "$WPID" 2>/dev/null || break; sleep 0.05; done
  T1=$(date +%s.%N)
  check "revocation: \`wrap\` ended $(python3 -c "print(f'{$T1-$T0:.2f}')") s after \`expose revoke\` (limit 10 s): $(grep -h -E 'revoked' "$OUT/wrap-g18.log" | tail -1)" bash -c "! kill -0 $WPID 2>/dev/null && grep -q 'grant was revoked' '$OUT/wrap-g18.log' && python3 -c 'import sys; sys.exit(0 if $T1-$T0 <= 10 else 1)'"
  code=000
  for _ in $(seq 1 50); do
    code=$(curl -s -o "$OUT/cp-revocations.json" -w '%{http_code}' "$BED_CP/wrap/v1/channels/$ID/revocations")
    [ "$code" = 200 ] && break; sleep 0.2
  done
  check "the control plane serves the operator-signed revocation list (HTTP $code, $(wc -c <"$OUT/cp-revocations.json") bytes)" [ "$code" = 200 ]
  set +e; timeout 30 env CT_AGENT_STATE_DIR="$U_STATE" "$CT_AGENT_BIN" wrap run g18 --map "g18=$LOCAL" >"$OUT/again.log" 2>&1; rc=$?; set -e
  check "the revoked member's next \`wrap run\` exits with 77 and no session (rc=$rc)" bash -c "[ $rc = 77 ] && ! grep -q pq_e2e_established '$OUT/again.log'"
else
  bad "no invite code: $(tail -3 "$OUT/expose-g18.log" | tr '\n' ' ' | cut -c1-300)"
fi

# (4) the edge's admission on grant v2.
cd "$REPO"
if timeout 2400 cargo test --locked -p ct-edge --features ct-wrap --test wrap_legacy_forward_e2e >"$OUT/edge-e2e.log" 2>&1; then
  ok "ct-edge wrap_legacy_forward_e2e: $(grep -E '^test result' "$OUT/edge-e2e.log" | head -1)"
else
  bad "ct-edge wrap_legacy_forward_e2e failed: $(grep -E 'FAILED|panicked' "$OUT/edge-e2e.log" | head -3 | tr '\n' ' ')"
fi
bad "no run on a Kubernetes node, and prod-smoke.sh before/after a host change was not run (nothing was rolled out; production hosts untouched)"
finish
