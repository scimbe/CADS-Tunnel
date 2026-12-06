#!/usr/bin/env bash
# G9 revocation on real nodes: `expose revoke` ends a member's running stream within 10 s.
#
# Two nodes, no mock: the provider (expose, the legacy service) runs on the second node
# (GATES_REMOTE), the member (wrap, the legacy client) on this one. Only processes of this
# account on high ports are started there, and its directory is removed afterwards.
#
# Measured on this node's clock: from the moment `expose revoke` is sent (before the ssh
# round trip, so the measurement errs against the product) to the moment the client's
# connection stops carrying data, and to the exit of `wrap run` with code 77.
#
# Both paths of the profile are measured, three runs each:
#  direct  the member dials the provider's own listener on the second node;
#  relay   the provider has no listener a member could dial. A control plane and an edge of
#          this checkout run on the second node (ports of this gate, this account), the
#          provider publishes there and waits at the edge's channel relay; the member on
#          this node finds only `relay://` in the manifest and its session crosses the
#          network to that edge. The revocation is signed on the provider's host.
GATE=G9; . "$(dirname "$0")/lib.sh"
need_agent; remote_need
N=9; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
CP=$(port $N 10); EDGE=$(port $N 11); CHAN=$(port $N 12); RELAY=$((CHAN + 1)); LOCAL_R=$(port $N 5)
LIMIT=${G9_LIMIT:-10}
remote_ports_free "$SVC" "$LISTEN" "$CP" "$EDGE" "$CHAN" "$RELAY"
bed_build; bed_keys; bed_token provider "$BED/provider.jwt"
remote_setup
remote_spawn stub "python3 tools/stub.py --dir svc --tcp $SVC"
remote_agent "expose init g9 --listen 0.0.0.0:$LISTEN --advertise $GATES_REMOTE_IP:$LISTEN --service legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/expose-init.log" 2>&1
FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
remote_spawn expose "./ct-agent expose run g9"
sleep 2
CHANNEL=g9; FP=$FINGERPRINT; LPORT=$LOCAL
measure() { # label -> prints seconds until broken; leaves wrap exit code in $OUT/<label>.rc
  local label=$1 code t0 broken
  code=$(remote_agent "expose invite $CHANNEL --label $label" 2>/dev/null | grep -E '^ctw1-' | tail -1)
  CT_AGENT_STATE_DIR=$U_STATE "$CT_AGENT_BIN" wrap join "$code" --name "$label" --fingerprint "$FP" >>"$OUT/join.log" 2>&1
  ( CT_AGENT_STATE_DIR=$U_STATE setsid timeout 300 "$CT_AGENT_BIN" wrap run "$label" >"$OUT/wrap-$label.log" 2>&1; echo "$? $(date +%s.%N)" >"$OUT/$label.rc" ) &
  echo "$! wrapsh-$label" >>"$OUT/pids"
  wait_log "$OUT/wrap-$label.log" 'pq_e2e_established' 30
  spawn "hold-$label" python3 "$GATES_DIR/tools/hold.py" "$LPORT" --interval 0.05
  wait_log "$OUT/hold-$label.log" '^up ' 10
  sleep 3   # a stream that has been carrying data for a while
  t0=$(date +%s.%N)
  remote_agent "expose revoke $CHANNEL $label" >"$OUT/revoke-$label.log" 2>&1
  wait_log "$OUT/hold-$label.log" '^broken ' 40 || true
  broken=$(awk '$1=="broken" {print $2}' "$OUT/hold-$label.log")
  [ -n "$broken" ] || { echo none; return; }
  for _ in $(seq 1 300); do [ -s "$OUT/$label.rc" ] && break; sleep 0.1; done
  python3 -c "import sys; print(f'{float(sys.argv[1])-float(sys.argv[2]):.2f}')" "$broken" "$t0"
  echo "$t0" >"$OUT/$label.t0"
}
# three_runs <path name> <label prefix> <pattern the session line must match>
three_runs() {
  local path=$1 prefix=$2 want=$3 run D RC EXIT_AT
  WORST=0
  for run in a b c; do
    D=$(measure "$prefix$run")
    RC=$(cut -d' ' -f1 "$OUT/$prefix$run.rc" 2>/dev/null || echo none)
    EXIT_AT=$(python3 -c "import sys; a=open(sys.argv[1]).read().split(); print(f'{float(a[1])-float(open(sys.argv[2]).read()):.2f}')" "$OUT/$prefix$run.rc" "$OUT/$prefix$run.t0" 2>/dev/null || echo none)
    if [ "$D" = none ]; then bad "run $run ($path path): the stream was still up 40 s after the revocation"; continue; fi
    check "run $run ($path path, two nodes): stream ended $D s after revoke (limit $LIMIT s), wrap exited with code $RC after $EXIT_AT s" python3 -c "import sys; sys.exit(0 if float('$D') <= $LIMIT and '$RC' == '77' else 1)"
    check "run $run: the session it ended was on the $path path ($(grep -h -o -E 'path=[a-z]+ peer=[^ ]+' "$OUT/wrap-$prefix$run.log" | head -1))" bash -c "grep pq_e2e_established '$OUT/wrap-$prefix$run.log' | head -1 | grep -q -E '$want'"
    WORST=$(python3 -c "print(max(float('$WORST'), float('$D')))")
    grep -h -E 'revoked|refused|ended' "$OUT/wrap-$prefix$run.log" | tail -1 | sed 's/^/     /'
  done
  note "$path path, worst of three runs: $WORST s; provider on $GATES_REMOTE_IP, member on $(hostname)"
}
three_runs direct m "path=direct peer=$GATES_REMOTE_IP:$LISTEN"
# A revoked member gets no new session.
if CT_AGENT_STATE_DIR=$U_STATE timeout 30 "$CT_AGENT_BIN" wrap run ma >"$OUT/again.log" 2>&1; then rc=0; else rc=$?; fi
check "a revoked member's next \`wrap run\` exits with 77 and no session (rc=$rc)" bash -c "[ $rc = 77 ] && ! grep -q pq_e2e_established '$OUT/again.log'"

# ---- the relay path: control plane and edge of this checkout on the second node ---------
# The testbed's secrets are made here (bed_keys) and copied; they appear on no command line.
cat >"$BED/cp.sh" <<SH
cd bed && export CT_CP_EDGE_ADMIN_TOKEN=\$(cat admin) CT_CONTROL_PLANE_LISTEN=0.0.0.0:$CP CT_CONTROL_PLANE_DB=\$PWD/cp.db CT_ADMIN_SUPER_EMAIL=gates@ct-wrap.invalid CT_OIDC_ISSUER=$BED_ISSUER CT_OIDC_PUBKEY_PATH=\$PWD/oidc.pub.pem && exec ../ct-control-plane
SH
cat >"$BED/edge.sh" <<SH
cd bed && export CT_EDGE_ADMIN_TOKEN=\$(cat admin) CT_EDGE_LISTEN=127.0.0.1:$EDGE CT_EDGE_CHANNEL_LISTEN=0.0.0.0:$CHAN CT_EDGE_CERT_OUT=\$PWD/edge-cert.der CT_EDGE_CP_URL=http://127.0.0.1:$CP CT_CONTROL_PLANE_URL=http://127.0.0.1:$CP && exec ../ct-edge
SH
rsh "mkdir -m 700 $REMOTE_DIR/bed"
# shellcheck disable=SC2086
scp -q -o BatchMode=yes ${GATES_REMOTE_SSH_OPTS:-} "$BED_BIN/ct-control-plane" "$BED_BIN/ct-edge" "$GATES_REMOTE:$REMOTE_DIR/"
# shellcheck disable=SC2086
scp -q -p -o BatchMode=yes ${GATES_REMOTE_SSH_OPTS:-} "$BED/admin" "$BED/oidc.pub.pem" "$BED/provider.jwt" "$BED/cp.sh" "$BED/edge.sh" "$GATES_REMOTE:$REMOTE_DIR/bed/"
remote_spawn cp "bash bed/cp.sh"
wait_tcp "$GATES_REMOTE_IP" "$CP" 20 || { rsh "tail -5 $REMOTE_DIR/cp.log" >&2; exit 2; }
remote_spawn edge "bash bed/edge.sh"
for _ in $(seq 1 100); do rsh "test -s $REMOTE_DIR/bed/edge-cert.der && grep -q 'channel RELAY on' $REMOTE_DIR/edge.log" && break; sleep 0.3; done
rsh "grep -h -E 'listening on|channel RELAY on|OIDC enabled' $REMOTE_DIR/cp.log $REMOTE_DIR/edge.log" | sed 's/^/     /' | cut -c1-200
# From here on the provider's commands carry its login for the control plane.
remote_agent() { rsh "cd $REMOTE_DIR && CT_AGENT_STATE_DIR=\$PWD/state CT_OIDC_TOKEN_FILE=\$PWD/bed/provider.jwt ./ct-agent $*"; }
remote_agent "expose init g9r --service legacy=127.0.0.1:$SVC@$LOCAL_R --control-plane http://$GATES_REMOTE_IP:$CP --edge $GATES_REMOTE_IP:$RELAY --edge-ca bed/edge-cert.der" >"$OUT/expose-init-relay.log" 2>&1 \
  || { cat "$OUT/expose-init-relay.log" >&2; exit 2; }
FP=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init-relay.log"); CHANNEL=g9r; LPORT=$LOCAL_R
ID=$(remote_agent "expose show g9r" | awk '$1=="channel" && !n++ {print $2}')
remote_spawn expose-relay "env CT_OIDC_TOKEN_FILE=bed/provider.jwt ./ct-agent expose run g9r"
for _ in $(seq 1 100); do rsh "grep -q 'channel published at' $REMOTE_DIR/expose-relay.log" && break; sleep 0.3; done
code=$(curl -s -o "$OUT/cp-manifest.json" -w '%{http_code}' "http://$GATES_REMOTE_IP:$CP/wrap/v1/channels/$ID/manifest")
python3 -c '
import json, re, sys
m = bytes.fromhex(json.load(open(sys.argv[1]))["manifest"])
print("relay-entry", ("relay://" + sys.argv[2]).encode() in m, "other-address-of-the-provider", bool(re.search(rb"(?<!relay://)" + re.escape(sys.argv[3].encode()) + rb":(?!" + sys.argv[4].encode() + rb"|" + sys.argv[5].encode() + rb")\d", m)))
' "$OUT/cp-manifest.json" "$GATES_REMOTE_IP:$RELAY" "$GATES_REMOTE_IP" "$CP" "$RELAY" >"$OUT/cp-manifest.txt" 2>&1 || true
check "relay path: the manifest at the control plane (HTTP $code, channel $ID) names the edge relay and no address of the provider ($(cat "$OUT/cp-manifest.txt"))" bash -c "[ '$code' = 200 ] && grep -q 'relay-entry True other-address-of-the-provider False' '$OUT/cp-manifest.txt'"
three_runs relay r "path=relay peer=$GATES_REMOTE_IP:$RELAY"
if CT_AGENT_STATE_DIR=$U_STATE timeout 30 "$CT_AGENT_BIN" wrap run ra >"$OUT/again-relay.log" 2>&1; then rc=0; else rc=$?; fi
check "relay path: a revoked member's next \`wrap run\` exits with 77 and no session (rc=$rc)" bash -c "[ $rc = 77 ] && ! grep -q pq_e2e_established '$OUT/again-relay.log'"
code=$(curl -s -o "$OUT/cp-revocations.json" -w '%{http_code}' "http://$GATES_REMOTE_IP:$CP/wrap/v1/channels/$ID/revocations")
check "relay path: the control plane on the second node serves the operator-signed revocation list (HTTP $code, $(wc -c <"$OUT/cp-revocations.json") bytes)" [ "$code" = 200 ]
rsh "cat $REMOTE_DIR/expose.log $REMOTE_DIR/expose-relay.log" >"$OUT/expose-remote.log" 2>/dev/null || true
rsh "cat $REMOTE_DIR/edge.log" >"$OUT/edge-remote.log" 2>/dev/null || true
grep -E 'revoked|ended' "$OUT/expose-remote.log" | tail -4 | sed 's/^/     /'
remote_cleanup
check "nothing is left on the second node ($(wc -c <"$OUT/remote-leftovers.txt") bytes of leftovers listing)" [ ! -s "$OUT/remote-leftovers.txt" ]
finish
