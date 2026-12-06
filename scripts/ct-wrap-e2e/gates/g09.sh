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
# The session between wrap and expose is direct QUIC. ct-agent has no relayed (edge) path
# for the profile, so the relay half of this gate cannot run; the gate reports that as RED.
GATE=G9; . "$(dirname "$0")/lib.sh"
need_agent; remote_need
N=9; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
LIMIT=${G9_LIMIT:-10}
remote_ports_free "$SVC" "$LISTEN"
remote_setup
remote_spawn stub "python3 tools/stub.py --dir svc --tcp $SVC"
remote_agent "expose init g9 --listen 0.0.0.0:$LISTEN --advertise $GATES_REMOTE_IP:$LISTEN --service legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/expose-init.log" 2>&1
FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
remote_spawn expose "./ct-agent expose run g9"
sleep 2
measure() { # label -> prints seconds until broken; leaves wrap exit code in $OUT/<label>.rc
  local label=$1 code t0 broken
  code=$(remote_agent "expose invite g9 --label $label" 2>/dev/null | grep -E '^ctw1-' | tail -1)
  CT_AGENT_STATE_DIR=$U_STATE "$CT_AGENT_BIN" wrap join "$code" --name "$label" --fingerprint "$FINGERPRINT" >>"$OUT/join.log" 2>&1
  ( CT_AGENT_STATE_DIR=$U_STATE setsid timeout 300 "$CT_AGENT_BIN" wrap run "$label" >"$OUT/wrap-$label.log" 2>&1; echo "$? $(date +%s.%N)" >"$OUT/$label.rc" ) &
  echo "$! wrapsh-$label" >>"$OUT/pids"
  wait_log "$OUT/wrap-$label.log" 'pq_e2e_established' 20
  spawn "hold-$label" python3 "$GATES_DIR/tools/hold.py" "$LOCAL" --interval 0.05
  wait_log "$OUT/hold-$label.log" '^up ' 10
  sleep 3   # a stream that has been carrying data for a while
  t0=$(date +%s.%N)
  remote_agent "expose revoke g9 $label" >"$OUT/revoke-$label.log" 2>&1
  wait_log "$OUT/hold-$label.log" '^broken ' 40 || true
  broken=$(awk '$1=="broken" {print $2}' "$OUT/hold-$label.log")
  [ -n "$broken" ] || { echo none; return; }
  for _ in $(seq 1 300); do [ -s "$OUT/$label.rc" ] && break; sleep 0.1; done
  python3 -c "import sys; print(f'{float(sys.argv[1])-float(sys.argv[2]):.2f}')" "$broken" "$t0"
  echo "$t0" >"$OUT/$label.t0"
}
WORST=0
for run in a b c; do
  D=$(measure "m$run")
  RC=$(cut -d' ' -f1 "$OUT/m$run.rc" 2>/dev/null || echo none)
  EXIT_AT=$(python3 -c "import sys; a=open(sys.argv[1]).read().split(); print(f'{float(a[1])-float(open(sys.argv[2]).read()):.2f}')" "$OUT/m$run.rc" "$OUT/m$run.t0" 2>/dev/null || echo none)
  if [ "$D" = none ]; then bad "run $run: the stream was still up 40 s after the revocation"; continue; fi
  check "run $run (direct path, two nodes): stream ended $D s after revoke (limit $LIMIT s), wrap exited with code $RC after $EXIT_AT s" python3 -c "import sys; sys.exit(0 if float('$D') <= $LIMIT and '$RC' == '77' else 1)"
  WORST=$(python3 -c "print(max(float('$WORST'), float('$D')))")
  grep -h -E 'revoked|refused|ended' "$OUT/wrap-m$run.log" | tail -1 | sed 's/^/     /'
done
note "worst of three runs: $WORST s; provider on $GATES_REMOTE_IP, member on $(hostname)"
# A revoked member gets no new session.
if CT_AGENT_STATE_DIR=$U_STATE timeout 30 "$CT_AGENT_BIN" wrap run ma >"$OUT/again.log" 2>&1; then rc=0; else rc=$?; fi
check "a revoked member's next \`wrap run\` exits with 77 and no session (rc=$rc)" bash -c "[ $rc = 77 ] && ! grep -q pq_e2e_established '$OUT/again.log'"
rsh "cat $REMOTE_DIR/expose.log" >"$OUT/expose-remote.log" 2>/dev/null || true
grep -E 'revoked|ended' "$OUT/expose-remote.log" | tail -3 | sed 's/^/     /'
bad "relay path: not measurable -- \`ct-agent wrap/expose\` has only the direct QUIC transport; a session relayed by the edge does not exist for the profile"
remote_cleanup
check "nothing is left on the second node ($(wc -c <"$OUT/remote-leftovers.txt") bytes of leftovers listing)" [ ! -s "$OUT/remote-leftovers.txt" ]
finish
