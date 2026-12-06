#!/usr/bin/env bash
# G19 a hostile portal: the manifest delivered for a channel carries another operator key,
# another edge CA, or the pq flag switched off -> the member side stops before the first dial.
#  (1) Library and control plane: every manipulation of a signed manifest is refused by
#      whoever holds the channel id (ct-common channel_id, ct-control-plane wrap g19).
#  (2) Product: `ct-agent wrap join` fetches the manifest through a proxy that plays the
#      portal. A bit flipped in the body, a bit flipped in the signature and the manifest of
#      another channel (another operator key) each end with exit 65, without a redemption
#      and without a single datagram to the provider (recording relay in front of the
#      session listener); the invitation is not spent, and with the honest portal the same
#      code joins and the session comes up.
GATE=G19; . "$(dirname "$0")/lib.sh"
need_agent
N=19; SVC=$(port $N 0); LISTEN=$(port $N 1); STORE=$(port $N 2); RELAY=$(port $N 3); LOCAL=$(port $N 4); PROXY=$(port $N 5)
OLISTEN=$(port $N 11); OSTORE=$(port $N 12)

cd "$REPO"
if timeout 2400 cargo test --locked -p ct-common --features ct-wrap --lib -- ctwrap::channel_id ctwrap::manifest >"$OUT/common.log" 2>&1; then
  ok "ct-common manifest and channel-id tests: $(grep -E '^test result' "$OUT/common.log" | head -1)"
  grep -E '^test .*(hostile|manipul|another|pq|edge_ca|operator).* ok$' "$OUT/common.log" | sed 's/^/     /' | head -12 || true
else
  bad "ct-common manifest tests failed: $(grep -E 'FAILED|panicked' "$OUT/common.log" | head -3 | tr '\n' ' ')"
fi
if timeout 2400 cargo test --locked -p ct-control-plane --features ct-wrap --lib -- wrap::tests::g19 >"$OUT/cp.log" 2>&1 && grep -q -E '^test .*g19.* ok$' "$OUT/cp.log"; then
  ok "ct-control-plane: $(grep -E '^test .*g19.* ok$' "$OUT/cp.log" | tr '\n' ' ')"
else
  bad "ct-control-plane g19 test failed or missing: $(grep -E 'FAILED|panicked|test result' "$OUT/cp.log" | head -3 | tr '\n' ' ')"
fi

stub svc "$OUT/svc" "$SVC"
echo pass >"$OUT/mode"; : >"$OUT/proxy-requests.log"; : >"$OUT/control"
# The other channel whose manifest the portal substitutes.
CT_AGENT_STATE_DIR=$OUT/other "$CT_AGENT_BIN" expose init other --listen "127.0.0.1:$OLISTEN" --advertise "127.0.0.1:$OLISTEN" --plane-listen "127.0.0.1:$OSTORE" --plane-url "http://127.0.0.1:$OSTORE" --service "legacy=127.0.0.1:$SVC@$((LOCAL + 1))" >"$OUT/other-init.log" 2>&1
OTHER_ID=$(CT_AGENT_STATE_DIR=$OUT/other "$CT_AGENT_BIN" expose show other | awk '$1=="channel" && !n++ {print $2}')
spawn expose-other env CT_AGENT_STATE_DIR="$OUT/other" "$CT_AGENT_BIN" expose run other
wait_log "$OUT/expose-other.log" 'session listener'

agent_p expose init g19 --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$RELAY" --plane-listen "127.0.0.1:$STORE" --plane-url "http://127.0.0.1:$PROXY" --service "legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/expose-init.log" 2>&1
FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
ID=$(agent_p expose show g19 | awk '$1=="channel" && !n++ {print $2}')
spawn expose-g19 env CT_AGENT_STATE_DIR="$P_STATE" "$CT_AGENT_BIN" expose run g19
wait_log "$OUT/expose-g19.log" 'session listener'
spawn relay python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap "$OUT/relay.pcap" --control "$OUT/control"
spawn portal python3 "$GATES_DIR/tools/planeproxy.py" --listen "$PROXY" --to "http://127.0.0.1:$STORE" --control "$OUT/mode" --log "$OUT/proxy-requests.log" --swap "http://127.0.0.1:$OSTORE/wrap/v1/channels/$OTHER_ID/manifest"
wait_tcp 127.0.0.1 "$PROXY"
note "channel $ID, the substituted manifest belongs to channel $OTHER_ID"
CODE=$(agent_p expose invite g19 --label member 2>>"$OUT/invite.log" | grep -E '^ctw1-' | tail -1)
[ -n "$CODE" ] || { echo "no invite code" >&2; exit 2; }

datagrams() { python3 -c 'import sys,os; print(max(0, os.path.getsize(sys.argv[1]) - 24))' "$OUT/relay.pcap" 2>/dev/null || echo 0; }
for mode in flip tail swap; do
  echo "$mode" >"$OUT/mode"; before=$(wc -l <"$OUT/proxy-requests.log")
  set +e; agent_u wrap join "$CODE" --name g19 --fingerprint "$FINGERPRINT" >"$OUT/join-$mode.log" 2>&1; rc=$?; set -e
  sed 's/^/     /' "$OUT/join-$mode.log" | cut -c1-220
  tail -n +$((before + 1)) "$OUT/proxy-requests.log" >"$OUT/requests-$mode.log"
  check "$mode: wrap join exits 65 (got $rc)" [ "$rc" = 65 ]
  check "$mode: the portal saw the manifest request and nothing after it ($(wc -l <"$OUT/requests-$mode.log") request(s), no redemption)" bash -c "[ \$(wc -l <'$OUT/requests-$mode.log') = 1 ] && grep -q 'manifest mode=$mode' '$OUT/requests-$mode.log'"
  check "$mode: no channel state was written on the member side" bash -c "! ls '$U_STATE/wrap/join/g19' >/dev/null 2>&1"
  set +e; timeout 20 env CT_AGENT_STATE_DIR="$U_STATE" "$CT_AGENT_BIN" wrap run g19 >"$OUT/run-$mode.log" 2>&1; rrc=$?; set -e
  check "$mode: wrap run has nothing to run (exit $rrc, not 0 and not a timeout)" bash -c "[ $rrc != 0 ] && [ $rrc != 124 ]"
  check "$mode: not one datagram reached the provider's session port ($(datagrams) pcap bytes)" [ "$(datagrams)" = 0 ]
done
check "the provider counted no member and no session" bash -c "! grep -q -E 'pq_e2e_established|session of member' '$OUT/expose-g19.log'"

echo pass >"$OUT/mode"
set +e; agent_u wrap join "$CODE" --name g19 --fingerprint "$FINGERPRINT" >"$OUT/join-pass.log" 2>&1; rc=$?; set -e
check "control: with the honest portal the same invitation joins (exit $rc)" [ "$rc" = 0 ]
if [ "$rc" = 0 ]; then
  wrap_up g19
  check "control: session established and $(datagrams) pcap bytes recorded on the way to the provider" [ "$(datagrams)" -gt 1000 ]
fi
finish
