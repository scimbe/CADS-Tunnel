#!/usr/bin/env bash
# G4 no silent fallback.
#  (1) Product: a peer that speaks the classical wire (a first frame the size of a
#      Noise_IK message 1, no "CTH" preamble) into the session listener of a running
#      `expose` gets the refusal frame, the provider records pq_refused, and the service
#      behind it has seen 0 connections and 0 bytes.
#  (2) Both directions in the library and in ct-agent's session tests (a classical
#      initiator against the hybrid responder, a hybrid initiator against a classical
#      responder, another suite id).
#  (3) Counter-check: a channel outside the profile still runs the classical wire, byte for
#      byte (golden test) and end to end (ct-agent's channel tests).
GATE=G4; . "$(dirname "$0")/lib.sh"
need_agent
N=4; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)

stub svc "$OUT/svc" "$SVC"
channel_up g4 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
# 2-byte length 96 + 96 bytes: what a Noise_IK initiator of the classical channel sends first.
python3 -c 'import os,sys; sys.stdout.buffer.write(b"\x00\x60"+os.urandom(96))' >"$OUT/classical-msg1.bin"
C0=$(stub_stat "$OUT/svc" connections); B0=$(stub_stat "$OUT/svc" bytes)
quic_peer "127.0.0.1:$LISTEN" --send "$OUT/classical-msg1.bin" >"$OUT/classical-peer.out" 2>"$OUT/classical-peer.err" || true
sleep 1
cat "$OUT/classical-peer.out" | sed 's/^/     /'
# The refusal frame: length 5, "CTN", version 1, reason.
check "the classical peer received the refusal frame (0005 'CTN' 01 <reason>)" grep -qE '^reply 000543544e01[0-9a-f]{2}$' "$OUT/classical-peer.out"
check "the provider recorded pq_refused" grep -q 'pq_refused' "$OUT/expose-g4.log"
grep -h 'pq_refused' "$OUT/expose-g4.log" | head -2 | sed 's/^/     /'
C1=$(stub_stat "$OUT/svc" connections); B1=$(stub_stat "$OUT/svc" bytes)
check "the service saw no new connection (before $C0, after $C1)" [ "$C0" = "$C1" ]
check "the service saw no byte (before $B0, after $B1)" [ "$B0" = "$B1" ]
# Another suite id in an otherwise valid preamble.
printf '\000\005CTH\001\002\000\004abcd' >"$OUT/other-suite.bin"
quic_peer "127.0.0.1:$LISTEN" --send "$OUT/other-suite.bin" >"$OUT/other-suite.out" 2>&1 || true
check "an unknown suite id is refused by name ($(tail -1 "$OUT/other-suite.out"))" grep -qE '^reply 000543544e01' "$OUT/other-suite.out"
# The channel itself still works for a member (the refusal was not a crash).
wrap_up g4
REPLY=$(printf 'canary x\n' | timeout 10 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL")
check "a member's session works afterwards ($REPLY)" [ "$REPLY" = "ack x" ]

cd "$REPO"
if timeout 1800 cargo test --locked -p ct-common --features ct-wrap --test ctwrap_handshake -- a_classical_initiator_is_refused a_hybrid_initiator_gets_no_session another_suite_yields the_classical_suite_and_the_hybrid_suite_never_meet a_wrong_preamble_is_refused >"$OUT/lib.log" 2>&1; then
  n=$(grep -cE '^test .* ok$' "$OUT/lib.log"); check "library, both directions: $n tests" [ "$n" -ge 5 ]
else
  bad "library tests failed: $(grep FAILED "$OUT/lib.log" | tr '\n' ' ')"
fi
if (cd "$CT_AGENT_REPO" && timeout 2400 cargo test --locked -p ct-agent --lib -- wrap::e2e_tests::a_peer_without_the_suite) >"$OUT/agent.log" 2>&1; then
  check "ct-agent: a peer without the suite is refused and no byte reaches the service" grep -q '1 passed' "$OUT/agent.log"
else
  bad "ct-agent session test failed"
fi
if timeout 1800 cargo test --locked -p ct-common --features ct-wrap --test golden_classic_wire >"$OUT/golden.log" 2>&1; then
  ok "counter-check: classical wire byte-identical ($(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$OUT/golden.log" | tail -1) golden tests)"
else
  bad "golden test of the classical wire failed"
fi
if (cd "$CT_AGENT_REPO" && timeout 2400 cargo test --locked -p ct-agent --test channel_lifecycle) >"$OUT/classic-channel.log" 2>&1; then
  ok "counter-check: a classical channel runs end to end ($(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$OUT/classic-channel.log" | tail -1) tests of channel_lifecycle)"
else
  bad "ct-agent channel_lifecycle failed"
fi
finish
