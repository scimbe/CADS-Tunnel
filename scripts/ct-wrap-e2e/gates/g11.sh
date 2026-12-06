#!/usr/bin/env bash
# G11 large ClientHellos.
#  (1) Parsers: a real hybrid ClientHello (X25519MLKEM768, about 1.5 kB) cut into two TCP
#      segments anywhere, dripped byte by byte, and with its second segment missing, through
#      the edge's front-door reader, SNI and JA4 parsers (crates/edge/src/sni_g11_tests.rs).
#  (2) QUIC: the hybrid hello of the wrap session is spread over two Initial packets; quinn
#      reassembles it (capture).
#  (3) A middlebox that discards the session's large datagrams: `wrap run` neither falls back
#      to anything classical nor hangs silently -- it reports that the provider is
#      unreachable and has no session; with the middlebox gone the same member connects.
#  (4) The classical tunnel's ladder keeps its tests.
GATE=G11; . "$(dirname "$0")/lib.sh"
need_agent
N=11; SVC=$(port $N 0); LISTEN=$(port $N 1); RELAY=$(port $N 3); LOCAL=$(port $N 4)

cd "$REPO"
if timeout 2400 cargo test --locked -p ct-edge --lib -- g11_ >"$OUT/parsers.log" 2>&1; then
  n=$(grep -cE '^test .*g11_.* ok$' "$OUT/parsers.log"); check "edge parsers, real hybrid hello: $n tests" [ "$n" -ge 4 ]
  grep -E '^test .* ok$' "$OUT/parsers.log" | sed 's/^/     /'
else
  bad "edge parser tests failed: $(grep -E 'FAILED|panicked' "$OUT/parsers.log" | head -3 | tr '\n' ' ')"
fi
note "the edge has no parser for QUIC Initial packets: QUIC is terminated by quinn (2)"

stub svc "$OUT/svc" "$SVC"
: >"$OUT/control"
spawn relay python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap "$OUT/relay.pcap" --control "$OUT/control"
channel_up --via "$RELAY" g11 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
wrap_up g11
stop wrap-g11; sleep 1
INITIALS=$(net tshark -r /out/relay.pcap -d "udp.port==$RELAY,quic" -Y "quic.long.packet_type == 0 && udp.dstport == $RELAY && tls.handshake.type == 1" -T fields -e frame.number 2>/dev/null | wc -l)
CLIENT_INITIALS=$(net tshark -r /out/relay.pcap -d "udp.port==$RELAY,quic" -Y "quic.long.packet_type == 0 && udp.dstport == $RELAY" -T fields -e frame.number -e udp.length 2>/dev/null | head -4 | tr '\t\n' '/ ')
note "client Initial packets (frame/udp length): $CLIENT_INITIALS; reassembled ClientHello seen: $INITIALS"
SPREAD=$(net tshark -r /out/relay.pcap -d "udp.port==$RELAY,quic" -Y "udp.dstport == $RELAY && quic.long.packet_type == 0" -T fields -e quic.crypto.offset 2>/dev/null | head -3 | tr '\n' ' ')
check "QUIC: the hybrid ClientHello is spread over more than one Initial packet (CRYPTO offsets: $SPREAD)" bash -c "echo '$SPREAD' | tr ', ' '\n\n' | grep -q -E '^[1-9][0-9]*$'"

# The middlebox: every datagram with more than 1100 bytes of payload is discarded.
stop relay; sleep 0.5
spawn relay2 python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap "$OUT/relay-drop.pcap" --drop-larger 1100
sleep 0.5
set +e
CT_AGENT_STATE_DIR=$U_STATE timeout 40 "$CT_AGENT_BIN" wrap run g11 >"$OUT/wrap-dropped.log" 2>&1
rc=$?
set -e
tail -3 "$OUT/wrap-dropped.log" | sed 's/^/     /'
check "behind the middlebox wrap has no session" bash -c "! grep -q pq_e2e_established '$OUT/wrap-dropped.log'"
if grep -q -i -E 'cannot reach|unreachable|timed out|timeout' "$OUT/wrap-dropped.log"; then
  ok "behind the middlebox wrap says so (rc=$rc): $(grep -i -m1 -E 'cannot reach|unreachable|timed out|timeout' "$OUT/wrap-dropped.log" | cut -c1-140)"
else
  bad "behind the middlebox wrap gives no clear message (rc=$rc, 124 = still silent after 40 s)"
fi
DROPPED=$(net tshark -r /out/relay-drop.pcap -Y "udp.length > 1108" 2>/dev/null | wc -l)
PASSED_CLASSIC=$(net tshark -r /out/relay-drop.pcap -d "udp.port==$RELAY,quic" -Y "udp.srcport == $LISTEN" 2>/dev/null | wc -l)
check "the middlebox discarded the large datagrams ($DROPPED) and the provider never answered ($PASSED_CLASSIC datagrams from it)" [ "$DROPPED" -ge 1 -a "$PASSED_CLASSIC" = 0 ]
stop relay2; sleep 0.5
spawn relay3 python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap "$OUT/relay-again.pcap"
sleep 0.5
check "with the middlebox gone the same member connects again" wrap_up g11

if timeout 2400 cargo test --locked -p ct-client -- ladder:: >"$OUT/ladder.log" 2>&1; then
  ok "classical tunnel ladder: $(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$OUT/ladder.log" | sort -n | tail -1) tests"
else
  bad "ct-client ladder tests failed"
fi
finish
