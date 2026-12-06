#!/usr/bin/env bash
# G3 recording in the middle (the core claim: hybrid end to end).
#  (1) Key schedule: crates/common/tests/ctwrap_gate_g3.rs -- a relay records a session of
#      the production drivers; an oracle with every X25519 secret fails, one with every
#      ML-KEM secret fails, one with both returns the exact plaintext.
#  (2) Product: the real ct-agent binaries with a recording UDP relay between wrap and
#      expose. A canary sent through the legacy service occurs in the capture of the legacy
#      leg (control: the search finds it there) and nowhere in what the relay or the
#      loopback capture of the session saw.
# The oracle cannot be pointed at (2): the binaries export no key material, by design.
GATE=G3; . "$(dirname "$0")/lib.sh"
need_agent
N=3; SVC=$(port $N 0); LISTEN=$(port $N 1); RELAY=$(port $N 3); LOCAL=$(port $N 4)

cd "$REPO"
if timeout 1800 cargo test --locked -p ct-common --features ct-wrap --test ctwrap_gate_g3 >"$OUT/oracle.log" 2>&1; then
  ok "oracle on a relay recording: $(grep -E '^test .* ok$' "$OUT/oracle.log" | tr '\n' ' ')"
else
  bad "oracle test failed: $(grep -E 'panicked|FAILED|error' "$OUT/oracle.log" | head -3 | tr '\n' ' ')"
fi

stub svc "$OUT/svc" "$SVC"
spawn relay python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap "$OUT/relay.pcap"
capture_start loopback lo "udp port $LISTEN or udp port $RELAY or tcp port $SVC or tcp port $LOCAL or tcp port $((LISTEN + 1))"
channel_up --via "$RELAY" g3 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
wrap_up g3
TOKEN="CANARY-G3-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
REPLY=$(printf 'canary %s\n' "$TOKEN" | timeout 10 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL")
check "the legacy service answered through the channel ($REPLY)" [ "$REPLY" = "ack $TOKEN" ]
capture_stop loopback
stop relay

RELAYED=$(net tshark -r /out/relay.pcap 2>/dev/null | wc -l)
check "the relay carried the session ($RELAYED datagrams recorded)" [ "$RELAYED" -ge 8 ]
net tshark -r /out/loopback.pcap -Y "tcp.port == $SVC && tcp.len > 0" -w /out/legacy-leg.pcap 2>/dev/null
net tshark -r /out/loopback.pcap -Y "tcp.port == $LOCAL && tcp.len > 0" -w /out/client-leg.pcap 2>/dev/null
net tshark -r /out/loopback.pcap -Y "udp" -w /out/session-legs.pcap 2>/dev/null
net tshark -r /out/loopback.pcap -Y "tcp.port == $((LISTEN + 1))" -w /out/plane-leg.pcap 2>/dev/null
check "control: the canary is readable on the legacy leg (expose -> service)" contains_bytes "$OUT/legacy-leg.pcap" "$TOKEN"
check "control: the canary is readable on the client leg (app -> wrap)" contains_bytes "$OUT/client-leg.pcap" "$TOKEN"
check "the canary is not in the relay's recording" bash -c "! python3 -c 'import sys; sys.exit(0 if sys.argv[2].encode() in open(sys.argv[1],\"rb\").read() else 1)' '$OUT/relay.pcap' '$TOKEN'"
if contains_bytes "$OUT/session-legs.pcap" "$TOKEN"; then bad "the canary occurs in the session's datagrams on the loopback"; else ok "the canary is not in the session's datagrams ($(net tshark -r /out/session-legs.pcap 2>/dev/null | wc -l) packets on both legs of the relay)"; fi
if contains_bytes "$OUT/plane-leg.pcap" "$TOKEN"; then bad "the canary occurs in the byte store's traffic"; else ok "the canary is not in the byte store's traffic"; fi
# What the relay sees of the handshake: QUIC only. The hybrid group of the hop is G5's subject.
note "relay capture: $(net tshark -r /out/relay.pcap -T fields -e quic.long.packet_type 2>/dev/null | sort | uniq -c | tr -s ' \n' ' ')"
finish
