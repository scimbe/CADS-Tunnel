#!/usr/bin/env bash
# G5 hybrid on the wire (hop): the QUIC handshake between wrap and expose, captured.
#  - ClientHello and ServerHello carry key share group 4588 (X25519MLKEM768), read from the
#    capture with tshark (QUIC Initial packets decrypt with keys derived from the packet).
#  - With CT_TLS_PQ_ONLY=1 on the provider (hop "required") a classical client gets no
#    handshake; a hybrid one does.
#  - The agent's status names the hop's key exchange and agrees with the capture.
# TCP does not occur: the session between wrap and expose is QUIC only.
GATE=G5; . "$(dirname "$0")/lib.sh"
need_agent
N=5; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4); LISTEN2=$(port $N 6); SVC2=$(port $N 8)

stub svc "$OUT/svc" "$SVC"
capture_start hop lo "udp port $LISTEN"
channel_up g5 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
wrap_up g5
capture_stop hop
fields() { net tshark -r /out/hop.pcap -d "udp.port==$LISTEN,quic" -Y "tls.handshake.type == $1" -T fields -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions.supported_version 2>/dev/null | head -1; }
CH=$(fields 1); SH=$(fields 2)
note "ClientHello key shares/versions: $CH"
note "ServerHello key share/version:   $SH"
check "ClientHello offers key share 4588 (X25519MLKEM768)" bash -c "echo '$CH' | cut -f1 | tr ',' '\n' | grep -qx 4588"
check "ServerHello selects key share 4588 (X25519MLKEM768)" [ "$(echo "$SH" | cut -f1)" = 4588 ]
check "TLS 1.3 (0x0304) negotiated" bash -c "echo '$SH' | cut -f2 | grep -qi 0x0304"

STATUS=$(agent_u wrap status g5 --json 2>&1 || true)
echo "$STATUS" >"$OUT/status.json"
if echo "$STATUS" | grep -qiE 'mlkem|kx|key_exchange|pq_hop'; then
  ok "wrap status names the hop key exchange: $(echo "$STATUS" | grep -oiE '"[a-z_]*(kx|key_exchange|pq_hop)[a-z_]*": *"[^"]*"' | head -2 | tr '\n' ' ')"
else
  bad "wrap status --json has no field for the hop's key exchange (nothing to compare with the capture): $(echo "$STATUS" | tr -d '\n' | cut -c1-300)"
fi

# Default policy: is a classical hop accepted? (The end-to-end suite stays hybrid either way.)
if quic_peer "127.0.0.1:$LISTEN" --kx classical >"$OUT/default-classical.out" 2>&1; then
  note "default policy: a classical-only QUIC client completes the hop handshake with expose (hybrid preferred, not required)"
  HOP_DEFAULT=classical-allowed
else
  note "default policy: a classical-only QUIC client is refused by expose"
  HOP_DEFAULT=hybrid-required
fi

# Hop required.
stub svc2 "$OUT/svc2" "$SVC2"
P_STATE=$OUT/provider2
EXPOSE_ENV="CT_TLS_PQ_ONLY=1" channel_up g5r "$LISTEN2" "legacy=127.0.0.1:$SVC2"
if quic_peer "127.0.0.1:$LISTEN2" --kx classical >"$OUT/required-classical.out" 2>&1; then
  bad "CT_TLS_PQ_ONLY=1: the classical client completed the handshake"
else
  ok "CT_TLS_PQ_ONLY=1: the classical client gets no handshake ($(head -1 "$OUT/required-classical.out"))"
fi
check "CT_TLS_PQ_ONLY=1: the hybrid client completes the handshake" quic_peer "127.0.0.1:$LISTEN2" --kx hybrid
if [ "$HOP_DEFAULT" = classical-allowed ]; then
  bad "the profile does not require the hybrid hop on its own: without CT_TLS_PQ_ONLY=1 expose accepts a classical key exchange on the hop"
fi
finish
