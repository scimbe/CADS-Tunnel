#!/usr/bin/env bash
# G6 legacy applications unchanged, and G6b the application stays as weak as it was.
#
# Matrix: unchanged upstream images pinned by digest (legacy.sh) -- postgres + psql,
# mariadb + mariadb, redis + redis-cli, nginx with TLS 1.2 and RSA key exchange + curl,
# openssh restricted to the classical key exchange + ssh. Server root file systems are
# read-only (ssh: see legacy.sh).
#
# G6:  each client's functional test gives the same result directly and through
#      wrap/expose; image id, container configuration, configuration files and "docker diff"
#      of every server are identical before and after.
# G6b: the capture of the leg between expose and the service shows the original protocol:
#      TLS 1.2 with TLS_RSA_WITH_AES_256_GCM_SHA384, the ssh key exchange
#      curve25519-sha256, and the queries of postgres, mariadb and redis in clear text. The
#      same strings do not occur in the session between wrap and expose.
#
# Not in the matrix: tigervnc, telnetd (no pinned images on the test node). An RDP session
# against the pinned xrdp image runs in G16.
GATE=G6; . "$(dirname "$0")/lib.sh"; . "$GATES_DIR/legacy.sh"
need_agent
N=6; LISTEN=$(port $N 1)
APPS=(postgres mariadb redis nginx ssh)
declare -A SRV LOC
i=0
for app in "${APPS[@]}"; do SRV[$app]=$(port $N $((10 + i))); LOC[$app]=$(port $N $((20 + i))); i=$((i + 1)); done

for app in "${APPS[@]}"; do legacy_start "$app" "${SRV[$app]}"; done
for app in "${APPS[@]}"; do legacy_fingerprint "$app" >"$OUT/before-$app.txt"; done
for app in "${APPS[@]}"; do legacy_client "$app" "${SRV[$app]}" >"$OUT/direct-$app.txt" 2>"$OUT/direct-$app.err" || bad "$app: the direct test failed"; done
TLS_DIRECT=$(legacy_tls_fingerprint "${SRV[nginx]}")

services=()
for app in "${APPS[@]}"; do services+=("$app=127.0.0.1:${SRV[$app]}@${LOC[$app]}"); done
filter="udp port $LISTEN"
for app in "${APPS[@]}"; do filter="$filter or tcp port ${SRV[$app]}"; done
channel_up g6 "$LISTEN" "${services[@]}"
capture_start legs lo "$filter"
wrap_up g6
for app in "${APPS[@]}"; do
  LEGACY_SSH_STRICT=yes legacy_client "$app" "${LOC[$app]}" >"$OUT/wrapped-$app.txt" 2>"$OUT/wrapped-$app.err" || bad "$app: the test through wrap/expose failed: $(tail -1 "$OUT/wrapped-$app.err")"
  if [ -s "$OUT/direct-$app.txt" ] && cmp -s "$OUT/direct-$app.txt" "$OUT/wrapped-$app.txt"; then
    ok "$app: same result directly and through the channel: $(tr '\n' ' ' <"$OUT/wrapped-$app.txt" | cut -c1-110)"
  else
    bad "$app: results differ (direct-$app.txt / wrapped-$app.txt)"
  fi
done
TLS_WRAPPED=$(legacy_tls_fingerprint "${LOC[nginx]}")
check "nginx: the certificate shown through the channel is the legacy server's ($TLS_WRAPPED)" [ -n "$TLS_DIRECT" -a "$TLS_DIRECT" = "$TLS_WRAPPED" ]
check "ssh: the host key through the channel is the one pinned on the direct way (StrictHostKeyChecking=yes)" grep -q legacy-ssh "$OUT/wrapped-ssh.txt"
capture_stop legs
for app in "${APPS[@]}"; do
  legacy_fingerprint "$app" >"$OUT/after-$app.txt"
  if cmp -s "$OUT/before-$app.txt" "$OUT/after-$app.txt"; then ok "$app: image, configuration and file system unchanged ($(cut -c1-40 "$OUT/after-$app.txt")...)"; else bad "$app: server changed: $(cat "$OUT/before-$app.txt") -> $(cat "$OUT/after-$app.txt")"; fi
  check "$app: image is the pinned digest" bash -c "docker image inspect --format '{{index .RepoDigests 0}}' \$(docker inspect --format '{{.Image}}' $(legacy_name "$app")) | grep -q '$(legacy_image "$app" | cut -d@ -f2)'"
done
note "not in the matrix: tigervnc, telnetd (xrdp: one session in G16)"

section G6b
leg() { net tshark -r /out/legs.pcap -Y "tcp.port == ${SRV[$1]} && tcp.len > 0" -w "/out/leg-$1.pcap" 2>/dev/null; }
for app in "${APPS[@]}"; do leg "$app"; done
net tshark -r /out/legs.pcap -Y "udp.port == $LISTEN" -w /out/leg-session.pcap 2>/dev/null
SUITE=$(net tshark -r /out/leg-nginx.pcap -d "tcp.port==${SRV[nginx]},tls" -Y "tls.handshake.type == 2" -T fields -e tls.handshake.version -e tls.handshake.ciphersuite 2>/dev/null | head -1 | tr '\t' ' ')
check "nginx leg: ServerHello is TLS 1.2 (0x0303) with TLS_RSA_WITH_AES_256_GCM_SHA384 (0x009d): $SUITE" bash -c "echo '$SUITE' | grep -qi '0x0303 0x009d'"
KEX=$(net tshark -r /out/leg-ssh.pcap -d "tcp.port==${SRV[ssh]},ssh" -Y "ssh.message_code == 20 && tcp.dstport == ${SRV[ssh]}" -T fields -e ssh.kex_algorithms 2>/dev/null | head -1)
check "ssh leg: the client's KEXINIT offers only the classical curve25519-sha256: $KEX" bash -c "echo '$KEX' | tr ',' '\n' | grep -v -E '^(ext-info-c|kex-strict-c-v00@openssh.com)$' | tr '\n' ' ' | grep -qx 'curve25519-sha256 '"
clear_text() { # app needle
  if contains_bytes "$OUT/leg-$1.pcap" "$2"; then ok "$1 leg: '$2' is readable in clear text"; else bad "$1 leg: '$2' not found in the capture"; fi
  if contains_bytes "$OUT/leg-session.pcap" "$2"; then bad "session: '$2' occurs in the datagrams between wrap and expose"; else ok "session: '$2' does not occur between wrap and expose"; fi
}
clear_text postgres "generate_series(1, 200000)"
clear_text mariadb "repeat('ct-wrap', 100000)"
clear_text redis "legacy-value-$LEGACY_TAG"
check "the session leg carried the traffic ($(net tshark -r /out/leg-session.pcap 2>/dev/null | wc -l) datagrams)" [ "$(net tshark -r /out/leg-session.pcap 2>/dev/null | wc -l)" -gt 100 ]
finish
