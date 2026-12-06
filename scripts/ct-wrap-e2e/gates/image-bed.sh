#!/usr/bin/env bash
# One variant of the IMAGE gate (run by image.sh, which sets CT_BED_BIN to the binaries taken
# out of the image, IMAGE_VARIANT = default|ctwrap and IMAGE_WANT = none|ct-wrap).
#  (1) The image says which cargo features it was built with, and it is the expected set;
#      it runs as uid 65532.
#  (2) Control plane and edge of the image start on loopback ports of this gate.
#  (3) Existing paths, both variants: the classical tunnel (agent onboards with a join token,
#      ct-client of the image makes a round trip through the edge) and a classical brokered
#      channel on grant v1 through the edge's relay, 256 KiB each way compared byte for byte.
#      With CT_AGENT_OLD_BIN the accepting member is the released agent (mixed versions).
#  (4) The profile legacy-forward:
#      default  the control plane has none of its routes (404), `ct-agent expose` against it
#               reports the 404 and the edge's refusal (len-oob), the code it prints opens
#               nothing (`ct-agent wrap` gets no session, no byte reaches the service) --
#               closed, and nothing else changed;
#      ctwrap   one command per side: expose publishes at the control plane, wrap redeems
#               there, the member's bytes reach the service through the edge's relay.
GATE=IMAGE-${IMAGE_VARIANT:?image-bed.sh is run by image.sh}; . "$(dirname "$0")/lib.sh"
need_agent
N=0; CP=$(port $N 0); EDGE=$(port $N 1); CHAN=$(port $N 2); ORIGIN=$(port $N 4); SVC=$(port $N 6); LOCAL=$(port $N 7)
busy=$(ss -Hltnu 2>/dev/null | awk '{print $5}' | grep -oE '[0-9]+$' | awk -v a="$(port $N 0)" -v b="$(port $N 39)" '$1 >= a && $1 <= b' | sort -un | tr '\n' ' ')
[ -z "$busy" ] || { echo "testbed: $GATE: port(s) ${busy% } of its block are in use on this node; nothing started" >&2; exit 2; }
OLD=${CT_AGENT_OLD_BIN:-$CT_AGENT_BIN}

# (1)
check "the image names its cargo features: $(cat "$CT_BED_BIN/build-features") (expected ${IMAGE_WANT})" [ "$(cat "$CT_BED_BIN/build-features")" = "$IMAGE_WANT" ]
check "the image runs as uid 65532 (${IMAGE_USER:-unknown})" [ "${IMAGE_USER:-}" = "65532:65532" ]

# (2)
bed_up "$CP" "$EDGE" "$CHAN"; cd "$BED"
ADMIN=$(cat "$BED/admin")
check "control plane of the image answers /healthz ($(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz"))" [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CP/healthz")" = 200 ]
check "edge and control plane offer X25519MLKEM768 first" bash -c "grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/edge.log' && grep -q 'TLS key exchange: X25519MLKEM768' '$OUT/cp.log'"

# (3a) the classical tunnel.
spawn origin python3 "$GATES_DIR/tools/echo.py" "$ORIGIN"
wait_tcp 127.0.0.1 "$ORIGIN"
TOKEN=$(curl -fsS --max-time 10 -X POST "http://127.0.0.1:$CP/enroll/issue" -H 'content-type: application/json' -H "x-ct-admin-token: $ADMIN" -d '{"tenant":"t1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null || true)
if [ -n "$TOKEN" ]; then
  spawn agent env CT_AGENT_STATE_DIR="$BED/agent-state" CT_AGENT_CP_URL="http://127.0.0.1:$CP" CT_AGENT_JOIN_TOKEN="$TOKEN" CT_AGENT_ID=image-agent CT_AGENT_EDGE="127.0.0.1:$EDGE" CT_AGENT_ORIGIN="127.0.0.1:$ORIGIN" CT_AGENT_EDGE_CERT="$BED/edge-cert.der" CT_AGENT_CAPABILITY_OUT="$BED/capability.bin" CT_AGENT_ONBOARD_TIMEOUT_SECS=30 CT_AGENT_EDGE_CERT_WAIT_SECS=30 "$CT_AGENT_BIN" onboard
  for _ in $(seq 1 60); do [ -s "$BED/capability.bin" ] && break; sleep 0.5; done
  if [ -s "$BED/capability.bin" ]; then
    sleep 1
    set +e; RT=$(CT_CLIENT_CAPABILITY="$BED/capability.bin" CT_CLIENT_EDGE_CERT="$BED/edge-cert.der" CT_CLIENT_PAYLOAD=hello-image timeout 30 "$BED_BIN/ct-client" 2>&1); set -e
    echo "$RT" >"$OUT/client.log"
    check "classical tunnel: agent onboarded, the image's ct-client makes a round trip through the image's edge ($(echo "$RT" | grep -o -E 'via=[a-z]+' | head -1))" bash -c "grep -q 'round-trip OK' '$OUT/client.log'"
  else
    bad "classical tunnel: the agent did not register: $(grep -v -i -E 'token|secret' "$OUT/agent.log" | tail -3 | tr '\n' ' ' | cut -c1-300)"
  fi
  stop agent
else
  bad "classical tunnel: /enroll/issue gave no join token"
fi

# (3b) a classical brokered channel, grant v1, relay only.
eval "$("$CT_AGENT_BIN" channel init | grep '^export ' | sed 's/CT_CHANNEL_/A_/')"
eval "$("$OLD" channel init | grep '^export ' | sed 's/CT_CHANNEL_/B_/')"
OPOUT=$("$CT_AGENT_BIN" channel operator-init)
OPKEY=$(echo "$OPOUT" | sed -n 's/^export CT_CHANNEL_OPERATOR_KEY=//p'); OPPUB=$(echo "$OPOUT" | sed -n 's/^#   operator_pubkey = //p')
bed_token owner-image "$BED/owner.jwt"
set +e
PROV=$(CT_AGENT="$CT_AGENT_BIN" CT_AGENT_CP_URL="http://127.0.0.1:$CP" OIDC_TOKEN="$(cat "$BED/owner.jwt")" OPERATOR_KEY="$OPKEY" OPERATOR_PUBKEY="$OPPUB" \
  SIDE_A_NAME=ini SIDE_A_HOLDER_KEY="$A_HOLDER_KEY" SIDE_A_NOISE_KEY="$A_NOISE_KEY" SIDE_A_NOISE_PUBKEY="$A_NOISE_PUBKEY" \
  SIDE_B_NAME=acc SIDE_B_HOLDER_KEY="$B_HOLDER_KEY" SIDE_B_NOISE_KEY="$B_NOISE_KEY" SIDE_B_NOISE_PUBKEY="$B_NOISE_PUBKEY" GRANT_TTL_SECS=600 \
  bash "$REPO/scripts/channel-ops/provision-link-channel.sh" 2>"$OUT/provision.err")
set -e
CH=$(echo "$PROV" | sed -n 's/^CHANNEL_ID=//p'); GA=$(echo "$PROV" | sed -n 's/^ini_GRANT=//p'); GB=$(echo "$PROV" | sed -n 's/^acc_GRANT=//p')
if [ -n "$CH" ] && [ -n "$GA" ] && [ -n "$GB" ]; then
  head -c 262144 /dev/urandom >"$OUT/a2b.bin"; head -c 262144 /dev/urandom >"$OUT/b2a.bin"
  common=(CT_CHANNEL_RELAY_ONLY=1 "CT_CHANNEL_BROKER=127.0.0.1:$CHAN" "CT_CHANNEL_RELAY=$BED_RELAY" "CT_AGENT_CP_URL=http://127.0.0.1:$CP" "PATH=$PATH" "HOME=$HOME")
  ( (cat "$OUT/b2a.bin"; sleep 14) | env -i "${common[@]}" CT_AGENT_STATE_DIR="$BED/b-state" CT_CHANNEL_ROLE=accept CT_CHANNEL_HOLDER_KEY="$B_HOLDER_KEY" CT_CHANNEL_NOISE_KEY="$B_NOISE_KEY" CT_CHANNEL_GRANT="$GB" setsid timeout 40 "$OLD" channel >"$OUT/b.out" 2>"$OUT/b.err" ) & pb=$!
  sleep 1.5
  ( (cat "$OUT/a2b.bin"; sleep 10) | env -i "${common[@]}" CT_AGENT_STATE_DIR="$BED/a-state" CT_CHANNEL_ROLE=initiate CT_CHANNEL_HOLDER_KEY="$A_HOLDER_KEY" CT_CHANNEL_NOISE_KEY="$A_NOISE_KEY" CT_CHANNEL_GRANT="$GA" setsid timeout 40 "$CT_AGENT_BIN" channel >"$OUT/a.out" 2>"$OUT/a.err" ) & pa=$!
  wait $pa || true; wait $pb || true
  check "classical brokered channel on grant v1 through the image's relay: 262144 bytes each way byte-identical (initiator $("$CT_AGENT_BIN" --version | awk '{print $2}'), acceptor $("$OLD" --version | awk '{print $2}'); received $(wc -c <"$OUT/b.out")/$(wc -c <"$OUT/a.out"))" bash -c "cmp -s '$OUT/a2b.bin' '$OUT/b.out' && cmp -s '$OUT/b2a.bin' '$OUT/a.out'"
else
  bad "classical brokered channel: provisioning failed: $(tail -1 "$OUT/provision.err" | cut -c1-200)"
fi
check "the edge refused no classical join (channel-join NO lines: $(grep -c 'channel-join NO' "$OUT/edge.log" || true))" bash -c "! grep -q 'channel-join NO' '$OUT/edge.log'"

# (4) the profile legacy-forward.
stub svc "$OUT/svc" "$SVC"
PROBE=$(printf '%064d' 0)
c_manifest=$(curl -s -o /dev/null -w '%{http_code}' "$BED_CP/wrap/v1/channels/$PROBE/manifest")
c_status=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "$BED_CP/wrap/v1/status")
c_owner=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $(cat "$BED/provider.jwt")" "$BED_CP/me/wrap/channels")
spawn expose-image env CT_AGENT_STATE_DIR="$P_STATE" CT_OIDC_TOKEN_FILE="$BED/provider.jwt" "$CT_AGENT_BIN" expose "127.0.0.1:$SVC" --name image --control-plane "$BED_CP" --edge "$BED_RELAY" --edge-ca "$BED_CA"
if [ "$IMAGE_VARIANT" = default ]; then
  check "no route of the profile exists at this control plane (manifest $c_manifest, status $c_status, owner $c_owner)" [ "$c_manifest/$c_status/$c_owner" = 404/404/404 ]
  # The agent keeps trying (a control plane with the profile may be rolled out later, see
  # docs/ct-wrap/operations.md), so the closed state is read from what it says and from what
  # a member can do with the code it printed.
  wait_log "$OUT/expose-image.log" 'refused the join \(len-oob\)' 30 || true
  check "\`ct-agent expose\` says that this control plane does not hold the profile (publish answered 404) and that the edge refused its join v2 (len-oob)" bash -c "grep -q 'cannot publish at .*404' '$OUT/expose-image.log' && grep -q 'refused the join (len-oob)' '$OUT/expose-image.log'"
  CODE=$(invite_code "$OUT/expose-image.log" || true)
  if [ -n "$CODE" ]; then
    before=$(stub_stat "$OUT/svc" bytes)
    set +e; env CT_AGENT_STATE_DIR="$U_STATE" timeout 20 "$CT_AGENT_BIN" wrap "$CODE" --name image --map "image=$LOCAL" >"$OUT/wrap-image.log" 2>&1; wrc=$?; set -e
    REPLY=$(printf 'canary image\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL" 2>/dev/null || true)
    check "the code it printed opens nothing: \`ct-agent wrap\` gets no session (exit $wrc: $(grep -v -i -E 'token|secret|ctw1-' "$OUT/wrap-image.log" | tail -1 | cut -c1-160)) and no byte reaches the service" bash -c "[ $wrc != 0 ] && ! grep -q pq_e2e_established '$OUT/wrap-image.log' && [ -z '$REPLY' ] && [ \"\$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"bytes\"])' '$OUT/svc/stats.json')\" = '$before' ]"
  else
    ok "expose printed no invite code"
  fi
  check "every answer of the edge to a join v2 was NO len-oob ($(grep -c 'channel-join NO \[len-oob\]' "$OUT/edge.log" || true) refusals, $(grep 'channel-join NO' "$OUT/edge.log" | grep -vc 'len-oob' || true) other)" bash -c "grep -q 'channel-join NO \[len-oob\]' '$OUT/edge.log' && ! grep 'channel-join NO' '$OUT/edge.log' | grep -qv 'len-oob'"
  check "the edge admitted nothing on a join v2 and did not fail (no 'legacy-forward', no panic in its log)" bash -c "! grep -q -i -E 'legacy-forward|panicked' '$OUT/edge.log'"
else
  check "the routes of the profile exist at this control plane (manifest of an unknown channel $c_manifest, status with an empty report $c_status, owner list $c_owner)" bash -c "[ '$c_status' != 404 ] && [ '$c_owner' != 404 ]"
  CODE=$(invite_code "$OUT/expose-image.log" || true)
  # expose prints the code as soon as the invitation exists and reports the publication when
  # the control plane has answered: the second line comes after the first (15 ms in the
  # recorded demo take, more against a control plane in a container). Wait for it, or for
  # the line that says it failed, before reading the log.
  wait_log "$OUT/expose-image.log" 'channel published at|cannot publish' 30 || true
  check "expose printed an invite code after publishing at the control plane" bash -c "[ -n '$CODE' ] && grep -q 'channel published at' '$OUT/expose-image.log'"
  if [ -n "$CODE" ]; then
    spawn wrap-image env CT_AGENT_STATE_DIR="$U_STATE" "$CT_AGENT_BIN" wrap "$CODE" --name image --map "image=$LOCAL"
    wait_log "$OUT/wrap-image.log" 'pq_e2e_established' 30 || true
    REPLY=""
    for _ in $(seq 1 100); do
      REPLY=$(printf 'canary image\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL" 2>/dev/null || true)
      [ "$REPLY" = "ack image" ] && break; sleep 0.2
    done
    check "one command per side: the member's bytes reach the service and the answer comes back ($REPLY)" [ "$REPLY" = "ack image" ]
    check "the session runs over the image's relay ($BED_RELAY) on a join v2" bash -c "grep pq_e2e_established '$OUT/wrap-image.log' | grep 'path=relay' | grep -q 'peer=$BED_RELAY'"
  fi
fi
finish
