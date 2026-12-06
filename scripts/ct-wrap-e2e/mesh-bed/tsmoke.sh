#!/usr/bin/env bash
# Tunnel smoke on loopback: edge, echo origin, agent (CT_TUNNEL_E2E=$1), client (CT_CLIENT_E2E=$2).
#   tsmoke.sh <agent tunnel mode> <client mode> [agent binary]   -> prints the driver summary
set -uo pipefail
bed="$(cd "$(dirname "$0")" && pwd)"; B="$bed/bin"
amode="$1"; cmode="$2"; agent="${3:-$B/ct-agent-new}"
w="$bed/tsmoke-$amode-$cmode-$(basename "$agent")"; rm -rf "$w"; mkdir -p "$w/edge" "$w/agent" "$w/client"
pids=()
if ss -ln 2>/dev/null | grep -qE ':(27450|27460|27461)\b'; then echo "RESULT $amode/$cmode: a test-bed port is still in use"; exit 1; fi
# Every helper runs in its own process group (setsid), so the whole group can be ended here.
cleanup() { for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null; done; sleep 0.5; for p in "${pids[@]}"; do kill -KILL -- "-$p" 2>/dev/null; done; }
trap cleanup EXIT
( cd "$w/edge" && CT_EDGE_LISTEN=127.0.0.1:27450 CT_EDGE_POW_DIFFICULTY=8 CT_EDGE_CERT_OUT="$w/edge/edge-cert.der" exec setsid timeout 90 "$B/ct-edge" ) > "$w/edge/edge.log" 2>&1 & pids+=($!)
setsid timeout 90 python3 "$bed/mesh-bed.py" tcp-echo --name origin --log "$w/origin.log" --until $(( $(date +%s) + 80 )) --listen 127.0.0.1:27460 > /dev/null 2>&1 & pids+=($!)
for _ in $(seq 40); do [ -s "$w/edge/edge-cert.der" ] && break; sleep 0.25; done
aenv=(PATH="$PATH" HOME="$HOME" CT_AGENT_STATE_DIR="$w/agent" CT_AGENT_EDGE=127.0.0.1:27450 CT_AGENT_ORIGIN=127.0.0.1:27460
      CT_AGENT_EDGE_CERT="$w/edge/edge-cert.der" CT_AGENT_CAPABILITY_OUT="$w/agent/capability.bin")
if [ "$amode" != unset ]; then
  CT_MESH_PQ_KEY="$w/agent/pq.key" "$B/ct-agent-new" mesh-pq keygen 2>/dev/null
  aenv+=(CT_TUNNEL_E2E="$amode" CT_MESH_PQ_KEY="$w/agent/pq.key")
  # A transition has an end date (the agent refuses to start without one): a week ahead.
  case "$amode" in pq-accept|pq-prefer) aenv+=(CT_TUNNEL_E2E_UNTIL="$(date -u -d '+7 days' +%F)") ;; esac
fi
( cd "$w/agent" && exec setsid env -i "${aenv[@]}" timeout 85 "$agent" ) > "$w/agent/agent.log" 2>&1 & pids+=($!)
for _ in $(seq 60); do [ -s "$w/agent/capability.bin" ] && break; sleep 0.25; done
[ -s "$w/agent/capability.bin" ] || { echo "RESULT $amode/$cmode: agent did not register"; tail -3 "$w/agent/agent.log"; exit 1; }
cenv=(PATH="$PATH" HOME="$HOME" CT_CLIENT_CAPABILITY="$w/agent/capability.bin" CT_CLIENT_EDGE_CERT="$w/edge/edge-cert.der"
      CT_CLIENT_MODE=forward CT_CLIENT_LISTEN=127.0.0.1:27461)
if [ "$cmode" != unset ]; then
  cenv+=(CT_CLIENT_E2E="$cmode")
  case "$cmode" in pq-accept|pq-prefer) cenv+=(CT_CLIENT_E2E_UNTIL="$(date -u -d '+7 days' +%F)") ;; esac
  if [ "$cmode" = pq-prefer ] || [ "$cmode" = pq-required ]; then
    if [ -s "$w/agent/pq.key" ]; then
      CT_MESH_PQ_KEY="$w/agent/pq.key" "$B/ct-agent-new" mesh-pq descriptor "$w/agent/capability.bin" > "$w/client/origin.descriptor" 2>/dev/null
    else
      # The Origin has no ML-KEM key (it runs classic): the client pins a foreign key and must fail.
      CT_MESH_PQ_KEY="$w/client/foreign.key" "$B/ct-agent-new" mesh-pq keygen 2>/dev/null
      CT_MESH_PQ_KEY="$w/client/foreign.key" "$B/ct-agent-new" mesh-pq descriptor "$w/agent/capability.bin" > "$w/client/origin.descriptor" 2>/dev/null
    fi
    cenv+=(CT_CLIENT_PQ_ORIGIN="$w/client/origin.descriptor")
  fi
fi
( exec setsid env -i "${cenv[@]}" timeout 60 "$B/ct-client" ) > "$w/client/client.log" 2>&1 & pids+=($!)
sleep 1.5
python3 "$bed/mesh-bed.py" tcp-drive --name "tunnel-$amode-$cmode" --log "$w/drive.log" --until $(( $(date +%s) + 12 )) \
  --connect 127.0.0.1:27461 --rate 262144 --suite "client=$cmode"
echo "RESULT agent=$(basename "$agent") CT_TUNNEL_E2E=$amode CT_CLIENT_E2E=$cmode: $(grep '"summary"' "$w/drive.log" | sed 's/"t": [0-9.]*, //')"
echo "  client: $(grep -m2 -E 'suite|fingerprint' "$w/client/client.log" | tr '\n' ' ' | cut -c1-160)"
echo "  client errors: $(grep -c 'ended\|failed' "$w/client/client.log") first: $(grep -m1 'ended\|failed' "$w/client/client.log" | cut -c1-200)"
echo "  agent: $(grep -m1 'mesh-pq: tunnel' "$w/agent/agent.log" | cut -c1-120) | pq sessions=$(grep -c 'mesh-pq: tunnel runs' "$w/agent/agent.log")"
