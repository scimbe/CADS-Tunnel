#!/usr/bin/env bash
# Start one host's part of the cross-host tunnel (see the header of mesh-run.sh).
#   tun-run.sh <de|com> <edge|agent|client> <run dir> <until: unix seconds>
# The edge and the ct-client forward run on "de", the agent (Origin side) and its echo Origin
# on "com". The agent reaches the edge's QUIC port through udp-bridge. Environment:
# TUNNEL_MODE (CT_TUNNEL_E2E of the agent, or "unset"), CLIENT_MODE (CT_CLIENT_E2E, or "unset").
set -euo pipefail
host="$1"; phase="$2"; run="$3"; until="$4"
bed="$(cd "$(dirname "$0")" && pwd)"; R="$bed/$run"; COM="${COM_ADDR:-}"
left=$(( until - $(date +%s) )); limit=$(( left + 40 ))
start() { "$bed/bed.sh" start "$R" "$@"; }
mkdir -p "$R/logs" "$R/tun"
T="$R/tun"
case "$host/$phase" in
  de/edge)
    [ -n "$COM" ] || { echo "set COM_ADDR to the address of the second host"; exit 2; }
    mkdir -p "$T/edge"
    ( cd "$T/edge" && CT_EDGE_LISTEN=127.0.0.1:27450 CT_EDGE_POW_DIFFICULTY=8 CT_EDGE_CERT_OUT="$T/edge/edge-cert.der" \
        "$bed/bed.sh" start "$R" edge "$limit" "$bed/bin/ct-edge" )
    start bridge-edge-de "$limit" python3 "$bed/mesh-bed.py" udp-bridge --name bridge-edge-de --log "$R/logs/bridge-edge-de.jsonl" \
      --until "$until" --tcp-connect "$COM:27443" --udp-target 127.0.0.1:27450
    for _ in $(seq 40); do [ -s "$T/edge/edge-cert.der" ] && break; sleep 0.25; done
    [ -s "$T/edge/edge-cert.der" ] && echo "edge certificate written"
    ;;
  com/agent)
    mkdir -p "$T/agent"
    start bridge-edge-com "$limit" python3 "$bed/mesh-bed.py" udp-bridge --name bridge-edge-com --log "$R/logs/bridge-edge-com.jsonl" \
      --until "$until" --tcp-listen 0.0.0.0:27443 --udp-listen 127.0.0.1:27450
    start origin-echo "$limit" python3 "$bed/mesh-bed.py" tcp-echo --name origin-echo --log "$R/logs/origin-echo.jsonl" \
      --until "$until" --listen 127.0.0.1:27460
    aenv=(PATH="$PATH" HOME="$HOME" CT_AGENT_STATE_DIR="$T/agent" CT_AGENT_EDGE=127.0.0.1:27450 CT_AGENT_ORIGIN=127.0.0.1:27460
          CT_AGENT_EDGE_CERT="$T/edge-cert.der" CT_AGENT_CAPABILITY_OUT="$T/agent/capability.bin")
    mode="${TUNNEL_MODE:-pq-required}"
    if [ "$mode" != unset ]; then
      [ -s "$T/agent/pq.key" ] || CT_MESH_PQ_KEY="$T/agent/pq.key" "$bed/bin/ct-agent-new" mesh-pq keygen 2>/dev/null
      aenv+=(CT_TUNNEL_E2E="$mode" CT_MESH_PQ_KEY="$T/agent/pq.key")
      case "$mode" in pq-accept|pq-prefer) aenv+=(CT_TUNNEL_E2E_UNTIL="$(date -u -d '+7 days' +%F)") ;; esac
    fi
    sleep 2
    ( cd "$T/agent" && "$bed/bed.sh" start "$R" tunnel-agent "$limit" env -i "${aenv[@]}" "$bed/bin/ct-agent-new" )
    for _ in $(seq 80); do [ -s "$T/agent/capability.bin" ] && break; sleep 0.25; done
    [ -s "$T/agent/capability.bin" ] || { echo "the agent did not register"; tail -3 "$R/logs/tunnel-agent.out"; exit 1; }
    chmod 600 "$T/agent/capability.bin"
    if [ "$mode" != unset ]; then
      CT_MESH_PQ_KEY="$T/agent/pq.key" "$bed/bin/ct-agent-new" mesh-pq descriptor "$T/agent/capability.bin" > "$T/origin.descriptor" 2>/dev/null
    fi
    echo "agent registered"
    ;;
  de/client)
    cenv=(PATH="$PATH" HOME="$HOME" CT_CLIENT_CAPABILITY="$T/capability.bin" CT_CLIENT_EDGE_CERT="$T/edge/edge-cert.der"
          CT_CLIENT_MODE=forward CT_CLIENT_LISTEN=127.0.0.1:27461)
    mode="${CLIENT_MODE:-pq-required}"
    if [ "$mode" != unset ]; then
      cenv+=(CT_CLIENT_E2E="$mode")
      case "$mode" in pq-accept|pq-prefer) cenv+=(CT_CLIENT_E2E_UNTIL="$(date -u -d '+7 days' +%F)") ;; esac
      case "$mode" in pq-prefer|pq-required) cenv+=(CT_CLIENT_PQ_ORIGIN="$T/origin.descriptor") ;; esac
    fi
    start tunnel-client "$limit" env -i "${cenv[@]}" "$bed/bin/ct-client"
    sleep 2
    start tunnel-drive "$limit" python3 "$bed/mesh-bed.py" tcp-drive --name tunnel-drive --log "$R/logs/tunnel-drive.jsonl" \
      --until "$until" --connect 127.0.0.1:27461 --rate "${RATE:-65536}" --suite "client=$mode"
    ;;
  *) echo "usage: tun-run.sh <de|com> <edge|agent|client> <run> <until>"; exit 2 ;;
esac
