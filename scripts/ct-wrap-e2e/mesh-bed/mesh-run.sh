#!/usr/bin/env bash
# Test bed for profile mesh-pq with real binaries: one host's part of a three-node mesh.
#
#   mesh-run.sh <de|com> <listen|drive> <run dir> <until: unix seconds>
#
# Node A lives on the host called "de", nodes B and C on the host called "com". The channels
# are A->B, B->C and C->A, each a pair of `ct-agent channel` processes in direct-address mode
# (mesh-bed.py echo / drive): the driver sends random bytes, the acceptor echoes them, the
# driver compares every byte and restarts its agent whenever the session ends. The two
# cross-host channels run through `mesh-bed.py udp-bridge`, because between the two lab hosts
# only TCP from "de" to "com" passes; set COM_ADDR on "de" to the address of "com".
#
# Order: mesh-bed-node.sh once per node (keys and descriptor), copy every node's `descriptor`
# and `noise.pub` to <run dir>/pub/<node>.descriptor and <node>.noise.pub on both hosts, then
# `com listen`, `de listen`, `de drive`, `com drive`. `bed.sh stop <run dir>` ends everything;
# every process also ends by itself shortly after <until>. tun-run.sh adds a tunnel through a
# real edge, tsmoke.sh runs one tunnel on loopback.
#
# Environment: MODE_A / MODE_B / MODE_C (CT_MESH_E2E of the node, or "unset" for a node without
# any mesh-pq configuration), AGENT_A (binary of node A, to put an older release into the
# mesh), RATE (bytes per second per channel), EXTRA (one KEY=VALUE for every agent, for
# example CT_MESH_PQ_REKEY_SECS=60).
set -euo pipefail
host="$1"; phase="$2"; run="$3"; until="$4"
bed="$(cd "$(dirname "$0")" && pwd)"; R="$bed/$run"; COM="${COM_ADDR:-}"
left=$(( until - $(date +%s) )); limit=$(( left + 40 ))
rate="${RATE:-65536}"
mkenv() { # node, mode
  local n="$1" mode="$2"
  umask 077
  cp "$R/$n/node.env" "$R/$n/session.env"
  if [ "$mode" != unset ]; then
    cat "$R"/pub/*.descriptor > "$R/$n/peers"
    printf 'CT_MESH_E2E=%s\nCT_MESH_PQ_KEY=%s\nCT_MESH_PQ_PEERS=%s\n' "$mode" "$R/$n/pq.key" "$R/$n/peers" >> "$R/$n/session.env"
    case "$mode" in pq-accept|pq-prefer) printf 'CT_MESH_E2E_UNTIL=%s\n' "$(date -u -d '+7 days' +%F)" >> "$R/$n/session.env" ;; esac
  fi
  [ -z "${EXTRA:-}" ] || printf '%s\n' "$EXTRA" >> "$R/$n/session.env"
}
start() { "$bed/bed.sh" start "$R" "$@"; }
py() { echo python3 "$bed/mesh-bed.py"; }
node() { # role, name, node, peer, addr-flag, addr, agent
  local role="$1" name="$2" n="$3" peer="$4" flag="$5" addr="$6" agent="${7:-$bed/bin/ct-agent-new}"
  local extra=(); [ "$role" = drive ] && extra=(--rate "$rate")
  start "$name" "$limit" python3 "$bed/mesh-bed.py" "$role" --name "$name" --log "$R/logs/$name.jsonl" --until "$until" \
    --agent "$agent" --env-file "$R/$n/session.env" --peer-noise "$(cat "$R/pub/$peer.noise.pub")" \
    --state-dir "$R/$n/state" "$flag" "$addr" "${extra[@]}"
}
bridge() { start "$1" "$limit" python3 "$bed/mesh-bed.py" udp-bridge --name "$1" --log "$R/logs/$1.jsonl" --until "$until" "${@:2}"; }
mkdir -p "$R/logs"
case "$host/$phase" in
  com/listen)
    mkenv b "${MODE_B:-pq-required}"; mkenv c "${MODE_C:-pq-required}"
    bridge bridge-ab-com --tcp-listen 0.0.0.0:27441 --udp-target 127.0.0.1:27431
    bridge bridge-ca-com --tcp-listen 0.0.0.0:27442 --udp-listen 127.0.0.1:27432
    node echo b-echo-from-a b a --listen 127.0.0.1:27431
    node echo c-echo-from-b c b --listen 127.0.0.1:27433
    ;;
  de/listen)
    [ -n "$COM" ] || { echo "set COM_ADDR to the address of the second host"; exit 2; }
    mkenv a "${MODE_A:-pq-required}"
    bridge bridge-ab-de --tcp-connect "$COM:27441" --udp-listen 127.0.0.1:27431
    bridge bridge-ca-de --tcp-connect "$COM:27442" --udp-target 127.0.0.1:27432
    node echo a-echo-from-c a c --listen 127.0.0.1:27432 "${AGENT_A:-}"
    ;;
  com/drive)
    node drive b-drive-to-c b c --connect 127.0.0.1:27433
    node drive c-drive-to-a c a --connect 127.0.0.1:27432
    ;;
  de/drive)
    node drive a-drive-to-b a b --connect 127.0.0.1:27431 "${AGENT_A:-}"
    ;;
  *) echo "usage: mesh-run.sh <de|com> <listen|drive> <run> <until>"; exit 2 ;;
esac
