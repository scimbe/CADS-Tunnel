#!/usr/bin/env bash
# Create one test-bed node: a channel identity, its ML-KEM key file and its descriptor.
#   mesh-bed-node.sh <ct-agent binary> <node directory>
# Writes <dir>/node.env (private keys, mode 0600), <dir>/pq.key (0600), <dir>/noise.pub and
# <dir>/descriptor (both public). Prints only the two public values.
set -euo pipefail
agent="$1"; dir="$2"
umask 077
mkdir -p "$dir/state"
"$agent" channel init | grep '^export ' > "$dir/node.env"
( set -a; . "$dir/node.env"; set +a
  printf '%s\n' "$CT_CHANNEL_NOISE_PUBKEY" > "$dir/noise.pub"
  CT_MESH_PQ_KEY="$dir/pq.key" "$agent" mesh-pq keygen 2>/dev/null
  CT_MESH_PQ_KEY="$dir/pq.key" "$agent" mesh-pq descriptor 2>/dev/null > "$dir/descriptor" )
chmod 644 "$dir/noise.pub" "$dir/descriptor"
echo "noise.pub $(cat "$dir/noise.pub")"
echo "descriptor $(cut -c1-40 "$dir/descriptor")... ($(wc -c < "$dir/descriptor") bytes)"
