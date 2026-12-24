#!/usr/bin/env bash
# the edge reaches the control plane through the lab proxy (port 8082) so that a test can make the provider lie to it as well
# Runs INSIDE the edge container. edge.sh <run dir> <own address> <control plane address>
set -euo pipefail
run=$1; addr=$2; cp=$3; umask 077
mkdir -p "$run/edge"; cd "$run/edge"
env CT_EDGE_ADMIN_TOKEN="$(cat $run/cp/admin)" CT_EDGE_LISTEN="$addr:4433" CT_EDGE_CHANNEL_LISTEN="$addr:4440" \
  CT_FRONT_DOOR="$addr:443" CT_EDGE_CERT_OUT="$run/edge/edge-cert.der" CT_EDGE_CP_URL="http://$cp" \
  CT_CONTROL_PLANE_URL="http://$cp" /bin-topo/ct-edge 2>&1 | python3 /repo/scripts/topology-lab/e2e/stamp.py >> "$run/logs/edge.log"
