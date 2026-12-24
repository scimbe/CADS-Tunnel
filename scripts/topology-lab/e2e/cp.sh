#!/usr/bin/env bash
# Runs INSIDE the cp container: the control plane with signed topologies on (test setup).
#   cp.sh <run dir> <own address>
set -euo pipefail
run=$1; addr=$2; umask 077
d=$run/cp; mkdir -p "$d"; cd "$d"
[ -s admin ] || python3 -c 'import os; print(os.urandom(32).hex())' > admin
[ -s oidc.key ] || { openssl genrsa -out oidc.key 2048 2>/dev/null; openssl rsa -in oidc.key -pubout -out oidc.pub.pem 2>/dev/null; }
issuer=https://oidc.lab.invalid/realms/lab
for who in owner-lab thief-lab; do python3 /repo/scripts/ct-wrap-e2e/gates/tools/testjwt.py oidc.key "$issuer" $who 86400 > ${who%-lab}.jwt; done
env CT_CP_EDGE_ADMIN_TOKEN="$(cat admin)" CT_CONTROL_PLANE_LISTEN="0.0.0.0:8081" CT_CONTROL_PLANE_DB="$d/cp.db" \
  CT_ADMIN_SUPER_EMAIL=lab@lab.invalid CT_OIDC_ISSUER="$issuer" CT_OIDC_PUBKEY_PATH="$d/oidc.pub.pem" \
  CT_CP_EDGE_CERT_PATH="$run/edge/edge-cert.der" CT_CP_TOPOLOGY_V2=1 CT_CP_TOPOLOGY_V2_PEER_ADDR=1 \
  /bin-topo/ct-control-plane 2>&1 | python3 /repo/scripts/topology-lab/e2e/stamp.py >> "$run/logs/cp.log"
