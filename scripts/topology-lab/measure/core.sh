#!/usr/bin/env bash
# Runs INSIDE the core container of the measurement lab: the control plane and one edge, both
# on the container's own address, logs and the edge certificate in the run directory.
#   core.sh <run dir> <edge binary> <control-plane binary> <core address>
# The run directory is private to one lab run (see lab.sh). The admin token and the OIDC key
# of this lab are made here, per run, and sign nothing outside it.
set -euo pipefail
run="$1"; edge="$2"; cp="$3"; addr="$4"
umask 077
mkdir -p "$run/core" "$run/logs"
cd "$run/core"
python3 -c 'import os; print(os.urandom(32).hex())' > admin
openssl genrsa -out oidc.key 2048 2>/dev/null
openssl rsa -in oidc.key -pubout -out oidc.pub.pem 2>/dev/null
issuer=https://oidc.lab.invalid/realms/lab
admin=$(cat admin)
python3 /repo/scripts/ct-wrap-e2e/gates/tools/testjwt.py oidc.key "$issuer" owner-lab 86400 > owner.jwt
env CT_CP_EDGE_ADMIN_TOKEN="$admin" CT_CONTROL_PLANE_LISTEN="0.0.0.0:8081" CT_CONTROL_PLANE_DB="$run/core/cp.db" \
  CT_ADMIN_SUPER_EMAIL=lab@lab.invalid CT_OIDC_ISSUER="$issuer" CT_OIDC_PUBKEY_PATH="$run/core/oidc.pub.pem" \
  CT_CP_EDGE_CERT_PATH="$run/core/edge-cert.der" "$cp" > "$run/logs/cp.log" 2>&1 &
echo $! > "$run/core/cp.pid"
# CT_EDGE_RENDEZVOUS_MAX_PER_MIN and the connection caps are left at their defaults on purpose:
# a throttle that bites in a cell is a result of the cell, see the memory series.
env CT_EDGE_ADMIN_TOKEN="$admin" CT_EDGE_LISTEN="$addr:4433" CT_EDGE_CHANNEL_LISTEN="$addr:4440" \
  CT_FRONT_DOOR="$addr:443" CT_EDGE_CERT_OUT="$run/core/edge-cert.der" CT_EDGE_CP_URL="http://127.0.0.1:8081" \
  CT_CONTROL_PLANE_URL="http://127.0.0.1:8081" ${EDGE_EXTRA_ENV:-} "$edge" > "$run/logs/edge.log" 2>&1 &
echo $! > "$run/core/edge.pid"
for _ in $(seq 100); do [ -s "$run/core/edge-cert.der" ] && break; sleep 0.1; done
[ -s "$run/core/edge-cert.der" ] || { echo "edge did not write its certificate" >&2; tail -5 "$run/logs/edge.log" >&2; exit 1; }
echo "core up: cp $(cat cp.pid), edge $(cat edge.pid)"
wait
