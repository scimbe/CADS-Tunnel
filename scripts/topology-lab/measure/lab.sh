#!/usr/bin/env bash
# Measurement lab on one Docker host: an isolated network (no route out, no published port), a
# core container (control plane + edge) and two member containers. See measure.py for the cells.
#   lab.sh build                       build the lab image from ./Dockerfile (once)
#   lab.sh up <plain|wrap> <run dir>   start network and containers for one edge variant
#   lab.sh down                        remove everything this lab created (names topo-ap09-*)
#   lab.sh ps                          what exists now
# Environment: BIN_DIR (ct-edge-plain, ct-edge-wrap, ct-control-plane, ct-agent), REPO_DIR (this
# repository, mounted read-only: the containers run the scripts from there, so update it in place),
# LAB_IMAGE (default topo-ap09-base:1, see ./Dockerfile), LAB_ID (a suffix, to run several labs at
# once), LAB_SUBNET, CORE_IP, A_IP, B_IP (the same values must be given to measure.py).
# The subnet is a documentation range on purpose: the agent treats a private address as "not
# dialable" and would never try the direct path on a default Docker subnet.
set -euo pipefail
P=topo-ap09${LAB_ID:+-$LAB_ID}
NET=$P-net
SUBNET=${LAB_SUBNET:-203.0.113.0/24}
CORE_IP=${CORE_IP:-203.0.113.2}
A_IP=${A_IP:-203.0.113.20}
B_IP=${B_IP:-203.0.113.21}
IMAGE=${LAB_IMAGE:-topo-ap09-base:1}
cmd="${1:-}"
if [ "$cmd" = build ]; then
  docker build -q -t "$IMAGE" "$(dirname "$0")" >/dev/null && echo "built $IMAGE"
  exit 0
fi
common=(--user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --network "$NET"
        --pids-limit 4096 -e HOME=/tmp -v "${REPO_DIR:?set REPO_DIR}:/repo:ro" -v "${BIN_DIR:?set BIN_DIR}:/bin-topo:ro")
case "$cmd" in
  up)
    variant="$2"; run="$3"
    case "$variant" in plain|wrap) ;; *) echo "variant: plain or wrap" >&2; exit 2 ;; esac
    mkdir -p "$run"
    docker network create --internal --subnet "$SUBNET" "$NET" >/dev/null
    docker run -d --name $P-core --ip "$CORE_IP" "${common[@]}" --cpus 4 --memory 4g \
      --sysctl net.ipv4.ip_unprivileged_port_start=0 -v "$run:/run/lab" "$IMAGE" \
      bash /repo/scripts/topology-lab/measure/core.sh /run/lab "/bin-topo/ct-edge-$variant" /bin-topo/ct-control-plane "$CORE_IP" >/dev/null
    for n in a b; do
      ip=$A_IP; [ "$n" = b ] && ip=$B_IP
      docker run -d --name $P-$n --ip "$ip" "${common[@]}" --cpus 4 --memory 8g -v "$run:/run/lab" "$IMAGE" sleep infinity >/dev/null
    done
    for _ in $(seq 100); do [ -s "$run/core/edge-cert.der" ] && break; sleep 0.2; done
    [ -s "$run/core/edge-cert.der" ] || { echo "core did not come up:" >&2; docker logs $P-core 2>&1 | tail -5 >&2; exit 1; }
    echo "lab up: variant $variant, core $CORE_IP, a $A_IP, b $B_IP"
    ;;
  down)
    for n in a b core; do docker rm -f $P-$n >/dev/null 2>&1 || true; done
    docker network rm "$NET" >/dev/null 2>&1 || true
    ;;
  ps)
    docker ps -a --filter "name=^$P-" --format '{{.Names}} {{.Status}}'
    docker network ls --filter "name=^$NET\$" --format '{{.Name}}'
    ;;
  *) echo "usage: lab.sh build | up <plain|wrap> <run dir> | down | ps" >&2; exit 2 ;;
esac
