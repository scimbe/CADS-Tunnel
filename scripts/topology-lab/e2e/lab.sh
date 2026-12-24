#!/usr/bin/env bash
# End-to-end lab for signed topologies: one container each for the control plane (cp), the edge
# (edge), a stale-answer proxy in front of the control plane for the nodes (proxy), the owner
# (owner), three nodes (a, b, c), k (a classic client for the parallel-features checks) and a small web service behind b (web, on a network only b shares).
# Internal Docker networks, no route out, no published port. All names start with topo-e2e-.
#   lab.sh up        start network and containers (needs BIN_DIR with ct-control-plane, ct-edge,
#                    ct-agent, and RUN_DIR, a private directory for state)
#   lab.sh down      remove exactly what this lab created
#   lab.sh ps        what exists now
#   lab.sh kill <x>  SIGKILL the main process of a container (cp edge proxy web) and start it again
# Never uses a name pattern: containers and networks are listed by their exact names below.
set -euo pipefail
P=topo-e2e
NET=$P-net; WEB=$P-webnet
SUBNET=${LAB_SUBNET:-203.0.115.0/24}; WEBSUBNET=${LAB_WEBSUBNET:-203.0.116.0/24}
IP_CP=203.0.115.10; IP_EDGE=203.0.115.11; IP_PROXY=203.0.115.12
IP_OWNER=203.0.115.20; IP_K=203.0.115.24; IP_A=203.0.115.21; IP_B=203.0.115.22; IP_C=203.0.115.23
IP_WEB=203.0.116.30; IP_B_WEB=203.0.116.22
IMAGE=${LAB_IMAGE:-topo-e2e-base:1}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd)
ALL="cp edge proxy owner a b c k web"
cmd=${1:-}
common=(--user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --pids-limit 2048
        -e HOME=/tmp -v "${REPO_DIR:-$REPO}:/repo:ro" -v "${BIN_DIR:?set BIN_DIR}:/bin-topo:ro" -v "${RUN_DIR:?set RUN_DIR}:/run/lab")
case "$cmd" in
  up)
    docker image inspect "$IMAGE" >/dev/null 2>&1 || docker tag topo-ap09-base:1 "$IMAGE"
    mkdir -p "$RUN_DIR"/{cp,edge,proxy,owner,a,b,c,k,web,logs,escrow}; chmod 700 "$RUN_DIR"
    docker network create --internal --subnet "$SUBNET" $NET >/dev/null
    docker network create --internal --subnet "$WEBSUBNET" $WEB >/dev/null
    run() { local n=$1 ip=$2; shift 2; docker run -d --name $P-$n --hostname $n --ip "$ip" --network $NET "${common[@]}" --cpus 2 --memory 2g "$@" >/dev/null; }
    run cp $IP_CP --sysctl net.ipv4.ip_unprivileged_port_start=0 "$IMAGE" bash /repo/scripts/topology-lab/e2e/cp.sh /run/lab $IP_CP
    for _ in $(seq 100); do [ -s "$RUN_DIR/cp/owner.jwt" ] && break; sleep 0.2; done
    # two instances: :8081 serves the nodes (mode.json), :8082 serves the edge (edge-mode.json); the provider is control plane and edge together
    PX=/repo/scripts/topology-lab/e2e/proxy.py
    run proxy $IP_PROXY "$IMAGE" bash -c "python3 $PX --listen 0.0.0.0:8081 --upstream $IP_CP:8081 --control /run/lab/proxy/mode.json & python3 $PX --listen 0.0.0.0:8083 --upstream $IP_CP:8081 --control /run/lab/proxy/owner-mode.json & exec python3 $PX --listen 0.0.0.0:8082 --upstream $IP_CP:8081 --control /run/lab/proxy/edge-mode.json"
    run edge $IP_EDGE --sysctl net.ipv4.ip_unprivileged_port_start=0 "$IMAGE" bash /repo/scripts/topology-lab/e2e/edge.sh /run/lab $IP_EDGE $IP_PROXY:8082
    for n in owner a b c k; do eval "ip=\$IP_$(echo $n | tr a-z A-Z)"; run $n $ip "$IMAGE" sleep infinity; done
    # each machine reaches the control plane on its own 127.0.0.1:8081 (the agent takes plain http only there);
    # owner and nodes both go through the proxy (pass mode unless a test says otherwise)
    OWNER_UP=$IP_PROXY:8083   # the owner goes through the proxy too (own mode file), so claims can be changed and a step can be held
    docker exec -d $P-owner python3 /repo/scripts/topology-lab/e2e/relay.py 8081 $OWNER_UP
    docker exec -d $P-k python3 /repo/scripts/topology-lab/e2e/relay.py 8081 $IP_CP:8081
    for n in a b c; do docker exec -d $P-$n python3 /repo/scripts/topology-lab/e2e/relay.py 8081 $IP_PROXY:8081; done
    docker network connect --ip $IP_B_WEB $WEB $P-b
    docker run -d --name $P-web --hostname web --ip $IP_WEB --network $WEB "${common[@]}" --cpus 1 --memory 512m "$IMAGE" python3 /repo/scripts/topology-lab/e2e/web.py 8080 >/dev/null
    for _ in $(seq 150); do [ -s "$RUN_DIR/edge/edge-cert.der" ] && break; sleep 0.2; done
    [ -s "$RUN_DIR/edge/edge-cert.der" ] || { echo "edge did not come up" >&2; docker logs $P-edge 2>&1 | tail -5 >&2; exit 1; }
    echo "lab up: cp $IP_CP edge $IP_EDGE proxy $IP_PROXY owner $IP_OWNER a $IP_A b $IP_B c $IP_C web $IP_WEB"
    ;;
  down)
    for n in $ALL; do docker rm -f $P-$n >/dev/null 2>&1 || true; done
    docker network rm $NET $WEB >/dev/null 2>&1 || true
    ;;
  ps) for n in $ALL; do docker ps -a --filter "name=^$P-$n\$" --format '{{.Names}} {{.Status}}'; done
      for n in $NET $WEB; do docker network ls --filter "name=^$n\$" --format '{{.Name}}'; done ;;
  kill)
    n=$2; docker kill $P-$n >/dev/null; docker start $P-$n >/dev/null; echo "restarted $P-$n" ;;
  *) echo "usage: lab.sh up|down|ps|kill <cp|edge|proxy|web>" >&2; exit 2 ;;
esac
