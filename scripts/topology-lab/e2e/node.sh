#!/usr/bin/env bash
# node.sh start|stop|kill|pid <machine> [VAR=VALUE ...]   run `ct-agent node run` on a lab machine
# the way a service would: one process, a pid file, a log. Stops only the pid it wrote.
# The edge address is the machine's own setting (the node takes it from its environment).
set -euo pipefail
act=$1; n=$2; shift 2
X=$(dirname "$0")/x.sh; R=/run/lab/$n
EDGE=${EDGE:-203.0.115.11}
case $act in
  start)
    envs=(CT_CHANNEL_BROKER=$EDGE:4440 CT_CHANNEL_RELAY=$EDGE:4441 "$@")
    docker exec -d "${envs[@]/#/-e}" topo-e2e-$n sh -c "echo \$\$ > $R/node.pid; HOME=$R/home CT_AGENT_STATE_DIR=$R/state exec /bin-topo/ct-agent node run --scope default >> $R/node.log 2>&1" ;;
  pid) docker exec topo-e2e-$n cat $R/node.pid ;;
  stop) docker exec topo-e2e-$n kill -TERM "$(docker exec topo-e2e-$n cat $R/node.pid)" ;;
  kill) docker exec topo-e2e-$n kill -KILL "$(docker exec topo-e2e-$n cat $R/node.pid)" ;;
esac
