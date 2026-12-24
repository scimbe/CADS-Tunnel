#!/usr/bin/env bash
# sampler.sh <label> <seconds> [interval]: CPU and memory of the control plane, the edge and node a every <interval> seconds
# (default 5), appended to $RUN/resources.log as: label unix-time container cpu% mem. Stops by itself; stop it early with the pid it prints.
RUN=${RUN:-$HOME/scratch/topo/e2e/run}; label=$1; secs=$2; every=${3:-5}
end=$(( $(date +%s) + secs ))
while [ "$(date +%s)" -lt "$end" ]; do
  t=$(date +%s)
  docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' topo-e2e-cp topo-e2e-edge topo-e2e-a 2>/dev/null | sed "s/^/$label $t /" >> /tmp/topo-e2e-resources.log
  sleep "$every"
done
