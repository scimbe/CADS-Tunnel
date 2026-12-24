#!/usr/bin/env bash
# sample.sh <label> [secs]: CPU and memory of the control plane, the edge and node a (docker stats, one
# reading per second for <secs> seconds, default 1), appended to $RUN/resources.log as
#   label container cpu% mem(MiB)
RUN=${RUN:-$HOME/scratch/topo/e2e/run}; label=$1; secs=${2:-1}
for _ in $(seq "$secs"); do
  docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' topo-e2e-cp topo-e2e-edge topo-e2e-a | sed "s/^/$label /" >> "$RUN/resources.log"
done
