#!/usr/bin/env bash
# x.sh <container> [-e K=V]... -- <command...>   run a command in a lab container as a user would
# (HOME=/run/lab/<name>/home, so keys and state live in the machine's own directory)
n=$1; shift; envs=()
while [ "$1" != "--" ]; do envs+=("$1" "$2"); shift 2; done; shift
exec docker exec -i "${envs[@]}" -e HOME=/run/lab/$n/home -e CT_AGENT_STATE_DIR=/run/lab/$n/state topo-e2e-$n "$@"
