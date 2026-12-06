#!/usr/bin/env bash
# Host-side helper of the test bed: start a helper process in its own process group under a
# hard time limit, or stop everything this bed started.
#   bed.sh start <run dir> <name> <seconds> <command...>
#   bed.sh stop <run dir>
#   bed.sh ps <run dir>
set -uo pipefail
cmd="$1"; run="$2"; shift 2
mkdir -p "$run/logs"
case "$cmd" in
  start)
    name="$1"; secs="$2"; shift 2
    setsid timeout --kill-after=5 "$secs" "$@" > "$run/logs/$name.out" 2>&1 &
    echo "$! $name" >> "$run/pids"
    echo "started $name pid $!"
    ;;
  stop)
    [ -f "$run/pids" ] || exit 0
    while read -r pid name; do kill -TERM -- "-$pid" 2>/dev/null; done < "$run/pids"
    sleep 1
    while read -r pid name; do kill -KILL -- "-$pid" 2>/dev/null; done < "$run/pids"
    rm -f "$run/pids"
    ;;
  ps)
    [ -f "$run/pids" ] || { echo "no pids"; exit 0; }
    while read -r pid name; do
      if kill -0 "$pid" 2>/dev/null; then echo "alive $name"; else echo "ended $name"; fi
    done < "$run/pids"
    ;;
esac
