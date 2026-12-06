#!/usr/bin/env bash
# Run the ct-wrap gates G1..G22 (G6b with G6) and, with --regression, the regression suite.
# One line per gate at the end; exit 0 only if every gate is green.
#
#   CT_AGENT_REPO=/path/to/ct-agent scripts/ct-wrap-e2e/gates/run-all.sh [--regression] [g05 g09 ...]
#
# The two-node gates (G9, G15) need GATES_REMOTE (ssh target), GATES_REMOTE_IP and an ssh
# login that works without a prompt; G2 and G17 need node and wasm-bindgen (GATES_WEB_ENV).
# See lib.sh for the environment. Logs: <repo>/target/ct-wrap-gates/<gate>/ and run-all/.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=${GATES_OUT:-$repo/target/ct-wrap-gates}/run-all
mkdir -p "$out"
regression=0; gates=()
for a in "$@"; do case $a in --regression) regression=1 ;; *) gates+=("$a") ;; esac; done
[ "${#gates[@]}" -gt 0 ] || gates=(g01 g02 g03 g04 g05 g06 g07 g08 g09 g10 g11 g12 g13 g14 g15 g16 g17 g18 g19 g20 g21 g22)
[ "$regression" = 1 ] && gates+=(regression)
: >"$out/summary.txt"
for g in "${gates[@]}"; do
  echo "== $g $(date -u +%H:%M:%SZ)"
  timeout "${GATE_TIMEOUT:-10800}" bash "$here/$g.sh" >"$out/$g.log" 2>&1
  rc=$?
  if grep -q '^RESULT ' "$out/$g.log"; then
    grep '^RESULT ' "$out/$g.log" | tee -a "$out/summary.txt"
  else
    echo "RESULT $g RED (no result, exit $rc)" | tee -a "$out/summary.txt"
  fi
done
echo "== summary"
sort -V "$out/summary.txt"
! grep -q ' RED' "$out/summary.txt"
