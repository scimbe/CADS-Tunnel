#!/usr/bin/env bash
# run-all.sh: one command for the whole topology end-to-end check: setup, scenarios, table, clean-up.
#   run-all.sh [--build] [--only "s01 s02 s04:renewal:120:1800"] [--keep] [--long]
#   --long adds the two 30-minute runs with the keeper on (grants of 120 s and 600 s). An item is name[:arg[:arg...]].
# Environment: E2E (work dir, default ~/scratch/topo/e2e) holding bin/ with ct-control-plane, ct-edge, ct-client, ct-agent;
#              --build builds them first (CT_SRC / AGENT_SRC = source trees, copied by the caller into $E2E/ct-src and $E2E/ag-src).
# Exit status: 0 when every scenario that decides PASS/FAIL says PASS, 1 otherwise. Only containers and networks named topo-e2e-* are touched.
set -u
E2E=${E2E:-$HOME/scratch/topo/e2e}; HERE=$(cd "$(dirname "$0")" && pwd)
ONLY="s01 s02 s03:normal s03:lost s03:withheld s03:slice s04:expired s05:short s05:long s05:longer s06 s07 s08 s09 s10 s11:honest s11:ignoring"; BUILD=0; KEEP=0; LONG=0
while [ $# -gt 0 ]; do case $1 in --build) BUILD=1;; --keep) KEEP=1;; --long) LONG=1;; --only) ONLY=$2; shift;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
export BIN_DIR=$E2E/bin RUN_DIR=$E2E/run RUN=$E2E/run
# the scripts and the lab are mounted from a copy so a running lab never sees a half-edited file
rm -rf "$E2E/.scripts.new"; mkdir -p "$E2E/.scripts.new"; cp -R "$HERE" "$E2E/.scripts.new/e2e"   # HERE may itself be the old mounted copy
rm -rf "$E2E/repo/scripts/topology-lab"; mkdir -p "$E2E/repo/scripts/topology-lab"; mv "$E2E/.scripts.new/e2e" "$E2E/repo/scripts/topology-lab/e2e"; rmdir "$E2E/.scripts.new"
# the lab mounts the CP-side test helpers too, when the repo has them
[ -d "$HERE/../../ct-wrap-e2e" ] && { mkdir -p "$E2E/repo/scripts"; cp -R "$HERE/../../ct-wrap-e2e" "$E2E/repo/scripts/" 2>/dev/null; }
# the classic-channel scenario (s10) runs the measure rig`s node.py and the channel-ops provisioning script from the repo
for d in topology-lab/measure channel-ops; do for base in "$HERE/../.." "$E2E/extra"; do [ -d "$base/$d" ] && { mkdir -p "$E2E/repo/scripts/$(dirname $d)"; rm -rf "$E2E/repo/scripts/$d"; cp -R "$base/$d" "$E2E/repo/scripts/$d"; break; }; done; done   # in a checkout from ../.., else from $E2E/extra
export REPO_DIR=$E2E/repo
S=$E2E/repo/scripts/topology-lab/e2e; OUT=$E2E/results; rm -rf "$OUT"; mkdir -p "$OUT"
if [ $BUILD = 1 ]; then
  bash "$S/build.sh" ct-src ct build --release -p ct-control-plane -p ct-edge --features ct-wrap || exit 3
  bash "$S/build.sh" ag-src ag build --release -p ct-agent || exit 3
  for b in ct-control-plane ct-edge; do cp "$E2E/target/ct/release/$b" "$BIN_DIR/$b"; done; cp "$E2E/target/ag/release/ct-agent" "$BIN_DIR/ct-agent"
fi
for b in ct-control-plane ct-edge ct-agent ct-client; do [ -x "$BIN_DIR/$b" ] || { echo "missing $BIN_DIR/$b (use --build)" >&2; exit 3; }; done
[ $LONG = 1 ] && ONLY="$ONLY s04:renewal:120:1800 s04:renewal:600:1800"
for item in $ONLY; do
  n=${item%%:*}; arg=""; [ "$n" != "$item" ] && arg=${item#*:}; tag=${item//:/-}; arg=${arg//:/ }
  # s05 and s04 take a mode as first argument; the name of the result file carries it
  bash "$S/reset.sh" >/dev/null 2>&1 || { echo "$item: lab did not come up" >&2; continue; }
  timeout 2700 python3 "$S/$n.py" $arg > "$OUT/$tag.out" 2>&1
  cp "$RUN/results.json" "$OUT/$tag.json" 2>/dev/null
done
python3 "$S/table.py" "$OUT"; RC=$?
[ $KEEP = 1 ] || bash "$S/lab.sh" down >/dev/null 2>&1
exit $RC
