#!/usr/bin/env bash
# G21 profile mesh-pq (decision 23): mesh channel sessions and ct-client tunnels can run
# ct-e2e/1, chosen per mesh or channel and negotiated by preamble; everything that does not
# ask for it stays byte-identical.
#  (1) Golden test of the classic tunnel and mesh plane (golden_classic_mesh): the transcript
#      of a node without any mesh-pq configuration is the recorded one.
#  (2) The profile's own tests: ct-common (ctwrap::mesh and tests/ctwrap_mesh.rs), ct-client
#      (tests/pq_forward.rs among them), ct-agent (mesh_pq).
#  (3) Tunnels with the real binaries on loopback, through a real edge (mesh-bed/tsmoke.sh):
#      an echo origin behind ct-agent, a ct-client forward listener, random bytes compared
#      byte for byte. Both ends hybrid: bytes pass under ct-e2e/1. Neither end configured:
#      bytes pass, no hybrid session (the classic path). One end requires the suite and the
#      other does not have it: no byte passes in either direction of the mismatch, there is
#      no silent fallback.
#      GATES_MESH_OLD_AGENT=/path/to/ct-agent-v0.8.1 adds the released binary as the origin:
#      classic against an unconfigured client, nothing against a client that prefers hybrid.
#  (4) GATES_MESH_MUTATIONS=1: scripts/ct-wrap-e2e/mesh-mutations.sh (every mutation of the
#      classic plane and of the profile is caught, within its time limit).
# Not part of this gate: the mesh of three nodes on two hosts and its long run (mesh-bed/
# mesh-run.sh, see its header); that bed needs the second host.
GATE=G21; . "$(dirname "$0")/lib.sh"
need_agent
totals() { awk '/^test result:/ {p+=$4; f+=$6} END {printf "%d passed, %d failed", p, f}' "$1"; }
cargo_check() { # text log command...
  local text=$1 log=$2; shift 2
  set +e; (timeout 2400 "$@") >"$OUT/$log" 2>&1; local rc=$?; set -e
  local passed; passed=$(awk '/^test result:/ {p+=$4} END {print p+0}' "$OUT/$log")
  check "$text: $(totals "$OUT/$log"), exit $rc" [ "$rc" = 0 -a "$passed" -ge 1 ]
  grep -E '^test .* FAILED$|^error' "$OUT/$log" | head -5 | sed 's/^/     /' || true
}
cd "$REPO"
cargo_check "golden test of the classic tunnel and mesh plane" golden-mesh.log cargo test --locked -p ct-common --test golden_classic_mesh
cargo_check "ct-common, profile mesh-pq (unit tests)" common-mesh-unit.log cargo test --locked -p ct-common --features ct-wrap --lib ctwrap::mesh
cargo_check "ct-common, profile mesh-pq (tests/ctwrap_mesh.rs)" common-mesh.log cargo test --locked -p ct-common --features ct-wrap --test ctwrap_mesh
cargo_check "ct-client (forward tunnel under ct-e2e/1 among its tests)" client.log cargo test --locked -p ct-client --features ct-wrap
cargo_check "ct-agent, mesh_pq" agent-mesh.log bash -c "cd '$CT_AGENT_REPO' && cargo test --locked -p ct-agent --lib mesh_pq"

bed_build
BEDDIR=$OUT/mesh-bed; mkdir -p "$BEDDIR/bin"
cp "$REPO"/scripts/ct-wrap-e2e/mesh-bed/* "$BEDDIR/" 2>/dev/null || true
if [ ! -f "$BEDDIR/tsmoke.sh" ]; then
  bad "scripts/ct-wrap-e2e/mesh-bed/tsmoke.sh is missing: the tunnel bed did not run"
  finish
fi
ln -sf "$BED_BIN/ct-edge" "$BEDDIR/bin/ct-edge"; ln -sf "$BED_BIN/ct-client" "$BEDDIR/bin/ct-client"
ln -sf "$CT_AGENT_BIN" "$BEDDIR/bin/ct-agent-new"
if ! "$CT_AGENT_BIN" mesh-pq --help >/dev/null 2>&1 && ! "$CT_AGENT_BIN" --help 2>&1 | grep -q 'mesh-pq'; then
  bad "the ct-agent under test has no mesh-pq: profile mesh-pq is not in this binary"
  finish
fi
# tunnel <agent mode> <client mode> <pass|refuse> <hybrid sessions: yes|no> [agent binary]
tunnel() {
  local amode=$1 cmode=$2 want=$3 hybrid=$4 agent=${5:-} name
  name="tunnel-$amode-$cmode${agent:+-$(basename "$agent")}"
  set +e; (cd "$BEDDIR" && timeout 200 bash ./tsmoke.sh "$amode" "$cmode" ${agent:+"$agent"}) >"$OUT/$name.log" 2>&1; set -e
  local summary verified mismatch unechoed pq
  summary=$(sed -n 's/^RESULT [^{]*\({.*}\)$/\1/p' "$OUT/$name.log" | tail -1)
  read -r verified mismatch unechoed < <(python3 -c 'import json,sys
try:
    s = json.loads(sys.argv[1]); print(s["verified"], s["mismatch"], s["unechoed"])
except Exception:
    print(-1, -1, -1)' "$summary")
  pq=$(sed -n 's/.*pq sessions=\([0-9]*\).*/\1/p' "$OUT/$name.log" | tail -1); pq=${pq:-0}
  local who="origin ${agent:+$(basename "$agent") }CT_TUNNEL_E2E=$amode, client CT_CLIENT_E2E=$cmode"
  if [ "$want" = pass ]; then
    check "$who: $verified bytes verified, $mismatch differing, $unechoed without echo" [ "$verified" -gt 1000000 -a "$mismatch" = 0 -a "$unechoed" = 0 ]
    if [ "$hybrid" = yes ]; then check "$who: the origin ran the tunnel under ct-e2e/1 ($pq sessions)" [ "$pq" -ge 1 ]
    else check "$who: no hybrid session at the origin, the classic path ($pq)" [ "$pq" = 0 ]; fi
  else
    check "$who: refused, no byte passes ($verified verified) and no silent fallback" [ "$verified" = 0 ]
  fi
}
tunnel pq-required pq-required pass yes
tunnel pq-prefer pq-prefer pass yes
tunnel unset unset pass no
tunnel pq-accept unset pass no
tunnel pq-required unset refuse no
tunnel unset pq-required refuse no
if [ -n "${GATES_MESH_OLD_AGENT:-}" ]; then
  if [ -x "$GATES_MESH_OLD_AGENT" ]; then
    tunnel unset unset pass no "$GATES_MESH_OLD_AGENT"
    tunnel unset pq-accept pass no "$GATES_MESH_OLD_AGENT"
    tunnel unset pq-prefer refuse no "$GATES_MESH_OLD_AGENT"
  else
    bad "GATES_MESH_OLD_AGENT=$GATES_MESH_OLD_AGENT is not an executable"
  fi
else
  note "no released ct-agent given (GATES_MESH_OLD_AGENT): mixed operation with v0.8.1 was not replayed in this run"
fi
if [ "${GATES_MESH_MUTATIONS:-0}" = 1 ]; then
  set +e; CT_GOLDEN_TARGET_DIR="$REPO/target/mesh-mutations" timeout 7200 bash scripts/ct-wrap-e2e/mesh-mutations.sh >"$OUT/mesh-mutations.log" 2>&1; rc=$?; set -e
  check "mesh mutations: $(tail -1 "$OUT/mesh-mutations.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]
else
  note "mesh mutations not run (GATES_MESH_MUTATIONS=1)"
fi
note "the mesh of three nodes on two hosts and its long run are not part of this gate (mesh-bed/mesh-run.sh)"
finish
