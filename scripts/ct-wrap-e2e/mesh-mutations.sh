#!/usr/bin/env bash
# Mutation check for the strand ct-wrap/mesh: the golden test of the classic tunnel and mesh
# plane (crates/common/tests/golden_classic_mesh.rs) and the tests of profile mesh-pq
# (crates/common/tests/ctwrap_mesh.rs, crates/client/tests/pq_forward.rs and the unit tests
# next to the code). Each mutation breaks one property; the tests named for it have to go
# red, within the time limit. A mutation that survives means that property is not pinned.
#
#   scripts/ct-wrap-e2e/mesh-mutations.sh
#
# Works on a detached worktree of HEAD in a temporary directory; the checkout it is started
# from is not touched. Exit 0 only if the unmutated tests are green, every mutation applied
# and every mutation was caught. CT_MESH_MUTATION_TIMEOUT (seconds, default 900) bounds each
# test run: a mutation must make a test fail, not hang.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'git -C "$root" worktree remove --force "$work/tree" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
git -C "$root" worktree add --detach "$work/tree" HEAD >/dev/null 2>&1
cd "$work/tree"
export CARGO_TARGET_DIR="${CT_GOLDEN_TARGET_DIR:-$work/target}"
limit="${CT_MESH_MUTATION_TIMEOUT:-900}"

golden() { timeout "$limit" cargo test -p ct-common --locked --test golden_classic_mesh 2>&1; }
profile() {
  timeout "$limit" cargo test -p ct-common --locked --features ct-wrap --lib ctwrap::mesh 2>&1 &&
  timeout "$limit" cargo test -p ct-common --locked --features ct-wrap --test ctwrap_mesh 2>&1 &&
  timeout "$limit" cargo test -p ct-client --locked --features ct-wrap 2>&1
}

for suite in golden profile; do
  if ! out="$($suite)"; then
    echo "$out" | tail -n 30; echo "mesh-mutations: the unmutated $suite tests are not green" >&2; exit 1
  fi
  echo "unmutated $suite: $(echo "$out" | grep -E '^test result' | tr '\n' ' ' | cut -c1-300)"
done

fail=0
mutate() { # name, suite, file, sed expression
  local name="$1" suite="$2" file="$3" expr="$4" out failed rc
  git checkout -q -- crates
  sed -i "$expr" "$file"
  if git diff --quiet -- crates; then
    echo "$name: NOT APPLIED (the mutated line no longer exists; update this script)"; fail=1; return
  fi
  set +e; out="$($suite)"; rc=$?; set -e
  if [ "$rc" = 0 ]; then
    echo "$name: SURVIVED -- no test pins this"; fail=1
  elif [ "$rc" = 124 ]; then
    echo "$name: HUNG -- a test ran into the ${limit}s limit instead of failing"; fail=1
  else
    failed="$(echo "$out" | grep -E '^test [A-Za-z0-9_:]+ \.\.\. FAILED' | sed 's/^test //; s/ \.\.\. FAILED//' | tr '\n' ' ')"
    if [ -z "$failed" ]; then
      echo "$out" | tail -n 20; echo "$name: did not build or run -- not a caught mutation"; fail=1
    else
      echo "$name: caught by ${failed}"
    fi
  fi
  git checkout -q -- crates
}

C=crates/common/src
M=$C/ctwrap/mesh.rs
# The classic tunnel and mesh plane (golden test).
mutate G1-upgrade-ready-tag     golden  $C/upgrade.rs          's/^    const TAG_READY: u8 = 1;/    const TAG_READY: u8 = 5;/'
mutate G2-rendezvous-request    golden  $C/pow.rs              's/req.extend_from_slice(&solution.to_le_bytes());/req.extend_from_slice(\&solution.to_be_bytes());/'
mutate G3-fallback-data-length  golden  $C/fallback_framing.rs 's/buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());/buf.extend_from_slice(\&(payload.len() as u32).to_le_bytes());/'
mutate G4-fallback-ack-tag      golden  $C/fallback_framing.rs 's/^pub const FRAME_KEEPALIVE_ACK: u8 = 0xF8;/pub const FRAME_KEEPALIVE_ACK: u8 = 0xF9;/'
mutate G5-agent-binding-domain  golden  $C/agent_binding.rs    's/Preimage::new(b"ct-agent-binding:v1")/Preimage::new(b"ct-agent-binding:v2")/'
mutate G6-join-ack-reflexive    golden  $C/channel_wire.rs     's/tok.strip_prefix("r=")/tok.strip_prefix("x=")/'
mutate G7-frame-length-prefix   golden  $C/noise.rs            's/(msg.len() as u16).to_be_bytes()/(msg.len() as u16).to_le_bytes()/'
# Profile mesh-pq.
mutate P1-accept-mode-initiates-pq   profile $M 's/matches!(self, MeshE2eMode::PqPrefer | MeshE2eMode::PqRequired)/matches!(self, MeshE2eMode::PqAccept | MeshE2eMode::PqPrefer | MeshE2eMode::PqRequired)/'
mutate P2-required-answers-classic   profile $M 's/        !matches!(self, MeshE2eMode::PqRequired)/        true/'
mutate P3-classic-mode-peeks         profile $M 's/    pq.filter(|p| p.mode != MeshE2eMode::Classic)/    pq/'
mutate P4-planes-share-a-context     profile $M 's/    context(PLANE_TUNNEL, /    context(PLANE_CHANNEL, /'
mutate P5-pinned-clients-not-checked profile $M 's/                if peers.get(client_noise) != Some(&presented) {/                if false {/'
mutate P6-classic-payload-unchecked  profile $M 's/            if !(check.take()?)(classic) {/            if false {/'
mutate P7-gate-not-asked             profile $M 's/    if !gate.admit(&source) {/    if false {/'
mutate P8-prefer-falls-back-silently profile crates/client/src/e2e_mode.rs 's/        Some("pq-prefer") | Some("pq-required") => Ok(ClientE2e::CtE2e1),/        Some("pq-required") => Ok(ClientE2e::CtE2e1), Some("pq-prefer") => Ok(ClientE2e::Classic),/'
mutate P9-typo-means-classic         profile crates/client/src/e2e_mode.rs 's/        None | Some("classic") | Some("pq-accept") => Ok(ClientE2e::Classic),/        None | Some("classic") | Some("pq-accept") | Some("") => Ok(ClientE2e::Classic),/'

[ "$fail" = 0 ] && echo "mesh-mutations: all mutations caught"
exit "$fail"
