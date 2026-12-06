#!/usr/bin/env bash
# REGRESSION "existing services unchanged": the complete existing suites of both repositories
# and the golden test of the classical wire, on the checkouts as they are.
#  (1) CADS-Tunnel: cargo test --workspace --locked with -D warnings (own target directory,
#      so the gates' builds are not invalidated).
#  (2) Golden v1: crates/common/tests/golden_classic_wire.rs, and its mutation check
#      (scripts/ct-wrap-e2e/golden-mutations.sh, on a worktree of HEAD).
#  (3) Production dependency edges against origin/main (scripts/ct-wrap-e2e/dep-edges.py).
#  (4) ct-agent: cargo test --workspace --locked --no-fail-fast.
#  (5) REGRESSION_FORMAL=1: the Tamarin proofs (scripts/ct-wrap-e2e/formal.sh).
GATE=REGRESSION; . "$(dirname "$0")/lib.sh"
totals() { awk '/^test result:/ {p+=$4; f+=$6; i+=$8} END {printf "%d passed, %d failed, %d ignored", p, f, i}' "$1"; }
cd "$REPO"
note "CADS-Tunnel $(git rev-parse --short HEAD) ($(git status --porcelain | wc -l) uncommitted paths), ct-agent $(git -C "$CT_AGENT_REPO" rev-parse --short HEAD) ($(git -C "$CT_AGENT_REPO" status --porcelain | wc -l) uncommitted paths)"
set +e; RUSTFLAGS='-D warnings' CARGO_TARGET_DIR="$REPO/target/regression" timeout 7200 cargo test --workspace --locked --no-fail-fast >"$OUT/cads-tunnel.log" 2>&1; rc=$?; set -e
check "CADS-Tunnel workspace, -D warnings: $(totals "$OUT/cads-tunnel.log"), exit $rc" [ "$rc" = 0 ]
grep -E '^test .* FAILED$|^error' "$OUT/cads-tunnel.log" | head -10 | sed 's/^/     /' || true

set +e; timeout 1800 cargo test --locked -p ct-common --test golden_classic_wire >"$OUT/golden.log" 2>&1; rc=$?; set -e
check "golden test of the classical wire: $(totals "$OUT/golden.log"), exit $rc" [ "$rc" = 0 ]
set +e; CT_GOLDEN_TARGET_DIR="$REPO/target/golden-mutations" timeout 3600 bash scripts/ct-wrap-e2e/golden-mutations.sh >"$OUT/golden-mutations.log" 2>&1; rc=$?; set -e
check "golden mutations: $(tail -1 "$OUT/golden-mutations.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]

BASE=$(mktemp -d); CLEANUP_HOOKS+=("git -C '$REPO' worktree remove --force '$BASE/tree' >/dev/null 2>&1; rm -rf '$BASE'")
if git worktree add --detach "$BASE/tree" "${REGRESSION_BASE:-origin/main}" >/dev/null 2>&1; then
  set +e; timeout 900 python3 scripts/ct-wrap-e2e/dep-edges.py "$BASE/tree" . >"$OUT/dep-edges.log" 2>&1; rc=$?; set -e
  check "production dependency edges against ${REGRESSION_BASE:-origin/main}: $(tail -1 "$OUT/dep-edges.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]
else
  bad "no worktree of ${REGRESSION_BASE:-origin/main} for the dependency comparison"
fi

set +e; (cd "$CT_AGENT_REPO" && timeout 7200 cargo test --workspace --locked --no-fail-fast) >"$OUT/ct-agent.log" 2>&1; rc=$?; set -e
check "ct-agent workspace: $(totals "$OUT/ct-agent.log"), exit $rc" [ "$rc" = 0 ]
grep -E '^test .* FAILED$|^error' "$OUT/ct-agent.log" | head -10 | sed 's/^/     /' || true

if [ "${REGRESSION_FORMAL:-0}" = 1 ]; then
  set +e; timeout 7200 bash scripts/ct-wrap-e2e/formal.sh >"$OUT/formal.log" 2>&1; rc=$?; set -e
  check "formal models: $(tail -1 "$OUT/formal.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]
else
  note "formal models not run (REGRESSION_FORMAL=1 runs scripts/ct-wrap-e2e/formal.sh)"
fi
finish
