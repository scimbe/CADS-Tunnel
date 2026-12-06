#!/usr/bin/env bash
# REGRESSION "existing services unchanged": the complete existing suites of both repositories
# and the golden test of the classical wire, on the checkouts as they are.
#  (1) CADS-Tunnel: cargo test --workspace --locked with -D warnings, twice (own target
#      directories, so the gates' builds are not invalidated): without a feature, which is
#      what docker/Dockerfile builds by default, and with --features ct-wrap. The first run
#      holds the existing suite in the configuration that is rolled out; the ct-wrap tests
#      exist only in the second. scripts/ct-wrap-e2e/feature-matrix.py keeps the two apart.
#  (2) Golden v1: crates/common/tests/golden_classic_wire.rs, and its mutation check
#      (scripts/ct-wrap-e2e/golden-mutations.sh, on a worktree of HEAD).
#  (3) Production dependency edges against origin/main (scripts/ct-wrap-e2e/dep-edges.py).
#  (4) ct-agent: cargo test --workspace --locked --no-fail-fast.
#  (5) REGRESSION_FORMAL=1: the Tamarin proofs (scripts/ct-wrap-e2e/formal.sh).
#  (6) The steps of the CI job `gate` that are no cargo test (secret guard, "no new rule
#      without an enforcer"), and the check runs GitHub recorded for the two HEAD commits: a
#      suite that is green on this node and red in CI is red (seen in integration round 2:
#      the rule guard, and a ct-agent test that depends on how `localhost` resolves).
GATE=REGRESSION; . "$(dirname "$0")/lib.sh"
totals() { awk '/^test result:/ {p+=$4; f+=$6; i+=$8} END {printf "%d passed, %d failed, %d ignored", p, f, i}' "$1"; }
cd "$REPO"
note "CADS-Tunnel $(git rev-parse --short HEAD) ($(git status --porcelain | wc -l) uncommitted paths), ct-agent $(git -C "$CT_AGENT_REPO" rev-parse --short HEAD) ($(git -C "$CT_AGENT_REPO" status --porcelain | wc -l) uncommitted paths)"
set +e; timeout 300 python3 scripts/ct-wrap-e2e/feature-matrix.py >"$OUT/feature-matrix.log" 2>&1; rc=$?; set -e
check "feature matrix: $(tail -1 "$OUT/feature-matrix.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]
set +e; RUSTFLAGS='-D warnings' CARGO_TARGET_DIR="$REPO/target/regression" timeout 7200 cargo test --workspace --locked --no-fail-fast >"$OUT/cads-tunnel.log" 2>&1; rc=$?; set -e
check "CADS-Tunnel workspace without a feature (the default image build), -D warnings: $(totals "$OUT/cads-tunnel.log"), exit $rc" [ "$rc" = 0 ]
grep -E '^test .* FAILED$|^error' "$OUT/cads-tunnel.log" | head -10 | sed 's/^/     /' || true
set +e; RUSTFLAGS='-D warnings' CARGO_TARGET_DIR="$REPO/target/regression-ct-wrap" timeout 7200 cargo test --workspace --locked --no-fail-fast --features ct-wrap >"$OUT/cads-tunnel-ct-wrap.log" 2>&1; rc=$?; set -e
check "CADS-Tunnel workspace with --features ct-wrap, -D warnings: $(totals "$OUT/cads-tunnel-ct-wrap.log"), exit $rc" [ "$rc" = 0 ]
grep -E '^test .* FAILED$|^error' "$OUT/cads-tunnel-ct-wrap.log" | head -10 | sed 's/^/     /' || true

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

for guard in "bash scripts/check-no-secrets.sh" "python3 scripts/policy-predicate-guard.py"; do
  name=$(basename "${guard##* }")
  set +e; timeout 600 $guard >"$OUT/$name.log" 2>&1; rc=$?; set -e
  check "CI step $name: $(grep -v '^$' "$OUT/$name.log" | tail -1 | cut -c1-120), exit $rc" [ "$rc" = 0 ]
  [ "$rc" = 0 ] || grep -E '^  [a-z_0-9]+  \(' "$OUT/$name.log" | head -8 | sed 's/^/     /' || true
done
ci_runs() { # repo-dir -> "<failed> <pending> <total>" of the check runs of its HEAD commit
  (cd "$1" && gh api "repos/{owner}/{repo}/commits/$(git rev-parse HEAD)/check-runs" --paginate \
     -q '.check_runs[] | [.name, .status, (.conclusion // "none")] | @tsv' 2>/dev/null) >"$OUT/ci-$(basename "$1").tsv" || return 1
  awk -F'\t' '$3=="failure" || $3=="timed_out" || $3=="cancelled" {f++} $2!="completed" {p++} {t++} END {print f+0, p+0, t+0}' "$OUT/ci-$(basename "$1").tsv"
}
for r in "$REPO" "$CT_AGENT_REPO"; do
  name=$(basename "$r")
  if ! command -v gh >/dev/null || ! R=$(ci_runs "$r"); then note "$name: CI check runs of HEAD not read (no gh, or no access)"; continue; fi
  read -r failed pending total <<<"$R"
  if [ "$total" = 0 ]; then note "$name: HEAD $(git -C "$r" rev-parse --short HEAD) has no CI check runs (not pushed?)"
  elif [ "$pending" != 0 ]; then note "$name: CI of HEAD $(git -C "$r" rev-parse --short HEAD) still running ($pending of $total check runs)"
  else check "$name: CI of HEAD $(git -C "$r" rev-parse --short HEAD): $failed of $total check runs failed ($(awk -F'\t' '$3=="failure" {print $1}' "$OUT/ci-$name.tsv" | sort -u | tr '\n' ' '))" [ "$failed" = 0 ]; fi
done

if [ "${REGRESSION_FORMAL:-0}" = 1 ]; then
  set +e; timeout 7200 bash scripts/ct-wrap-e2e/formal.sh >"$OUT/formal.log" 2>&1; rc=$?; set -e
  check "formal models: $(tail -1 "$OUT/formal.log" | cut -c1-160), exit $rc" [ "$rc" = 0 ]
else
  note "formal models not run (REGRESSION_FORMAL=1 runs scripts/ct-wrap-e2e/formal.sh)"
fi
finish
