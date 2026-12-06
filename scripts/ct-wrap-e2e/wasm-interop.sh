#!/usr/bin/env bash
# Interoperability native <-> wasm32 of suite ct-e2e/1 (and, with --bench N, the measurement
# for ADR-0027). Builds the production ctwrap code for wasm32-unknown-unknown, runs it in
# wasmtime against the same code built natively and against the pinned vectors.
#
#   scripts/ct-wrap-e2e/wasm-interop.sh            # checks only
#   scripts/ct-wrap-e2e/wasm-interop.sh --bench 200
#
# Exit 0 only if every check holds. The harness is a workspace of its own
# (scripts/ct-wrap-e2e/wasm-interop/, with its own Cargo.lock): wasmtime never enters the
# product's dependency graph.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
harness="$root/scripts/ct-wrap-e2e/wasm-interop"
cd "$harness"
cargo build --release --locked -p ct-e2e1-wasm-guest --target wasm32-unknown-unknown
cargo build --release --locked -p ct-e2e1-wasm-interop
exec "$harness/target/release/ct-e2e1-wasm-interop" \
  "$harness/target/wasm32-unknown-unknown/release/ct_e2e1_wasm_guest.wasm" \
  "$root/crates/common/tests/fixtures/ct_e2e1_vectors.txt" "$@"
