#!/usr/bin/env bash
# G2 bit-identical interoperability: with fixed randomness native<->native, native<->wasm and
# wasm<->wasm give the same transcript and the same transport keys.
#  (a) ct-common: the pinned vectors of ct-e2e/1 and native <-> wasm32 under wasmtime
#  (b) ct-agent:  the browser SDK (wasm-bindgen, node) against the native reference provider
# Not covered here: the eight release targets (cross builds run in the release workflow).
GATE=G2; . "$(dirname "$0")/lib.sh"
cd "$REPO"
if timeout 1800 cargo test --locked -p ct-common --features ct-wrap --test ctwrap_handshake -- fixed_randomness the_pinned the_production_initiator the_reference_initiator >"$OUT/vectors.log" 2>&1; then
  ok "native: $(grep -cE '^test .* ok$' "$OUT/vectors.log") vector and reference-peer tests passed"
else
  bad "native vectors: $(grep -E 'FAILED|error' "$OUT/vectors.log" | head -3 | tr '\n' ' ')"
fi
if timeout 2400 bash scripts/ct-wrap-e2e/wasm-interop.sh >"$OUT/wasm-interop.log" 2>&1; then
  ok "native <-> wasm32 (wasmtime): $(tail -1 "$OUT/wasm-interop.log")"
else
  bad "scripts/ct-wrap-e2e/wasm-interop.sh failed: $(tail -3 "$OUT/wasm-interop.log" | tr '\n' ' ')"
fi
if cmp -s crates/common/tests/fixtures/ct_e2e1_vectors.txt "$CT_AGENT_REPO/wasm/tests/fixtures/ct_e2e1_vectors.txt"; then
  ok "ct-agent's browser SDK is tested against the same vector file as ct-common (byte-identical)"
else
  bad "ct-agent wasm/tests/fixtures/ct_e2e1_vectors.txt differs from crates/common/tests/fixtures/ct_e2e1_vectors.txt"
fi
if [ -n "${GATES_WEB_ENV:-}" ]; then . "$GATES_WEB_ENV"; fi
if command -v node >/dev/null && command -v wasm-bindgen >/dev/null; then
  if (cd "$CT_AGENT_REPO" && timeout 2400 wasm/tests/run.sh interop) >"$OUT/agent-interop.log" 2>&1; then
    ok "ct-agent wasm SDK <-> native provider (node): $(grep -E '^. (pass|tests) ' "$OUT/agent-interop.log" | tr '\n' ' ')"
  else
    bad "ct-agent wasm/tests/run.sh interop failed: $(grep -E 'not ok|✖|fail' "$OUT/agent-interop.log" | head -5 | tr '\n' ' ')"
  fi
else
  bad "node or wasm-bindgen missing: the browser SDK interop did not run (set GATES_WEB_ENV to a file that puts them on PATH)"
fi
finish
