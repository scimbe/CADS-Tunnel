#!/usr/bin/env bash
# G1 KEM/signature correctness: ML-KEM-768 and ML-DSA-65 against the NIST ACVP vectors, and
# the cross test of libcrux against aws-lc-rs (both directions) and the RustCrypto crates.
GATE=G1; . "$(dirname "$0")/lib.sh"
cd "$REPO"
run() { # test-binary min-tests
  local log=$OUT/$1.log n
  if timeout 1800 cargo test --locked -p ct-common --features ct-wrap --test "$1" >"$log" 2>&1; then
    n=$(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$log" | tail -1)
    if [ "${n:-0}" -ge "$2" ]; then ok "$1: $n tests passed"; else bad "$1: only ${n:-0} tests ran, expected at least $2"; fi
  else
    bad "$1 failed: $(grep -E '^test .* FAILED' "$log" | tr '\n' ' ')"
  fi
}
run ctwrap_kat 8
run ctwrap_cross 4
grep -hE '^test .* ok$' "$OUT"/ctwrap_*.log | sed 's/^/     /'
note "vectors: $(ls crates/common/tests/vectors/acvp | tr '\n' ' ')"
finish
