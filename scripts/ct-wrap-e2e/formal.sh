#!/usr/bin/env bash
# Prove the ct-wrap models (formal/ct-wrap/*.spthy) with Tamarin and fail unless every lemma
# is verified.
#
#   scripts/ct-wrap-e2e/formal.sh            # tamarin-prover from PATH, else Docker
#   CT_FORMAL_TIMEOUT=1800 scripts/...       # seconds per model (default 1800)
#   CT_FORMAL_MODELS_DIR=/path scripts/...   # another copy of the models (self-test of this gate)
#
# Exit 0 only if each model was analysed completely, without any prover warning
# (wellformedness, unsupported Maude), and no lemma is falsified or left open.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
models_dir="${CT_FORMAL_MODELS_DIR:-$root/formal/ct-wrap}"
limit="${CT_FORMAL_TIMEOUT:-1800}"
image="ct-wrap-tamarin:1.10.0"

# model:expected number of lemmas. A lemma that is deleted or renamed away fails the run.
models=("handshake.spthy:9" "handshake_pq.spthy:9" "renewal_pq.spthy:10" "mesh_renewal_pq.spthy:11" "redeem.spthy:6" "hardening.spthy:7")

if command -v tamarin-prover >/dev/null 2>&1 && command -v maude >/dev/null 2>&1; then
  prove() { (cd "$models_dir" && timeout "$limit" tamarin-prover --prove --derivcheck-timeout=0 "$1" +RTS -N4 -RTS); }
else
  command -v docker >/dev/null 2>&1 || { echo "formal: neither tamarin-prover nor docker found" >&2; exit 2; }
  docker build -q -t "$image" -f "$models_dir/Dockerfile" "$models_dir" >/dev/null
  prove() {
    timeout "$((limit + 60))" docker run --rm --network none -v "$models_dir:/models:ro" "$image" \
      timeout "$limit" tamarin-prover --prove --derivcheck-timeout=0 "$1" +RTS -N4 -RTS
  }
fi

fail=0
for entry in "${models[@]}"; do
  model="${entry%%:*}"; expected="${entry##*:}"
  echo "== $model"
  out="$(mktemp)"
  if ! prove "$model" >"$out" 2>&1; then
    tail -n 40 "$out"; echo "formal: $model: prover failed or timed out" >&2; fail=1; rm -f "$out"; continue
  fi
  summary="$(sed -n '/^summary of summaries:/,$p' "$out")"
  echo "$summary" | grep -E '^\s+[A-Za-z_0-9]+ \((all-traces|exists-trace)\)' || true
  verified="$(echo "$summary" | grep -cE '\): verified \(' || true)"
  bad="$(echo "$summary" | grep -cE 'falsified|analysis incomplete' || true)"
  wellformed_warn="$(grep -c 'WARNING' "$out" || true)"
  if [ "$verified" != "$expected" ] || [ "$bad" != "0" ] || [ "$wellformed_warn" != "0" ]; then
    echo "formal: $model: verified=$verified expected=$expected falsified/incomplete=$bad warnings=$wellformed_warn" >&2
    grep -A12 'WARNING' "$out" | head -40 >&2 || true
    fail=1
  else
    echo "formal: $model: $verified/$expected lemmas verified"
  fi
  rm -f "$out"
done
exit "$fail"
