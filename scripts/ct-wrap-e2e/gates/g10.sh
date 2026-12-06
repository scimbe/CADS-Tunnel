#!/usr/bin/env bash
# G10 provider lock: one TLS provider (aws-lc-rs with X25519MLKEM768), nothing that slips in
# ring or a config built past the provider.
#  (1) Static, both repos, production code only (tests and #[cfg(test)] modules excluded by
#      path): the number of `with_single_cert`, `ring::default_provider` and of
#      `install_default()` calls whose result is dropped must not exceed the merge base with
#      origin/main; the ct-wrap code itself must have none.
#  (2) Runtime: the listener of a running `expose` negotiates X25519MLKEM768 with a client
#      that offers nothing else -- a group only the aws-lc-rs provider has in this build.
#  (3) The ct-wrap code has no reference to the libp2p path.
#  (4) The check runs in CI.
GATE=G10; . "$(dirname "$0")/lib.sh"
need_agent
N=10; SVC=$(port $N 0); LISTEN=$(port $N 1)

count() { # repo rev pattern -> occurrences in production sources
  (cd "$1" && git grep -n -E "$3" "$2" -- '*.rs' 2>/dev/null \
    | grep -v -E '(^|/)(tests?|examples|benches)/|/tests\.rs:|_tests?\.rs:|/soak\.rs:|/bin/' \
    | grep -v -E ':[0-9]+:\s*//' | wc -l) || true
}
for repo in "$REPO" "$CT_AGENT_REPO"; do
  name=$(basename "$repo")
  base=$(cd "$repo" && git merge-base HEAD origin/main)
  for pattern in 'with_single_cert\(' 'ring::default_provider' 'tls_provider::install_default\(\);|install_crypto_provider\(\);'; do
    was=$(count "$repo" "$base" "$pattern"); now=$(count "$repo" HEAD "$pattern")
    if [ "$now" -le "$was" ]; then ok "$name: /$pattern/ in production sources: $now (merge base $was)"; else
      bad "$name: /$pattern/ in production sources grew from $was to $now: $(cd "$repo" && git diff "$base" HEAD -- '*.rs' | grep -E "^\+.*($pattern)" | head -3 | tr '\n' ' ')"
    fi
  done
done
WRAP_SRC=$(cd "$CT_AGENT_REPO" && git grep -n -E 'with_single_cert\(|rustls::crypto::ring|ring::default_provider' HEAD -- native/src/wrap wasm/src/wrap | grep -v -E 'tests\.rs' || true)
check "ct-agent wrap sources build no TLS config past the provider" [ -z "$WRAP_SRC" ]
CTWRAP_SRC=$(cd "$REPO" && git grep -n -E 'with_single_cert\(|rustls::crypto::ring|ring::default_provider' HEAD -- crates/common/src/ctwrap crates/control-plane/src/wrap.rs || true)
check "CADS-Tunnel ctwrap sources build no TLS config past the provider" [ -z "$CTWRAP_SRC" ]
DROPPED=$(cd "$CT_AGENT_REPO" && git grep -n -E 'install_crypto_provider\(\);' HEAD -- native/src/wrap | grep -v tests || true)
if [ -n "$DROPPED" ]; then
  bad "ct-agent wrap drops the result of the provider installation (a second provider installed first would go unnoticed): $(echo "$DROPPED" | sed 's/^HEAD://' | tr '\n' ' ')"
else
  ok "ct-agent wrap evaluates the provider installation"
fi

stub svc "$OUT/svc" "$SVC"
channel_up g10 "$LISTEN" "legacy=127.0.0.1:$SVC"
check "runtime: expose completes a handshake with a client that offers only X25519MLKEM768 (aws-lc-rs)" quic_peer "127.0.0.1:$LISTEN" --kx hybrid
P2P=$(cd "$CT_AGENT_REPO" && git grep -n -i -E 'libp2p|crate::p2p|dcutr' HEAD -- native/src/wrap | grep -v -E '^\S+:[0-9]+:\s*//' || true)
check "ct-agent wrap has no code path into libp2p/DCUtR" [ -z "$P2P" ]
if grep -q -E 'gates/g10\.sh|ct-wrap-e2e/gates' "$REPO/.github/workflows/ci.yml" "$CT_AGENT_REPO/.github/workflows/ci.yml" 2>/dev/null; then
  ok "the provider lock runs in CI"
else
  bad "the provider lock is not wired into CI: neither repo's .github/workflows/ci.yml runs this check, so a new with_single_cert or ring provider would not break a build"
fi
finish
