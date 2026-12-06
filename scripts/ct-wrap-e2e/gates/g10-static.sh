#!/usr/bin/env bash
# G10 provider lock, the static part: runs on a checkout alone, with no binary and no second
# repository, so each repo's CI can run it on every pull request.
#
#   g10-static.sh [<repo>]        (default: the repository this script is in)
#
# <repo> is a checkout of scimbe/CADS-Tunnel or of scimbe/ct-agent. ct-agent's CI runs the
# copy of this script inside the CADS-Tunnel revision its Cargo.lock pins (one source, moved
# together with ct-common), on its own checkout.
#
# What must hold, in production sources (tests, examples, benches and comment lines are
# excluded by path and form):
#  (1) the number of `with_single_cert(`, of `ring::default_provider` and of provider
#      installations whose result is dropped does not exceed the merge base with origin/main:
#      nothing new builds a TLS config past the provider or installs ring;
#  (2) the ct-wrap sources have none of them at all;
#  (3) the ct-wrap sources evaluate the provider installation;
#  (4) the ct-wrap sources have no path into libp2p/DCUtR;
#  (5) every QUIC endpoint the ct-wrap sources of ct-agent build goes through
#      ct_common::tls_provider::quic_{server,client}_config_hybrid_required;
#  (6) the ct-wrap sources of ct-agent build no rustls server or client configuration of
#      their own in any form (builder, certificate resolver), and a TLS listener there (the
#      browser entrance) takes ct_common::tls_provider::tls_server_config_hybrid_required;
#  (7) this check is wired into the repository's own CI.
#
# Prints "ok ..." / "RED ..." lines and exits 1 if any is RED, 2 if it cannot judge.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "${1:-$HERE/../../..}" && pwd)
cd "$REPO"
git rev-parse --git-dir >/dev/null 2>&1 || { echo "g10-static: $REPO is not a git checkout" >&2; exit 2; }
RED=0
ok() { echo "ok   $*"; }
bad() { echo "RED  $*"; RED=1; }

if [ -f crates/common/src/tls_provider.rs ]; then
  NAME=CADS-Tunnel; WRAP_PATHS=(crates/common/src/ctwrap crates/control-plane/src/wrap.rs crates/edge/src/wrap_admission.rs)
elif [ -d native/src/wrap ]; then
  NAME=ct-agent; WRAP_PATHS=(native/src/wrap wasm/src/wrap)
else
  echo "g10-static: $REPO is neither CADS-Tunnel nor ct-agent" >&2; exit 2
fi

# The merge base needs history. A CI checkout is shallow and may not have origin/main.
if ! git rev-parse -q --verify origin/main >/dev/null 2>&1 || [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    git fetch -q --no-tags --unshallow origin 2>/dev/null || true
  fi
  git fetch -q --no-tags origin '+refs/heads/main:refs/remotes/origin/main' 2>/dev/null || true
fi
BASE=$(git merge-base HEAD origin/main 2>/dev/null) || { echo "g10-static: no merge base of HEAD and origin/main in $REPO" >&2; exit 2; }

# count <rev> <pattern>: occurrences in production sources. <rev> "WORK" is the work tree
# (what CI built), anything else a commit.
count() {
  local rev=$1 pattern=$2
  { if [ "$rev" = WORK ]; then git grep -n -E "$pattern" -- '*.rs'; else git grep -n -E "$pattern" "$rev" -- '*.rs' | sed "s/^$rev://"; fi; } 2>/dev/null \
    | grep -v -E '(^|/)(tests?|examples|benches)/|/tests\.rs:|_tests?\.rs:|/soak\.rs:|/bin/' \
    | grep -v -E '^[^:]+:[0-9]+:\s*//' | wc -l | tr -d ' ' || true
}
for pattern in 'with_single_cert\(' 'ring::default_provider' 'tls_provider::install_default\(\);|install_crypto_provider\(\);'; do
  was=$(count "$BASE" "$pattern"); now=$(count WORK "$pattern")
  if [ "$now" -le "$was" ]; then ok "$NAME: /$pattern/ in production sources: $now (merge base $was)"; else
    bad "$NAME: /$pattern/ in production sources grew from $was to $now: $(git diff "$BASE" -- '*.rs' | grep -E "^\+.*($pattern)" | head -3 | tr '\n' ' ')"
  fi
done

existing=(); for p in "${WRAP_PATHS[@]}"; do [ -e "$p" ] && existing+=("$p"); done
[ ${#existing[@]} -gt 0 ] || { echo "g10-static: no ct-wrap sources in $REPO" >&2; exit 2; }
wrap_grep() { git grep -n -i -E "$1" -- "${existing[@]}" 2>/dev/null | grep -v -E '/tests\.rs:|_tests?\.rs:' | grep -v -E '^[^:]+:[0-9]+:\s*//' || true; }
PAST=$(wrap_grep 'with_single_cert\(|rustls::crypto::ring|ring::default_provider')
if [ -z "$PAST" ]; then ok "$NAME: the ct-wrap sources build no TLS config past the provider"; else bad "$NAME: the ct-wrap sources build a TLS config past the provider: $(echo "$PAST" | tr '\n' ' ')"; fi
DROPPED=$(wrap_grep 'install_crypto_provider\(\);|tls_provider::install_default\(\);')
if [ -z "$DROPPED" ]; then ok "$NAME: the ct-wrap sources evaluate the provider installation"; else
  bad "$NAME: the ct-wrap sources drop the result of the provider installation (a second provider installed first would go unnoticed): $(echo "$DROPPED" | tr '\n' ' ')"
fi
P2P=$(wrap_grep 'libp2p|crate::p2p|dcutr')
if [ -z "$P2P" ]; then ok "$NAME: the ct-wrap sources have no code path into libp2p/DCUtR"; else bad "$NAME: the ct-wrap sources reach libp2p/DCUtR: $(echo "$P2P" | tr '\n' ' ')"; fi

if [ "$NAME" = ct-agent ]; then
  # A quinn endpoint of the profile is built from a config of the hybrid-only constructors
  # and from nothing else: any other quinn::{Server,Client}Config constructor in these
  # sources is a hop that could complete on a classical key exchange.
  OTHER=$(wrap_grep 'quinn::(ServerConfig|ClientConfig)::(new|with_crypto|with_single_cert|with_platform_verifier|with_root_certificates|try_with_platform_verifier)|build_channel_dialer\(')
  USES=$(wrap_grep 'quic_(server|client)_config_hybrid_required\(' | wc -l | tr -d ' ')
  if [ -z "$OTHER" ] && [ "$USES" -ge 2 ]; then ok "ct-agent: every QUIC endpoint of the ct-wrap sources is built by the hybrid-only constructors ($USES uses)"; else
    bad "ct-agent: a QUIC endpoint of the ct-wrap sources is built past the hybrid-only constructors (uses: $USES): $(echo "$OTHER" | tr '\n' ' ')"
  fi
fi

if [ "$NAME" = ct-agent ]; then
  # A TLS listener over TCP of the profile: the same rule as for QUIC. `with_single_cert` is
  # caught above; a builder with a certificate resolver or a config assembled field by field
  # would not be, so no builder at all.
  OWN=$(wrap_grep 'rustls::(ServerConfig|ClientConfig)::builder|(ServerConfig|ClientConfig)::builder_with_provider|with_cert_resolver\(')
  ACCEPTORS=$(wrap_grep 'TlsAcceptor::from\(' | wc -l | tr -d ' ')
  TLS_USES=$(wrap_grep 'tls_server_config_hybrid_required\(' | wc -l | tr -d ' ')
  if [ -z "$OWN" ] && { [ "$ACCEPTORS" = 0 ] || [ "$TLS_USES" -ge "$ACCEPTORS" ]; }; then
    ok "ct-agent: the ct-wrap sources build no rustls configuration of their own; every TLS listener takes the hybrid-only constructor ($ACCEPTORS listener(s), $TLS_USES use(s))"
  else
    bad "ct-agent: a TLS configuration of the ct-wrap sources is built past the hybrid-only constructor ($ACCEPTORS listener(s), $TLS_USES use(s)): $(echo "$OWN" | tr '\n' ' ')"
  fi
fi

if grep -q -E 'g10-static\.sh' .github/workflows/ci.yml 2>/dev/null; then ok "$NAME: the provider lock runs in CI (.github/workflows/ci.yml)"; else
  bad "$NAME: the provider lock is not wired into CI: .github/workflows/ci.yml does not run g10-static.sh, so a new with_single_cert or ring provider would not break a build"
fi
[ "$RED" = 0 ] && echo "RESULT G10-static $NAME GREEN" || echo "RESULT G10-static $NAME RED"
exit "$RED"
