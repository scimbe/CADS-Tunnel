#!/usr/bin/env bash
# Mutation check of the golden test for the classical wire (crates/common/tests/
# golden_classic_wire.rs): each mutation changes one wire property of the tunnel/mesh plane
# that existing channels rely on, and the golden test has to go red. A mutation that
# survives means the golden test does not pin that property.
#
#   scripts/ct-wrap-e2e/golden-mutations.sh
#
# Works on a detached worktree of HEAD in a temporary directory; the checkout it is started
# from is not touched. Exit 0 only if the unmutated test is green, every mutation applied and
# every mutation was caught.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'git -C "$root" worktree remove --force "$work/tree" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
git -C "$root" worktree add --detach "$work/tree" HEAD >/dev/null 2>&1
cd "$work/tree"
export CARGO_TARGET_DIR="${CT_GOLDEN_TARGET_DIR:-$work/target}"

golden() { cargo test -p ct-common --locked --test golden_classic_wire 2>&1; }

if ! out="$(golden)"; then
  echo "$out" | tail -n 30; echo "golden-mutations: the unmutated golden test is not green" >&2; exit 1
fi
echo "unmutated: $(echo "$out" | grep -E '^test result' | head -1)"

fail=0
mutate() { # name, file, sed expression
  local name="$1" file="$2" expr="$3" out failed
  git checkout -q -- crates/common/src
  sed -i "$expr" "$file"
  if git diff --quiet -- crates/common/src; then
    echo "$name: NOT APPLIED (the mutated line no longer exists; update this script)"; fail=1; return
  fi
  if out="$(golden)"; then
    echo "$name: SURVIVED -- the golden test does not pin this"; fail=1
  else
    failed="$(echo "$out" | grep -E '^test [A-Za-z0-9_:]+ \.\.\. FAILED' | sed 's/^test //; s/ \.\.\. FAILED//' | tr '\n' ' ')"
    if [ -z "$failed" ]; then
      echo "$out" | tail -n 20; echo "$name: did not build or run -- not a caught mutation"; fail=1
    else
      echo "$name: caught by ${failed}"
    fi
  fi
  git checkout -q -- crates/common/src
}

mutate M8-mux-cutover-tag    crates/common/src/noise.rs      's/^const PUMP_TAG_CUTOVER: u8 = 1;/const PUMP_TAG_CUTOVER: u8 = 3;/'
mutate M9-credential-domain  crates/common/src/credential.rs 's/Preimage::new(b"ct-cred:v1")/Preimage::new(b"ct-cred:v2")/'
mutate M10-mux-control-tag   crates/common/src/noise.rs      's/^const PUMP_TAG_CONTROL: u8 = 2;/const PUMP_TAG_CONTROL: u8 = 4;/'
mutate M11-mux-data-tag      crates/common/src/noise.rs      's/^const PUMP_TAG_DATA: u8 = 0;/const PUMP_TAG_DATA: u8 = 5;/'
mutate M12-credential-wire   crates/common/src/credential.rs 's/out.extend_from_slice(&c.expires_at.to_le_bytes());/out.extend_from_slice(\&c.expires_at.to_be_bytes());/'
mutate M13-capability-wire   crates/common/src/lib.rs        's/out.extend_from_slice(&(addr.len() as u32).to_le_bytes());/out.extend_from_slice(\&(addr.len() as u32).to_be_bytes());/'
mutate M14-client-handshake  crates/common/src/noise.rs      's/client_handshake(client_private, &cap.origin.0)/client_handshake(client_private, \&cap.token.0)/'

[ "$fail" = 0 ] && echo "golden-mutations: all mutations caught"
exit "$fail"
