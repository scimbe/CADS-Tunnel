#!/usr/bin/env bash
# Mutation check for the hardening against broken classic cryptography (order 30): the signed
# owner request (ct_common::ctwrap::request, control plane wrap.rs), the end date of a
# transition mode (ctwrap::mesh) and the operator's statement about the browser shell
# (ctwrap::shell). Each mutation breaks one property; the tests have to go red.
#
#   scripts/ct-wrap-e2e/haertung-mutations.sh
#
# Works on a detached worktree of HEAD in a temporary directory; the checkout it is started
# from is not touched. Exit 0 only if the unmutated tests are green, every mutation applied
# and every mutation was caught. CT_GOLDEN_TARGET_DIR names a target directory to reuse.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'git -C "$root" worktree remove --force "$work/tree" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
git -C "$root" worktree add --detach "$work/tree" HEAD >/dev/null 2>&1
cd "$work/tree"
export CARGO_TARGET_DIR="${CT_GOLDEN_TARGET_DIR:-$work/target}"
limit="${CT_MESH_MUTATION_TIMEOUT:-1500}"

common() { timeout "$limit" cargo test -p ct-common --locked --features ct-wrap --lib ctwrap:: 2>&1; }
plane() { timeout "$limit" cargo test -p ct-control-plane --locked --features ct-wrap --lib wrap:: 2>&1; }

for suite in common plane; do
  if ! out="$($suite)"; then
    echo "$out" | tail -n 30; echo "haertung-mutations: the unmutated $suite tests are not green" >&2; exit 1
  fi
  echo "unmutated $suite: $(echo "$out" | grep -E '^test result' | tr '\n' ' ' | cut -c1-200)"
done

fail=0
mutate() { # name suite file python-expression-on-s
  local name="$1" suite="$2" file="$3" edit="$4"
  cp "$file" "$work/saved"
  if ! python3 - "$file" "$edit" <<'PY'
import sys
p, edit = sys.argv[1], sys.argv[2]
s = open(p).read()
t = eval(edit)
if t == s:
    sys.exit(1)
open(p, "w").write(t)
PY
  then
    echo "FAIL  $name: the mutation did not apply (the code moved: adjust this script)"; fail=1; cp "$work/saved" "$file"; return
  fi
  if out="$($suite)"; then
    echo "FAIL  $name: survived, no test went red"; fail=1
  elif echo "$out" | grep -qE '^test result: FAILED|panicked at'; then
    echo "ok    $name: caught ($(echo "$out" | grep -cE '^test .* FAILED') tests red)"
  else
    echo "FAIL  $name: no test failure, the build broke or timed out"; echo "$out" | tail -n 5; fail=1
  fi
  cp "$work/saved" "$file"
}

R=crates/common/src/ctwrap/request.rs
W=crates/control-plane/src/wrap.rs
M=crates/common/src/ctwrap/mesh.rs
S=crates/common/src/ctwrap/shell.rs
mutate H1-signature-not-checked plane "$W" 's.replace("    auth.verify(key, purpose, method, target, body, now).map_err(|e| Box::new(auth_refusal(e)))?;\n", "    let _ = (key, purpose, method, target, body);\n")'
mutate H2-replay-accepted plane "$W" 's.replace("        Ok(false) => Err(Box::new(unauthorized(\"signed request: this request was already accepted once (replay)\"))),", "        Ok(false) => Ok(()),")'
mutate H3-any-age-accepted common "$R" 's.replace("        if self.timestamp.abs_diff(now) > MAX_SKEW_SECS {", "        if false {")'
mutate H4-key-not-compared common "$R" 's.replace("        if key.fingerprint() != self.key_fingerprint {", "        if false {")'
mutate H5-transition-never-ends common "$M" 's.replace("            Some(until) if now >= until => MeshE2eMode::PqRequired,", "            Some(until) if now >= until && false => MeshE2eMode::PqRequired,")'
mutate H6-statement-not-bound-to-the-channel common "$S" 's.replace("    out[..32].copy_from_slice(&channel.0);\n", "    let _ = channel;\n")'
mutate H7-statement-without-the-manifest common "$S" 's.replace("    out[32..].copy_from_slice(&Sha256::digest(manifest));\n", "    let _ = manifest;\n")'
mutate H8-descriptor-not-held-against-the-id common "$S" 's.replace("    descriptor.verify_against(channel).map_err(|_| ShellStatementError::Channel)?;\n", "")'

[ "$fail" = 0 ] && echo "haertung-mutations: all mutations caught"
exit "$fail"
