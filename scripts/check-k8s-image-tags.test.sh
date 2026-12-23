#!/usr/bin/env bash
# Test for scripts/check-k8s-image-tags.py.   bash scripts/check-k8s-image-tags.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
mk() { mkdir -p "$T/$1"; printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nimages:\n  - name: ct-testbed\n    newName: ghcr.io/x/ct\n%s\n' "$2" > "$T/$1/kustomization.yaml"; }
guard() { python3 "$HERE/check-k8s-image-tags.py" "$T/$1" >/dev/null 2>&1; }
mk main    '    newTag: main';                                   check "newTag main -> rot"   bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$HERE/check-k8s-image-tags.py" "$T/main"
mk latest  '    newTag: "latest"';                              check "newTag latest -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$HERE/check-k8s-image-tags.py" "$T/latest"
mk branch  '    newTag: feature-x';                             check "Branch-Tag -> rot"    bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$HERE/check-k8s-image-tags.py" "$T/branch"
mk sha     '    newTag: sha-776c5a4';                           check "sha-Tag -> gruen"     guard sha
mk shasuf  '    newTag: sha-776c5a4-ctwrap';                    check "sha-Tag mit Variante -> gruen" guard shasuf
mk dig     '    digest: sha256:'"$(printf 'a%.0s' $(seq 64))";    check "digest -> gruen"      guard dig
mk baddig  '    digest: sha256:abc';                            check "kaputter digest -> rot" bash -c '! python3 "$0" "$1" >/dev/null 2>&1' "$HERE/check-k8s-image-tags.py" "$T/baddig"
mk tagdig  '    newTag: 1.2.3@sha256:'"$(printf 'b%.0s' $(seq 64))"; check "tag@digest -> gruen" guard tagdig
check "die echten Overlays im Repo sind gruen" python3 "$HERE/check-k8s-image-tags.py"
echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
