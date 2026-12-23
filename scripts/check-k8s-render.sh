#!/usr/bin/env bash
# Renders the kustomize trees offline (kubectl's built-in kustomize, no cluster) and checks the
# two wiring mistakes that a plain "does it build" misses:
#   * the edge NetworkPolicy must allow the POD ports (8443/8080), not the Service ports (443/80):
#     under default-deny the front door was unreachable;
#   * with the sso component the edge must reach Keycloak through the header-setting hop, never
#     the raw ct-keycloak:8080 (login cookies would lack `Secure`), and Keycloak must run with
#     KC_PROXY_HEADERS only while a NetworkPolicy lets nothing but the hop reach it.
#   bash scripts/check-k8s-render.sh        (needs kubectl; exits 0 with SKIP when it is missing)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$(dirname "$HERE")"
if ! command -v kubectl >/dev/null 2>&1; then echo "SKIP - kubectl fehlt: Render-Pruefung NICHT ausgefuehrt"; exit 0; fi
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
OUT="$(mktemp -d)"; OVL="$ROOT/docker/deploy/.k8s-render-check.$$"; trap 'rm -rf "$OUT" "$OVL"' EXIT

doc() { # doc <file> <Kind> <name>: the YAML document of one object
  awk -v kind="$2" -v name="$3" 'BEGIN{RS="\n---\n"} $0 ~ "(^|\n)kind: "kind"(\n|$)" && $0 ~ "(^|\n)  name: "name"(\n|$)" {print}' "$1"
}

check "base rendert" bash -c "kubectl kustomize '$ROOT/docker/deploy/k8s' > '$OUT/base.yaml' 2>'$OUT/base.err' || { cat '$OUT/base.err'; exit 1; }"
check "k8s-icc rendert" bash -c "kubectl kustomize '$ROOT/docker/deploy/k8s-icc' > '$OUT/icc.yaml' 2>'$OUT/icc.err' || { cat '$OUT/icc.err'; exit 1; }"

mkdir -p "$OVL"
cat > "$OVL/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../k8s
components:
  - ../k8s/components/sso
YAML
check "base + sso-Komponente rendert" bash -c "kubectl kustomize '$OVL' > '$OUT/sso.yaml' 2>'$OUT/sso.err' || { cat '$OUT/sso.err'; exit 1; }"

for f in base icc; do
  [ -s "$OUT/$f.yaml" ] || continue
  doc "$OUT/$f.yaml" NetworkPolicy ct-edge > "$OUT/$f.edgepol"
  [ -s "$OUT/$f.edgepol" ] || continue
  check "$f: Edge-NetworkPolicy erlaubt die Pod-Ports 8443 und 8080 nicht 443/80" bash -c "grep -q 'port: 8443' '$OUT/$f.edgepol' && ! grep -qE 'port: (443|80)\$' '$OUT/$f.edgepol'"
done

if [ -s "$OUT/sso.yaml" ]; then
  check "sso: die Edge erreicht Keycloak ueber den Hop" bash -c "grep -q 'CT_EDGE_AUTH_ADDR: ct-keycloak-hop:8080' '$OUT/sso.yaml'"
  check "sso: kein direkter Pfad Edge -> ct-keycloak:8080" bash -c "! grep -q 'CT_EDGE_AUTH_ADDR: ct-keycloak:8080' '$OUT/sso.yaml'"
  doc "$OUT/sso.yaml" NetworkPolicy ct-keycloak > "$OUT/kcpol"
  check "sso: nur der Hop erreicht Keycloak" bash -c "grep -q 'ct-keycloak-hop' '$OUT/kcpol' && ! grep -q 'name: ct-edge' '$OUT/kcpol'"
  check "sso: KC_PROXY_HEADERS ist gesetzt (Secure-Cookies)" grep -q 'KC_PROXY_HEADERS: xforwarded' "$OUT/sso.yaml"
fi

[ "$FAILS" -eq 0 ] && echo "alle Pruefungen gruen" || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
