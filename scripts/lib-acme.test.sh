#!/usr/bin/env bash
# Test: issue_cert (lib-acme.sh) -- ein vorhandenes Zertifikat der falschen Let's-Encrypt-
# Umgebung wird nicht wiederverwendet (#950). acme.sh und docker sind Shims, kein Netz.
#   bash scripts/lib-acme.test.sh
# LIB=<pfad> ueberschreibt die geprueffte Bibliothek (Nachweis, dass der Test auf dem
# alten Stand rot wird).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="${LIB:-$HERE/lib-acme.sh}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

mkdir -p "$T/home/.acme.sh" "$T/bin" "$T/scripts"
cp "$LIB" "$T/scripts/lib-acme.sh"
# docker-Shim: scheitert, damit issue_cert nie ein Image zieht (Fallback chmod 644).
printf '#!/bin/sh\nexit 1\n' > "$T/bin/docker"; chmod +x "$T/bin/docker"
# acme.sh-Shim: protokolliert die Argumente und legt bei --install-cert die Dateien an.
cat > "$T/home/.acme.sh/acme.sh" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$ACME_LOG"
full=""; key=""
while [ $# -gt 0 ]; do
  case "$1" in --fullchain-file) full="$2"; shift ;; --key-file) key="$2"; shift ;; esac
  shift
done
[ -z "$full" ] || { cp "$SRC_CERT" "$full"; : > "$key"; }
exit 0
SH
chmod +x "$T/home/.acme.sh/acme.sh"

# Zwei selbstsignierte Zertifikate, die sich nur im Aussteller unterscheiden.
mkcert() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=$2" -keyout "$T/$1.key" -out "$T/$1.pem" >/dev/null 2>&1; }
mkcert staging "(STAGING) Artificial Apricot R3"
mkcert prod "R11"

log() { :; }; ok() { :; }; warn() { :; }; die() { echo "die: $*" >&2; exit 1; }
export ACME_LOG="$T/acme.log" HOME="$T/home" DESEC_TOKEN=test PATH="$T/bin:$PATH"

# run_case NAME CERT(staging|prod|none) STAGING(0|1): fuehrt issue_cert in einer Subshell aus.
run_case() {
  local dir="$T/certs-$1"; rm -rf "$dir"; mkdir -p "$dir"; : > "$ACME_LOG"
  if [ "$2" != none ]; then cp "$T/$2.pem" "$dir/fullchain.pem"; cp "$T/$2.key" "$dir/privkey.pem"; fi
  # Frisch ausgestelltes Zertifikat (vom Shim kopiert) ist immer das der angeforderten Umgebung.
  ( set -euo pipefail; . "$T/scripts/lib-acme.sh"; STAGING="$3" SRC_CERT="$T/$([ "$3" = 1 ] && echo staging || echo prod).pem" \
    issue_cert host.example "$dir" true mail@example.org ) >/dev/null 2>&1
}
issued() { grep -q -- '--issue' "$ACME_LOG"; }

run_case a staging 0
check "Staging-Zertifikat vorhanden, Produktion angefordert: wird neu ausgestellt" issued
check "  ... mit --force (acme.sh kennt die alte CA)" grep -q -- '--force' "$ACME_LOG"
check "  ... gegen die Produktions-CA" grep -q -- '--server letsencrypt ' "$ACME_LOG"

run_case b prod 1
check "Produktions-Zertifikat vorhanden, Staging angefordert: wird neu ausgestellt" issued
check "  ... gegen die Staging-CA" grep -q -- '--server letsencrypt_test' "$ACME_LOG"

run_case c prod 0
check "Produktions-Zertifikat, Produktion angefordert: wird wiederverwendet" bash -c '! grep -q -- "--issue" "$1"' _ "$ACME_LOG"

run_case d staging 1
check "Staging-Zertifikat, Staging angefordert: wird wiederverwendet" bash -c '! grep -q -- "--issue" "$1"' _ "$ACME_LOG"

run_case e none 0
check "ohne Zertifikat: Erstausstellung ohne --force" bash -c 'grep -q -- "--issue" "$1" && ! grep -q -- "--force" "$1"' _ "$ACME_LOG"

[ "$FAILS" -eq 0 ] || { echo "$FAILS Pruefung(en) fehlgeschlagen"; exit 1; }
echo "alle Pruefungen gruen"
