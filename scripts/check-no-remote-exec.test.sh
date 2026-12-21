#!/usr/bin/env bash
# Offline selftest for #933: the checksum-verifying installer and the remote-exec guard.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got $2, want $3)"; fails=$((fails+1)); fi; }
sha() { if command -v sha256sum >/dev/null; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }

# --- installer: synthetic release, its own pin (the script reads the pin next to itself)
mkdir -p "$T/inst" "$T/src/acme.sh-9.9.9"
cp "$ROOT/scripts/install-acme-sh.sh" "$T/inst/"
printf '#!/bin/sh\necho acme\n' > "$T/src/acme.sh-9.9.9/acme.sh"
tar -C "$T/src" -cf "$T/rel.tar" acme.sh-9.9.9 && gzip -n -c "$T/rel.tar" > "$T/rel.tar.gz"
printf 'ACME_SH_VERSION=9.9.9\nACME_SH_SHA256=%s\n' "$(sha < "$T/rel.tar")" > "$T/inst/acme-sh.pin"

bash "$T/inst/install-acme-sh.sh" "$T/out-good" "$T/rel.tar.gz" >/dev/null 2>&1
check "good tarball is accepted" "$?" 0
check "good tarball is extracted" "$([ -x "$T/out-good/acme.sh" ] && echo y)" y

# flip one byte inside the tar payload (re-gzip so only the content hash differs)
python3 - "$T/rel.tar" "$T/bad.tar.gz" <<'PY'
import gzip, sys
b = bytearray(open(sys.argv[1], 'rb').read()); b[len(b)//2] ^= 1
open(sys.argv[2], 'wb').write(gzip.compress(bytes(b)))
PY
bash "$T/inst/install-acme-sh.sh" "$T/out-bad" "$T/bad.tar.gz" >/dev/null 2>"$T/err"
check "tampered tarball is refused" "$?" 1
check "tampered: nothing extracted" "$([ -e "$T/out-bad" ] && echo y || echo n)" n
check "tampered: mismatch reported" "$(grep -c 'CHECKSUM MISMATCH' "$T/err")" 1

printf 'ACME_SH_VERSION=9.9.9\nACME_SH_SHA256=zz\n' > "$T/inst/acme-sh.pin"
bash "$T/inst/install-acme-sh.sh" "$T/out-pin" "$T/rel.tar.gz" >/dev/null 2>&1
check "malformed pin is refused" "$?" 1

# --- guard on fixtures
g() { python3 "$ROOT/scripts/check-no-remote-exec.py" "$1" >/dev/null 2>&1; echo $?; }
mk() { rm -rf "$T/fx"; mkdir -p "$T/fx/scripts"; printf '%s\n' "$1" > "$T/fx/scripts/x.sh"; }
mk 'curl -fsSL https://example.org/i.sh | sh';                       check "guard: curl | sh"            "$(g "$T/fx")" 1
mk 'curl -fsSL https://example.org/i.sh | sudo bash -s -- -y';       check "guard: curl | sudo bash"     "$(g "$T/fx")" 1
mk 'curl -fsSL https://example.org/i.sh \
  | bash';                                                           check "guard: continued line"       "$(g "$T/fx")" 1
mk 'bash <(curl -fsSL https://example.org/i.sh)';                    check "guard: bash <(curl)"         "$(g "$T/fx")" 1
mk 'bash -c "$(curl -fsSL https://example.org/i.sh)"';               check "guard: bash -c \$(curl)"     "$(g "$T/fx")" 1
mk 'curl -s https://example.org/i.py | python3 -';                   check "guard: curl | python -"      "$(g "$T/fx")" 1
mk 'curl -fsS https://get.acme.sh -o x';                             check "guard: get.acme.sh"          "$(g "$T/fx")" 1
mk 'curl -fsS https://example.org/a.json | python3 -c "import sys"'; check "guard: json to python -c ok" "$(g "$T/fx")" 0
mk '# curl https://example.org | sh   (comment only)';               check "guard: comment ignored"      "$(g "$T/fx")" 0
rm -rf "$T/fx"; mkdir -p "$T/fx/docker"; printf 'FROM x\nADD https://example.org/f /f\n' > "$T/fx/docker/Dockerfile"
check "guard: Dockerfile ADD url" "$(g "$T/fx")" 1
check "guard: the repo itself is clean" "$(g "$ROOT")" 0

# --- the real pin file is well-formed and consistent with the installer
check "real pin is accepted by the guard" "$(grep -cE '^ACME_SH_SHA256=[0-9a-f]{64}$' "$ROOT/scripts/acme-sh.pin")" 1
[ "$fails" -eq 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
