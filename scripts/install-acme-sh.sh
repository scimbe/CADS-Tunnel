#!/usr/bin/env bash
# Fetch the acme.sh release pinned in scripts/acme-sh.pin, VERIFY its sha256, and only
# then extract it (#933). Fails closed: on any mismatch nothing is extracted or run.
# This script never executes the downloaded code and needs no secrets (it unsets
# DESEC_TOKEN defensively).
#
# Usage: install-acme-sh.sh DEST [TARBALL]
#   DEST     directory to extract the verified source tree into (must be empty/nonexistent)
#   TARBALL  optional local .tar.gz instead of downloading (offline builds, selftests);
#            it is verified against the same pin.
set -euo pipefail
unset DESEC_TOKEN DEDYN_TOKEN

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pin="$here/acme-sh.pin"  # no override: the pin sits next to the script
dest="${1:?usage: install-acme-sh.sh DEST [TARBALL]}"
local_tar="${2:-}"

fail() { echo "install-acme-sh: $*" >&2; exit 1; }
# Parse KEY=VALUE lines with a strict allow-list instead of sourcing the file.
pin_get() { sed -n "s/^$1=\([A-Za-z0-9._-]*\)\$/\1/p" "$pin" | head -n1; }
version="$(pin_get ACME_SH_VERSION)"
want="$(pin_get ACME_SH_SHA256)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "bad ACME_SH_VERSION in $pin"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || fail "bad ACME_SH_SHA256 in $pin"

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum | cut -d' ' -f1; }
else sha() { shasum -a 256 | cut -d' ' -f1; }; fi

if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then fail "$dest is not empty"; fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ -n "$local_tar" ]; then
  cp "$local_tar" "$work/src.tar.gz"
else
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 \
    "https://github.com/acmesh-official/acme.sh/archive/refs/tags/$version.tar.gz" \
    -o "$work/src.tar.gz" || fail "download of acme.sh $version failed"
fi
gzip -dc "$work/src.tar.gz" > "$work/src.tar" || fail "not a valid gzip archive"
got="$(sha < "$work/src.tar")"
if [ "$got" != "$want" ]; then
  fail "CHECKSUM MISMATCH for acme.sh $version: expected $want, got $got -- refusing to install"
fi
echo "install-acme-sh: acme.sh $version sha256 verified ($got)" >&2

mkdir -p "$dest"
# Extract the file we just hashed (not a second download).
tar -xf "$work/src.tar" -C "$dest" --strip-components=1
[ -f "$dest/acme.sh" ] || fail "archive has no acme.sh"
chmod +x "$dest/acme.sh"
