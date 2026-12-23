#!/usr/bin/env bash
# Test: check-provider-neutral.py is green on the repository and RED when an operator value comes back as a
# default -- in a shell default, a compose default, a Rust constant -- and stays quiet about comments.
#   bash scripts/check-provider-neutral.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

check "the repository is clean" python3 "$HERE/check-provider-neutral.py" "$ROOT"

copy() { rm -rf "$T/r"; mkdir -p "$T/r"; for f in $(python3 - "$HERE" <<'PY'
import re, sys, pathlib
src = (pathlib.Path(sys.argv[1]) / "check-provider-neutral.py").read_text()
print(" ".join(re.findall(r'^    "([^"]+)",$', src.split("FILES = [")[1].split("]")[0], re.M)))
PY
); do mkdir -p "$T/r/$(dirname "$f")"; cp "$ROOT/$f" "$T/r/$f"; done; }
red() { # red <description> <file> <appended line>
  copy; printf '%s\n' "$3" >> "$T/r/$2"
  check "$1" bash -c '! python3 "$1" "$2" >/dev/null' _ "$HERE/check-provider-neutral.py" "$T/r"
}
red "a shell default naming the operator's domain" scripts/deploy-selfhost.sh 'PORTAL_PUBLIC_HOST="${PORTAL_PUBLIC_HOST:-bunsenbrenner.org}"'
red "a shell default naming the operator's mailbox" scripts/deploy-selfhost.sh 'ACME_EMAIL="${ACME_EMAIL:-scimbe@gmail.com}"'
red "a compose default naming the operator's IP" docker/deploy/compose.selfhost.yml '      CT_CP_DNS_EDGE_IP: "${CT_CP_DNS_EDGE_IP:-57.131.133.91}"'
copy; { echo 'const DEFAULT_CHANNEL_BROKER: &str = "bunsenbrenner.org:4435";'; cat "$T/r/crates/control-plane/src/main.rs"; } > "$T/m.rs"; cp "$T/m.rs" "$T/r/crates/control-plane/src/main.rs"
check "a Rust constant naming the operator's broker" bash -c '! python3 "$1" "$2" >/dev/null' _ "$HERE/check-provider-neutral.py" "$T/r"
red "a home directory default" scripts/backup-selfhost.sh 'SRC="${CADS_TUNNEL_SRC:-/home/becke/workspace/CADS-Tunnel}"'
red "the backup repository as a default" scripts/restore-selfhost.sh 'BACKUP_REPO="${CADS_BACKUP_REPO:-https://example.org/CADS-Tunnel-backups.git}"'

copy; printf '%s\n' '# e.g. bunsenbrenner.org is the original operator' '/// the "bunsenbrenner.org:4435" example' >> "$T/r/scripts/deploy-selfhost.sh"
check "comments naming the operator are not a default" python3 "$HERE/check-provider-neutral.py" "$T/r"
copy; rm "$T/r/scripts/lib-backup.sh"
check "a listed file that vanished is reported, not skipped" bash -c '! python3 "$1" "$2" >/dev/null' _ "$HERE/check-provider-neutral.py" "$T/r"

if [ "$FAILS" -ne 0 ]; then echo "$FAILS test(s) failed"; exit 1; fi
echo "all tests green"
