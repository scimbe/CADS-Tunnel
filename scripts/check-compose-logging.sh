#!/usr/bin/env bash
# Guard: every service of docker/deploy/compose*.yml has a bounded json-file log
# in the EFFECTIVE (merged) compose config -- not just in the file that defines it.
#
# Why: Docker's default json-file driver has no size limit; on the single-host
# deployment the edge log alone grew ~95 MB in two weeks and no daemon.json is
# available there. Each compose file therefore carries an `x-logging` anchor and
# `logging: *default-logging` on every service (anchors do not cross files).
#
# What it does: copies the compose files next to a dummy `.env` (the front-door
# overlay reads `env_file: .env`), then runs `docker compose ... config` for the
# base stack, base + each overlay, and the full stack, and asserts that EVERY
# service in each result has driver json-file, max-size and max-file set.
# No container is started; needs only the docker CLI with the compose plugin.
#
#   scripts/check-compose-logging.sh            # exit 0 = all services bounded
#   COMPOSE="docker-compose" scripts/...        # override the compose command
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/docker/deploy"
compose=${COMPOSE:-"docker compose"}
want_size="20m"
want_files="5"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
work="$tmp/docker/deploy"
mkdir -p "$work"
cp "$src"/compose*.yml "$work"/

# Dummy values for every `${VAR:?...}` the files require. They are only
# interpolated into strings (nothing is started), except the two edge-pin
# addresses (valid IPv4 literals) and the *_CERT_DIR bind-mount sources (absolute paths).
: > "$work/.env"
for v in $(grep -ohE '\$\{[A-Z0-9_]+:\?' "$work"/compose*.yml | tr -d '${:?' | sort -u); do
  case "$v" in
    CT_EDGE_IPV4_DEFAULT) echo "$v=172.20.0.10" ;;
    CT_EDGE_IPV4_RELAY)   echo "$v=172.30.0.10" ;;
    *_CERT_DIR)           echo "$v=/nonexistent/$v" ;;   # absolute, or compose reads it as a named volume
    *)                    echo "$v=dummy-$v" ;;
  esac >> "$work/.env"
done

files=(selfhost frontdoor sso relay masque admin edge-pin)
for f in "${files[@]}"; do
  [ -f "$work/compose.$f.yml" ] || { echo "FAIL: expected compose.$f.yml is missing" >&2; exit 2; }
done
# Any compose file added later must be listed above, or it would escape the check.
for p in "$work"/compose*.yml; do
  b="${p##*/compose.}"; b="${b%.yml}"
  case " ${files[*]} " in *" $b "*) ;; *) echo "FAIL: $p is not covered by this script's list" >&2; exit 2 ;; esac
done

check() { # label, then -f args
  local label="$1"; shift
  local json
  json="$($compose --project-directory "$work" "$@" --env-file "$work/.env" config --format json)" \
    || { echo "FAIL [$label]: docker compose config failed" >&2; return 1; }
  printf '%s' "$json" | python3 -I -c '
import json, sys
label, size, files = sys.argv[1:4]
cfg = json.load(sys.stdin)
svcs = cfg.get("services", {})
bad = []
for name, s in sorted(svcs.items()):
    lg = s.get("logging") or {}
    o = lg.get("options") or {}
    if lg.get("driver") != "json-file" or o.get("max-size") != size or o.get("max-file") != files:
        bad.append((name, lg))
if not svcs:
    print("FAIL [%s]: no services in the effective config" % label); sys.exit(1)
if bad:
    for n, lg in bad:
        print("FAIL [%s]: service %s has logging=%r" % (label, n, lg)); 
    sys.exit(1)
print("ok   [%s]: %d services bounded (%s)" % (label, len(svcs), ", ".join(sorted(svcs))))
' "$label" "$want_size" "$want_files"
}

rc=0
base=(-f "$work/compose.selfhost.yml")
check "selfhost" "${base[@]}" || rc=1
for f in "${files[@]}"; do
  case "$f" in
    selfhost) continue ;;
    # edge-pin attaches the edge to relay_internal, which only compose.relay.yml defines.
    edge-pin) check "selfhost+relay+edge-pin" "${base[@]}" -f "$work/compose.relay.yml" -f "$work/compose.edge-pin.yml" || rc=1 ;;
    *)        check "selfhost+$f" "${base[@]}" -f "$work/compose.$f.yml" || rc=1 ;;
  esac
done
full=("${base[@]}")
for f in frontdoor sso relay masque admin edge-pin; do full+=(-f "$work/compose.$f.yml"); done
check "full stack" "${full[@]}" || rc=1
exit $rc
