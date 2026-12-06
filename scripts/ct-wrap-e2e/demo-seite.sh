#!/usr/bin/env bash
# The public ct-wrap demo page in a real browser: delivered over ct-wrap, with the channel
# panel green, red without ct-wrap, and red again after a revocation (demo-seite.mjs).
#
#   scripts/ct-wrap-e2e/demo-seite.sh <video.mp4>
#
# Everything runs on loopback: the control plane of this checkout (serves the page for the
# demo host), `ct-agent expose --web` of the agent under test in front of it, the invitation
# source (scripts/ct-wrap-demo/einladung.py) and Chromium. Screenshots of the panel and the
# facts of the run go to $DEMO_OUT. Exit 0 only if every check holds.
#
# Environment:
#   CT_AGENT_REPO   checkout of scimbe/ct-agent (default: ../ct-agent next to this repository)
#   CT_AGENT_BIN    the ct-agent under test (default: $CT_AGENT_REPO/target/release/ct-agent)
#   CT_CP_BIN       the control plane (default: target/release/ct-control-plane of this checkout)
#   DEMO_OUT        where screenshots and facts go (default: <repo>/target/ct-wrap-demo-seite)
#   DEMO_PORT_BASE  first of 3 loopback ports (default 23950)
#   GATES_WEB_ENV   file that puts node, cargo and wasm-bindgen on PATH
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
video=${1:?usage: demo-seite.sh <video.mp4>}
if [ -n "${GATES_WEB_ENV:-}" ]; then . "$GATES_WEB_ENV"; fi
for need in node python3 openssl; do
  command -v "$need" >/dev/null || { echo "demo-seite.sh: $need not found (GATES_WEB_ENV)" >&2; exit 2; }
done
CT_AGENT_REPO=${CT_AGENT_REPO:-$repo/../ct-agent}
CT_AGENT_BIN=${CT_AGENT_BIN:-$CT_AGENT_REPO/target/release/ct-agent}
CT_CP_BIN=${CT_CP_BIN:-$repo/target/release/ct-control-plane}
DEMO_OUT=${DEMO_OUT:-$repo/target/ct-wrap-demo-seite}
base=${DEMO_PORT_BASE:-23950}
[ -x "$CT_AGENT_BIN" ] || { echo "demo-seite.sh: no ct-agent at $CT_AGENT_BIN" >&2; exit 2; }
[ -x "$CT_CP_BIN" ] || (cd "$repo" && cargo build -q --locked --release -p ct-control-plane) >&2
tests=$CT_AGENT_REPO/wasm/tests
[ -d "$tests/node_modules/playwright-core" ] || (cd "$tests" && npm ci --no-audit --no-fund >/dev/null)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$DEMO_OUT" "$work/site"
"$CT_AGENT_REPO/wasm/web/build.sh" "$work/bundle" >"$work/web-build.log" 2>&1
# The page as it is deployed: the files of docs/landing/ct-wrap and the video next to them.
cp "$repo"/docs/landing/ct-wrap/* "$work/site/"
cp "$video" "$work/site/ct-wrap-demo-v2.mp4"

facts=$DEMO_OUT/demo-seite.facts.txt
set +e
DEMO_REPO=$repo DEMO_TESTS=$tests DEMO_AGENT=$CT_AGENT_BIN DEMO_BUNDLE=$work/bundle DEMO_CP=$CT_CP_BIN DEMO_SITE=$work/site \
  DEMO_WORK=$work/run DEMO_SHOTS=$DEMO_OUT DEMO_CP_PORT=$base DEMO_WEB_PORT=$((base + 1)) DEMO_INVITE_PORT=$((base + 2)) \
  timeout 600 node "$here/demo-seite.mjs" >"$facts" 2>"$DEMO_OUT/demo-seite.err"
rc=$?
set -e
cp "$work"/run/*.log "$DEMO_OUT/" 2>/dev/null || true
{
  echo "run $(date -u +%FT%TZ) on $(uname -sm), CADS-Tunnel $(git -C "$repo" rev-parse --short HEAD), ct-agent repo $(git -C "$CT_AGENT_REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  cat "$facts"
} >"$facts.tmp" && mv "$facts.tmp" "$facts"
cat "$facts"
left=$(pgrep -f "$work" || true)
[ -z "$left" ] || { echo "RED processes of the run left: $left"; rc=1; }
if [ "$rc" != 0 ] || grep -q '^RED ' "$facts"; then
  echo "demo-seite.sh: RED (status $rc; $DEMO_OUT/demo-seite.err)" >&2
  exit 1
fi
echo "demo-seite.sh: green; screenshots in $DEMO_OUT"
