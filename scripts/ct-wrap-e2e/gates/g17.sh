#!/usr/bin/env bash
# G17 browser path: Playwright (Chromium) drives the unchanged reference web apps through the
# shell of ct-agent (wasm/tests/browser.mjs): login with cookies, POST, upload/download,
# redirects, SSE, restart of the service worker, a manipulated asset (no start in the
# browser), a wrong manifest signature (no start of the provider), the emergency stop
# (service worker deregistered), and a recording in the middle of the WebSocket stream
# (G3 on the browser path).
# The suite runs twice: against the reference provider of the web strand (wasm/shell example
# reference_provider) and against the product, `ct-agent expose --web` of the binary under
# test (CT_AGENT_BIN), which the suite drives through its command line only. The gate is
# green only if every property holds on a channel offered by the product; the reference
# provider alone does not satisfy it. For the product, wasm/tests/agent.mjs adds what only it
# has: a bundle changed after init, revocation of a member with renewed grants, the TLS 1.3
# entrance with X25519MLKEM768 only, `expose web off`, and the one-command form.
GATE=G17; . "$(dirname "$0")/lib.sh"
need_agent
if [ -n "${GATES_WEB_ENV:-}" ]; then . "$GATES_WEB_ENV"; fi
if ! command -v node >/dev/null || ! command -v wasm-bindgen >/dev/null; then
  bad "node or wasm-bindgen missing: the browser suite did not run (set GATES_WEB_ENV to a file that puts them on PATH)"
  finish
fi
set +e
(cd "$CT_AGENT_REPO" && CT_WRAP_PROVIDERS="reference agent" CT_WRAP_AGENT="$CT_AGENT_BIN" timeout 3000 wasm/tests/run.sh browser) >"$OUT/browser.log" 2>&1; rc=$?
set -e
# One log per provider: run.sh prints "== provider: <name>" before each.
awk -v out="$OUT" '/^== provider: /{f=out"/browser-"$3".log"} f{print > f}' "$OUT/browser.log"
check "the suite as a whole (both providers): exit $rc" [ "$rc" = 0 ]
sum() { sed -n "s/^. $2 \([0-9]*\)\$/\1/p" "$1" | awk '{s+=$1} END{print s+0}'; }
covers() { # log text regex
  local n; n=$(grep -E '^\s*✔ ' "$1" | grep -c -i -E "$3" || true)
  check "$2 ($n passing tests)" [ "$n" -ge 1 ]
}
for provider in reference agent; do
  log=$OUT/browser-$provider.log
  case $provider in reference) who="reference provider";; agent) who="ct-agent expose --web";; esac
  if [ ! -s "$log" ]; then
    bad "$who: the suite did not run against it"
    continue
  fi
  echo "     -- $who"
  grep -E '^\s*(✔|✖) ' "$log" | sed 's/^/     /' || true
  PASS=$(sum "$log" pass); FAIL=$(sum "$log" fail)
  check "$who: Playwright suite: pass $PASS, fail $FAIL" [ "$PASS" -ge 1 -a "$FAIL" = 0 ]
  covers "$log" "$who: login with cookies" 'cookie'
  covers "$log" "$who: POST, upload and download" 'upload|download'
  covers "$log" "$who: redirects" 'redirect'
  covers "$log" "$who: server-sent events" 'server-sent|SSE'
  covers "$log" "$who: restart of the service worker" 'worker is stopped'
  covers "$log" "$who: a manipulated asset prevents the start" 'changed .* starts nothing'
  covers "$log" "$who: emergency stop removes the service worker" 'kill switch'
  covers "$log" "$who: a wrong manifest signature prevents the start (provider with a pinned key: exit 65, no port bound)" 'wrong (manifest )?signature'
  # The key-schedule oracle of G3 (1) needs both sides' ephemeral secrets; a browser exports
  # none (as the native binaries, G3 (2)). On this path the recording is searched for what the
  # user typed and what the application answered, with the application's leg as the control.
  covers "$log" "$who: G3 on the WebSocket path: a recording in the middle of the tunnel socket holds no plaintext of a login" 'recording in the middle'
done
if [ -s "$OUT/browser-agent.log" ]; then
  log=$OUT/browser-agent.log
  covers "$log" "ct-agent expose --web: a bundle changed after init is refused by \`expose run\`" 'changed after init'
  covers "$log" "ct-agent expose --web: revoking a member ends its session and refuses every renewed grant" 'renewed grant belongs to its member'
  covers "$log" "ct-agent expose --web: the entrance speaks TLS 1.3 with X25519MLKEM768 only" 'X25519MLKEM768 only'
  covers "$log" "ct-agent expose --web: \`expose web off\` ends running browser sessions" 'expose web off'
  covers "$log" "ct-agent expose --web: one command creates the channel and prints code and link" 'one command for the provider'
fi
finish
