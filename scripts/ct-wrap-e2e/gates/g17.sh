#!/usr/bin/env bash
# G17 browser path: Playwright (Chromium) drives the unchanged reference web apps through the
# shell of ct-agent (wasm/tests/browser.mjs): login with cookies, POST, upload/download,
# redirects, SSE, restart of the service worker, a manipulated asset (no start in the
# browser), a wrong manifest signature (no start of the provider), the emergency stop
# (service worker deregistered), and a recording in the middle of the WebSocket stream
# (G3 on the browser path).
# The suite runs against the reference provider of the web strand (wasm/shell example
# reference_provider). The product's own provider side, `ct-agent expose --web`, is checked
# for existence here; without it the browser path does not reach a channel of the product.
GATE=G17; . "$(dirname "$0")/lib.sh"
need_agent
if [ -n "${GATES_WEB_ENV:-}" ]; then . "$GATES_WEB_ENV"; fi
if ! command -v node >/dev/null || ! command -v wasm-bindgen >/dev/null; then
  bad "node or wasm-bindgen missing: the browser suite did not run (set GATES_WEB_ENV to a file that puts them on PATH)"
  finish
fi
set +e; (cd "$CT_AGENT_REPO" && timeout 2400 wasm/tests/run.sh browser) >"$OUT/browser.log" 2>&1; rc=$?; set -e
grep -E '^\s*(✔|✖|ok|not ok) ' "$OUT/browser.log" | sed 's/^/     /' || true
PASS=$(sed -n 's/^. pass \([0-9]*\)$/\1/p' "$OUT/browser.log" | tail -1); FAIL=$(sed -n 's/^. fail \([0-9]*\)$/\1/p' "$OUT/browser.log" | tail -1)
check "Playwright suite against the reference provider: pass ${PASS:-?}, fail ${FAIL:-?}, exit $rc" [ "$rc" = 0 ]
covers() { # text regex
  local n; n=$(grep -E '^\s*✔ ' "$OUT/browser.log" | grep -c -i -E "$2" || true)
  check "$1 ($n passing tests)" [ "$n" -ge 1 ]
}
covers "login with cookies" 'cookie'
covers "POST, upload and download" 'upload|download'
covers "redirects" 'redirect'
covers "server-sent events" 'server-sent|SSE'
covers "restart of the service worker" 'worker is stopped'
covers "a manipulated asset prevents the start" 'changed .* starts nothing'
covers "emergency stop removes the service worker" 'kill switch'
covers "a wrong manifest signature prevents the start (provider with a pinned key: exit 65, no port bound)" 'wrong (manifest )?signature'
# The key-schedule oracle of G3 (1) needs both sides' ephemeral secrets; a browser exports
# none (as the native binaries, G3 (2)). On this path the recording is searched for what the
# user typed and what the application answered, with the application's leg as the control.
covers "G3 on the WebSocket path: a recording in the middle of the tunnel socket holds no plaintext of a login" 'recording in the middle'
if agent_p expose init --help 2>&1 | grep -q -- '--web'; then
  ok "ct-agent expose knows --web"
else
  bad "ct-agent expose has no --web: the browser path was exercised only against the reference provider, not against a channel offered by the product"
fi
finish
