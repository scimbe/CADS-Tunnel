#!/usr/bin/env bash
# Test for scripts/check-env-forwarding.py: the clean tree passes, and each way the lists can
# drift (a new variable in the code, `env_file: .env` back, a typo, a stale exemption) fails.
#   bash scripts/check-env-forwarding.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$(dirname "$HERE")"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }
fresh() { # fresh <name>: a private copy of everything the checker looks at
  local d="$T/$1"; mkdir -p "$d/scripts" "$d/docker"
  cp "$HERE/check-env-forwarding.py" "$d/scripts/"
  cp -R "$ROOT/docker/deploy" "$d/docker/"
  for c in edge common control-plane dns; do mkdir -p "$d/crates/$c"; cp -R "$ROOT/crates/$c/src" "$d/crates/$c/"; done
  echo "$d"
}
run() { python3 "$1/scripts/check-env-forwarding.py" >"$T/out" 2>&1; }
fails_with() { local d="$1" pat="$2"; ! run "$d" && grep -q -- "$pat" "$T/out"; }

D=$(fresh clean)
check "sauberer Baum besteht" run "$D"

D=$(fresh newvar)
printf '\npub fn newknob() -> Option<String> { std::env::var("CT_EDGE_NEWKNOB_TEST").ok() }\n' >> "$D/crates/edge/src/config.rs"
check "neue Variable im Edge-Code ohne Weiterleitung -> rot" fails_with "$D" "CT_EDGE_NEWKNOB_TEST"

D=$(fresh cpvar)
printf '\npub fn newknob() -> Option<String> { std::env::var("DESEC_NEW_SECRET").ok() }\n' >> "$D/crates/control-plane/src/main.rs"
check "neue Variable in der Control-Plane (auch ohne CT_-Praefix) -> rot" fails_with "$D" "DESEC_NEW_SECRET"

D=$(fresh testonly)
printf '\n#[cfg(test)]\nmod extra_tests {\n    const X: &str = "CT_EDGE_ONLY_IN_TESTS";\n    fn f() { let _ = "{"; }\n}\n' >> "$D/crates/edge/src/config.rs"
check "Literal nur in einem Testmodul -> kein Befund" run "$D"

D=$(fresh midtests)
printf '\n#[cfg(test)]\nmod mid_tests {\n    fn f() {}\n}\npub fn after() -> Option<String> { std::env::var("CT_EDGE_AFTER_TESTS").ok() }\n' >> "$D/crates/edge/src/config.rs"
check "Code NACH einem Testmodul wird weiter gelesen -> rot" fails_with "$D" "CT_EDGE_AFTER_TESTS"

D=$(fresh envfile)
python3 - "$D/docker/deploy/compose.frontdoor.yml" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("    environment:\n","    env_file:\n      - .env\n    environment:\n",1)
open(p,'w').write(s)
PY
check "env_file: .env am Edge -> rot" fails_with "$D" "env_file: .env"

D=$(fresh typo)
sed -i.bak 's/^      CT_EDGE_TRACE:$/      CT_EDGE_TRACEE:/' "$D/docker/deploy/compose.frontdoor.yml"
check "Tippfehler in der Weiterleitung -> rot (unbekannt und fehlend)" fails_with "$D" "CT_EDGE_TRACEE"

D=$(fresh stale)
echo "ct-edge CT_EDGE_GONE_FOREVER  stale exemption" >> "$D/docker/deploy/env-forwarding.allow"
check "veraltete Ausnahme -> rot" fails_with "$D" "CT_EDGE_GONE_FOREVER"

D=$(fresh unset)
check "Weiterleitung nur per Name (kein '\${X:-}' fuer die neuen Zeilen)" bash -c "! grep -E '^      CT_EDGE_TRACE: ' '$D/docker/deploy/compose.frontdoor.yml'"

echo; [ "$FAILS" -eq 0 ] && echo "alle Tests gruen" || { echo "$FAILS Test(s) fehlgeschlagen"; exit 1; }
