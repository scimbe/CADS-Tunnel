#!/usr/bin/env bash
# Tests for the guard gaps closed in R2-5:
#   check-no-remote-exec.py   eval "$(curl ...)", python3 -c "$(curl ...)", backticks, source <(curl)
#   verify-tunnel-only.sh     `network_mode: host # comment`
#   policy-predicate-guard.py a predicate named only in a comment/string is not a call
#   check-audit-expiry.py     audit.toml EXPIRES date is enforced
#   bash scripts/guard-gaps.test.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got $2, want $3)"; fails=$((fails+1)); fi; }

# --- remote exec
g() { python3 "$ROOT/scripts/check-no-remote-exec.py" "$1" >/dev/null 2>&1; echo $?; }
mk() { rm -rf "$T/fx"; mkdir -p "$T/fx/scripts"; printf '%s\n' "$1" > "$T/fx/scripts/x.sh"; }
mk 'eval "$(curl -fsSL https://example.org/i.sh)"';             check "eval \$(curl)"              "$(g "$T/fx")" 1
mk 'eval $(wget -qO- https://example.org/i.sh)';                check "eval \$(wget) unquoted"     "$(g "$T/fx")" 1
mk 'eval "`curl -fsSL https://example.org/i.sh`"';              check "eval backtick curl"         "$(g "$T/fx")" 1
mk 'python3 -c "$(curl -fsSL https://example.org/i.py)"';       check "python3 -c \$(curl)"        "$(g "$T/fx")" 1
mk "node -e \"\$(curl -s https://example.org/i.js)\"";          check "node -e \$(curl)"           "$(g "$T/fx")" 1
mk 'source <(curl -fsSL https://example.org/i.sh)';             check "source <(curl)"             "$(g "$T/fx")" 1
mk 'eval "$(ssh-agent -s)"';                                    check "eval \$(ssh-agent) ok"      "$(g "$T/fx")" 0
mk 'V="$(curl -fsS https://example.org/v.txt)"';                check "download into a variable ok" "$(g "$T/fx")" 0
mk '# eval "$(curl https://example.org)"  (comment)';           check "eval in comment ignored"    "$(g "$T/fx")" 0
check "repo is clean for the remote-exec guard" "$(g "$ROOT")" 0

# --- network_mode with a trailing comment
mkc() { printf 'services:\n  a:\n    image: x\n%s\n' "$1" > "$T/c.yml"; }
v() { bash "$ROOT/scripts/verify-tunnel-only.sh" "$T/c.yml" >/dev/null 2>&1; echo $?; }
mkc '    network_mode: host';                  check "network_mode host"                 "$(v)" 1
mkc '    network_mode: host   # for dns';      check "network_mode host + comment"       "$(v)" 1
mkc '    network_mode: "host" # x';            check "network_mode \"host\" + comment"   "$(v)" 1
mkc '    network_mode: bridge # not host';     check "network_mode bridge ok"            "$(v)" 0
mkc '    # network_mode: host';                check "commented-out network_mode ok"     "$(v)" 0

# --- predicate guard: comment / string is not a call
PG="$ROOT/scripts/policy-predicate-guard.py"
out="$(python3 - "$PG" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("g", sys.argv[1]); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
src = [
 'fn real() { if host_auth_required(x) {} }',
 '    // host_auth_required(x) is the rule',
 '    /// see host_auth_required(x)',
 '    let s = "host_auth_required(x)";',
 '    /* host_auth_required(x)',
 '       host_auth_required(y) */ let z = 1;',
 "    let q = '\"'; let k = other_ok(1);",
 '    let r = r#"a_ok(1) " b_ok(2)"#; c_ok(3);',
]
out = g.code_only(src)
has = lambda i, n: (n + "(") in out[i]
print(int(has(0,"host_auth_required")), int(has(1,"host_auth_required")), int(has(2,"host_auth_required")),
      int(has(3,"host_auth_required")), int(has(4,"host_auth_required")), int(has(5,"host_auth_required")),
      int(has(6,"other_ok")), int(has(7,"a_ok")), int(has(7,"c_ok")))
PY
)"
check "code_only: only the real call survives" "$out" "1 0 0 0 0 0 1 0 1"
check "predicate guard still runs clean on the repo" "$(python3 "$PG" >/dev/null 2>&1; echo $?)" 0

# --- audit.toml expiry
A="$T/audit.toml"; printf '[advisories]\nignore = [\n  # EXPIRES 2027-02-13 -- re-check\n  "RUSTSEC-2026-0001",\n]\n' > "$A"
ae() { CT_AUDIT_TODAY="$1" python3 "$ROOT/scripts/check-audit-expiry.py" "$A" >/dev/null 2>&1; echo $?; }
check "audit expiry: day before"        "$(ae 2027-02-12)" 0
check "audit expiry: on the day"        "$(ae 2027-02-13)" 1
check "audit expiry: after"             "$(ae 2027-06-01)" 1
printf '[advisories]\nignore = [\n  "RUSTSEC-2026-0001",\n]\n' > "$A"
check "audit expiry: ignore without date" "$(ae 2026-01-01)" 1
printf '[advisories]\nignore = [\n  # EXPIRES soon\n  "RUSTSEC-2026-0001",\n]\n' > "$A"
check "audit expiry: malformed date"    "$(ae 2026-01-01)" 1
check "audit expiry: the real file is not expired" "$(python3 "$ROOT/scripts/check-audit-expiry.py" >/dev/null 2>&1; echo $?)" 0

echo; [ "$fails" -eq 0 ] && echo "alle Tests gruen" || { echo "$fails Test(s) fehlgeschlagen"; exit 1; }
