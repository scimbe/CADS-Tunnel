#!/usr/bin/env bash
# Test (AP-07): check-operator-values.sh is read-only, names every missing value for the profile of the .env,
# exits 1 if any is missing, and only the file counts unless --with-env.
#   bash scripts/check-operator-values.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

# Production-like: front door + Keycloak + bridge keys, none of the operator values set
cat > "$T/prod.env" <<'E'
PORTAL_PUBLIC_HOST=portal.example
DESEC_TOKEN=secret-token-value
KC_ADMIN_PASSWORD=secret-admin-value
CT_BRIDGE_HOLDER_KEY=aa
CT_BRIDGE_NOISE_KEY=bb
E
sha_before="$(cksum < "$T/prod.env")"
env -i PATH="$PATH" HOME="$T" bash "$HERE/check-operator-values.sh" "$T/prod.env" > "$T/out" 2>&1; rc=$?
check "missing values: exit 1" test $rc -eq 1
for n in CT_CP_DNS_EDGE_IP ACME_EMAIL KC_SMTP_HOST KC_SMTP_USER CT_CHANNEL_BROKER CADS_BACKUP_REPO CADS_RECOVERY_TO; do
  check "names $n" grep -q "FEHLT *$n" "$T/out"
done
check "the host that is set is reported ok" grep -q "^ok *PORTAL_PUBLIC_HOST" "$T/out"
check "no secret value is printed" bash -c '! grep -qE "secret-token-value|secret-admin-value" "$1"' _ "$T/out"
check "read-only: the file is unchanged" test "$sha_before" = "$(cksum < "$T/prod.env")"

env -i PATH="$PATH" HOME="$T" bash "$HERE/check-operator-values.sh" --skip-cert "$T/prod.env" > "$T/out" 2>&1
check "--skip-cert: ACME_EMAIL is not asked for" bash -c '! grep -q ACME_EMAIL "$1"' _ "$T/out"

# only the file counts by default; --with-env counts the shell
env -i PATH="$PATH" HOME="$T" CT_CP_DNS_EDGE_IP=192.0.2.1 bash "$HERE/check-operator-values.sh" "$T/prod.env" > "$T/out" 2>&1
check "a value only in the environment is still missing (cron does not see it)" grep -q "FEHLT *CT_CP_DNS_EDGE_IP" "$T/out"
env -i PATH="$PATH" HOME="$T" CT_CP_DNS_EDGE_IP=192.0.2.1 bash "$HERE/check-operator-values.sh" --with-env "$T/prod.env" > "$T/out" 2>&1
check "--with-env counts it" grep -q "^ok *CT_CP_DNS_EDGE_IP" "$T/out"

# base profile with everything set: exit 0, only the backup values asked
printf 'CADS_BACKUP_REPO=ssh://b.example/r.git\nCADS_RECOVERY_TO=ops@example.org\n' > "$T/base.env"
env -i PATH="$PATH" HOME="$T" bash "$HERE/check-operator-values.sh" "$T/base.env" > "$T/out" 2>&1; rc=$?
check "base profile, backup values set: exit 0" test $rc -eq 0
check "base profile: no front-door or Keycloak value asked for" bash -c '! grep -qE "PORTAL_PUBLIC_HOST|KC_SMTP|ACME_EMAIL|CT_CHANNEL_BROKER" "$1"' _ "$T/out"

env -i PATH="$PATH" HOME="$T" bash "$HERE/check-operator-values.sh" "$T/nope.env" > "$T/out" 2>&1; rc=$?
check "an unreadable file is an error (exit 2), not 'nothing missing'" test $rc -eq 2

if [ "$FAILS" -ne 0 ]; then echo "$FAILS test(s) failed"; exit 1; fi
echo "all tests green"
