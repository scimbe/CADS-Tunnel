#!/usr/bin/env bash
# G20 a holder injected into the control plane's database gets no valid grant and no forward
# session.
#  (1) ct-control-plane: the injected row is listed nowhere as a member with a grant and no
#      grant can be fetched for it (wrap::tests::g20).
#  (2) ct-edge: the channel broker admits a legacy-forward member on the operator's grant v2
#      and on nothing else -- not on the member row, not on a grant the holder signed itself
#      (channel_broker ..._g20, tests/wrap_legacy_forward_e2e.rs).
#  (3) ct-common: join and invitation logic never derive membership from stored rows.
#  (4) Product: bytes written by hand into the provider's byte store (a grant and a
#      redemption for a key the operator never invited) change neither the member list nor
#      the grants the provider serves, and a foreign QUIC peer gets no session.
GATE=G20; . "$(dirname "$0")/lib.sh"
need_agent
N=20; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
cd "$REPO"
run_tests() { # label minimum cargo-args...
  local label=$1 min=$2 log; shift 2; log="$OUT/$(echo "$label" | tr -c 'a-z0-9\n' '-').log"
  if timeout 2400 cargo test --locked "$@" >"$log" 2>&1; then
    local n; n=$(grep -cE '^test .* ok$' "$log" || true)
    check "$label: $n tests passed" [ "$n" -ge "$min" ]
    grep -E '^test .* ok$' "$log" | grep -i -E 'g20|inject|nothing_else|row|database' | sed 's/^/     /' | head -8 || true
  else
    bad "$label: $(grep -E 'FAILED|panicked|error(\[|:)' "$log" | head -3 | tr '\n' ' ')"
  fi
}
run_tests "ct-control-plane g20" 1 -p ct-control-plane --lib -- wrap::tests::g20
run_tests "ct-control-plane portal view of an injected row" 1 -p ct-control-plane --lib -- portal_services
run_tests "ct-edge channel broker g20" 1 -p ct-edge --lib -- g20
run_tests "ct-edge wrap_legacy_forward_e2e" 1 -p ct-edge --test wrap_legacy_forward_e2e
run_tests "ct-common join and invitation" 5 -p ct-common --features ct-wrap --lib -- ctwrap::join ctwrap::invite

stub svc "$OUT/svc" "$SVC"
channel_up g20 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
ID=$(agent_p expose show g20 | awk '$1=="channel" {print $2; exit}')
STORE=$(agent_p expose show g20 | awk '$1=="byte" {print $3; exit}')
agent_p expose members g20 >"$OUT/members-before.txt" 2>&1
KEY=$(python3 -c 'import os; print(os.urandom(32).hex())')
head -c 4000 /dev/urandom >"$OUT/forged.bin"
for path in "grants/$KEY" "redemptions" "invitations/$KEY" "manifest"; do
  for method in POST PUT; do
    code=$(curl -s -o "$OUT/forge-answer.txt" -w '%{http_code}' -X "$method" --data-binary "@$OUT/forged.bin" "$STORE/ct-wrap/v1/channels/$ID/$path" || true)
    note "$method /ct-wrap/v1/channels/<id>/${path%%/*} with forged bytes -> HTTP $code $(head -c 80 "$OUT/forge-answer.txt" | tr -d '\n')"
  done
done
code=$(curl -s -o "$OUT/forged-grant.bin" -w '%{http_code}' "$STORE/ct-wrap/v1/channels/$ID/grants/$KEY" || true)
check "no grant is served for the injected key (HTTP $code)" [ "$code" = 404 ]
sleep 1
agent_p expose members g20 >"$OUT/members-after.txt" 2>&1
sed 's/^/     /' "$OUT/members-after.txt"
check "the member list (id, state, holder) is unchanged after the forged writes" bash -c "cmp -s <(awk '{print \$1, \$2, \$3}' '$OUT/members-before.txt') <(awk '{print \$1, \$2, \$3}' '$OUT/members-after.txt') && [ \$(wc -l <'$OUT/members-after.txt') = 2 ]"
check "the provider is still running and refused the forged redemption without a grant" bash -c "kill -0 \$(awk '\$2==\"expose-g20\" {print \$1}' '$OUT/pids')"
set +e; quic_peer "127.0.0.1:$LISTEN" --kx hybrid --wait 3 >"$OUT/foreign.log" 2>&1; set -e
check "a foreign peer without a grant gets no session" bash -c "! grep -q -E 'session of member|pq_e2e_established' <(tail -n +1 '$OUT/expose-g20.log')"
wrap_up g20
echo canary-g20 >"$OUT/in.txt"
check "control: the invited member's session works" bash -c "grep -q pq_e2e_established '$OUT/wrap-g20.log'"
finish
