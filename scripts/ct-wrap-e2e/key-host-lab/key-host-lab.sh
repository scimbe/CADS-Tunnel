#!/bin/bash
# Lab (ADR-0030): the key origin of a ct-wrap web application host, with real processes in one
# network namespace, all on loopback: ct-control-plane, ct-edge, two `ct-agent expose --web`
# entrances in front of an unchanged web application, one tunnel agent per site, and Chromium
# (drive.mjs). The browser reaches the sites through the edge's SNI listener; the application host
# and its key origin are two hostnames (app.t.localhost, app-keys.t.localhost) of one routing token.
# DNS is not part of it (no provider is configured: the control plane skips DNS, as it does in any
# installation without one; unit tests cover the DNS calls).
#
# Expects: $CT (dir with ct-control-plane, ct-edge), $AG (ct-agent), $DIST (the ct-wrap bundle),
# $APP (the web application), $LAB (scratch dir), $HERE (this directory). Prints PASS/FAIL per step.
set -u
L=$LAB/run; rm -rf $L; mkdir -p $L; cd $L
ADMIN=$(openssl rand -hex 32); SESS=lab-session-key-$$
CPURL=http://127.0.0.1:18090; EDGEADM=http://127.0.0.1:18091; EDGE=127.0.0.1:14433; BPORT=14443
PASS=0; FAIL=0
ok()   { echo "PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $*"; FAIL=$((FAIL+1)); }
check(){ local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done' EXIT
bg() { "$@" & PIDS="$PIDS $!"; LASTPID=$!; }
waitfor() { local t=$1; shift; for _ in $(seq 1 $((t*5))); do "$@" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
cookie() { python3 - "$SESS" "$1" "$2" <<'PY'
import hmac,hashlib,sys,time
key,sub,email=sys.argv[1].encode(),sys.argv[2],sys.argv[3]
payload=f"{sub.encode().hex()}:{int(time.time())+3600}:{email.encode().hex()}"
print(f"{payload}."+hmac.new(key,b"ct-portal-session-v1"+payload.encode(),hashlib.sha256).hexdigest())
PY
}
adm() { curl -s -H "x-ct-admin-token: $ADMIN" "$@"; }
dump() { adm $EDGEADM/admin/host-auth-dump; }
has_host() { dump | grep -q "\"$1\""; }
no_host() { ! has_host "$1"; }
tok_of() { dump | python3 -c "import sys,json;print(next(e['token'] for e in json.load(sys.stdin) if e['hostname']=='$1'))" 2>/dev/null; }
drive() { LAB_ORIGIN=https://$1.t.localhost:$BPORT LAB_PROFILE=$L/profile node $HERE/drive.mjs "${@:2}" 2>>$L/drive.err | tail -n1 | tee -a $L/drive.out; }
drive_ok() { drive "$@" | grep -q '"ok":true'; }
frames_have() { grep -q "https://$1-keys.t.localhost:$BPORT/" $L/drive.out; }

# --- certificates: one CA, one leaf naming both hostnames of both sites
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=lab-ca" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=lab" 2>/dev/null
printf 'subjectAltName=DNS:app.t.localhost,DNS:app-keys.t.localhost,DNS:old.t.localhost,DNS:old-keys.t.localhost\n' > san.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 2 -extfile san.ext 2>/dev/null

# --- processes
start_cp() {
  CT_CONTROL_PLANE_LISTEN=127.0.0.1:18090 CT_CONTROL_PLANE_DB=$L/cp.db CT_ADMIN_SUPER_EMAIL=lab@example.org \
  CT_CP_EDGE_ADMIN_URL=$EDGEADM CT_CP_EDGE_ADMIN_TOKEN=$ADMIN CT_PORTAL_SESSION_KEY=$SESS CT_PAYMENT_WEBHOOK_SECRET=lab-webhook \
  bg $CT/ct-control-plane >>$L/cp.log 2>&1; CP=$LASTPID
  waitfor 20 curl -s -o /dev/null $CPURL/portal
}
start_edge() {
  CT_EDGE_LISTEN=$EDGE CT_EDGE_POW_DIFFICULTY=0 CT_EDGE_CERT_OUT=$L/edge-cert.der CT_EDGE_CP_URL=$CPURL \
  CT_EDGE_ADMIN_TOKEN=$ADMIN CT_EDGE_ADMIN_LISTEN=127.0.0.1:18091 CT_EDGE_METRICS_LISTEN=127.0.0.1:19600 \
  CT_EDGE_BROWSER_LISTEN=127.0.0.1:$BPORT CT_EDGE_REQUIRE_HOST_AUTH=1 \
  bg $CT/ct-edge >>$L/edge.log 2>&1; EDGEPID=$LASTPID
  waitfor 20 test -s $L/edge-cert.der; waitfor 20 curl -sf -o /dev/null -H "x-ct-admin-token: $ADMIN" $EDGEADM/admin/host-auth-dump
}
stop_edge() { kill $EDGEPID 2>/dev/null; wait $EDGEPID 2>/dev/null; }
# site <name> <app port> <entrance port>: the unchanged application and a ct-wrap entrance in front of it
site() {
  local n=$1 ap=$2 ep=$3
  bg python3 $APP $ap >>$L/app-$n.log 2>&1
  mkdir -p $L/ent-$n
  CT_AGENT_STATE_DIR=$L/ent-$n $AG expose init web --web 127.0.0.1:$ap --web-listen 127.0.0.1:$ep --web-bundle $DIST \
    --web-origin https://$n.t.localhost:$BPORT --web-tls-cert $L/leaf.pem --web-tls-key $L/leaf.key >$L/ent-$n.init 2>&1
  CT_AGENT_STATE_DIR=$L/ent-$n bg $AG expose run web >>$L/ent-$n.log 2>&1
  waitfor 20 grep -q "browser entrance" $L/ent-$n.log
}
invite() { CT_AGENT_STATE_DIR=$L/ent-$1 $AG expose invite web --valid 10m --grant-valid 1h 2>/dev/null | tail -n1; }
# tunnel <name> <entrance port> <routing token>: the agent that carries the entrance to the edge
tunnel() {
  mkdir -p $L/tun-$1
  bg env CT_AGENT_EDGE=$EDGE CT_AGENT_EDGE_CERT=$L/edge-cert.der CT_AGENT_CAPABILITY_OUT=$L/cap-$1.bin CT_AGENT_MODE=browser \
    CT_AGENT_HOSTNAME=$1.t.localhost CT_AGENT_ORIGIN=127.0.0.1:$2 CT_AGENT_TOKEN=$3 CT_AGENT_STATE_DIR=$L/tun-$1 \
    $AG >>$L/tun-$1.log 2>&1
  eval "TUN_$1=$LASTPID"
}
provision() { adm -X POST -H 'content-type: application/json' -d "{\"subject\":\"$1\",\"name\":\"$2\",\"hostname\":\"$3\",\"wrap_web\":$4}" -w '\n%{http_code}' $CPURL/admin/provision-tunnel; }
json() { python3 -c "import sys,json;print(json.loads('\n'.join(sys.stdin.read().rstrip('\n').split('\n')[:-1]))$1)"; }
code() { tail -n1; }

echo "=== 0. stack: control plane, edge (SNI listener), two sites"
start_cp; start_edge
check "control plane up" curl -s -o /dev/null $CPURL/portal
site app 18080 19443; site old 18081 19444
check "entrance of app is up" grep -q "browser entrance" $L/ent-app.log

echo "=== 1. a claim creates both names, one token"
R=$(provision alice app app.t.localhost true); echo "$R" | code | grep -q 200 && ok "provision with wrap_web answers 200" || bad "provision: $R"
APPTOK=$(echo "$R" | json "['routing_token']"); APPID=$(echo "$R" | json "['id']" 2>/dev/null)
check "response names the key origin" test "$(echo "$R" | json "['key_host']")" = app-keys.t.localhost
check "edge authorized the application host" has_host app.t.localhost
check "edge authorized its key origin" has_host app-keys.t.localhost
check "both names carry the tunnel's one token" test "$(tok_of app.t.localhost)" = "$APPTOK" -a "$(tok_of app-keys.t.localhost)" = "$APPTOK"
tunnel app 19443 $APPTOK
sleep 4
echo "=== 2. a stranger cannot claim the partner name, in either direction"
R2=$(provision mallory x app-keys.t.localhost false); check "bob/mallory cannot provision app-keys (409)" test "$(echo "$R2" | code)" = 409
R3=$(provision mallory x app.t.localhost false);      check "nor app itself (409)" test "$(echo "$R3" | code)" = 409
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "x-ct-admin-token: $ADMIN" -H "x-ct-routing-token: $(openssl rand -hex 32)" $CPURL/registry/authorize-host/app-keys.t.localhost)
check "a stranger's token cannot authorize app-keys at the edge via the registry (409)" test "$C" = 409
check "the edge still has app-keys under the owner's token" test "$(tok_of app-keys.t.localhost)" = "$APPTOK"

echo "=== 3. the browser enrols and loads the application through the edge, key origin on its own host"
check "enrol with an invite code; the application's login page loads" drive_ok app enrol "$(invite app)"
check "the key origin was framed from app-keys.t.localhost through the edge" frames_have app
check "a second visit loads again from the stored member" drive_ok app load

echo "=== 4. edge restart: both names come back, the browser loads again"
stop_edge; start_edge
check "after the restart the edge has the application host" waitfor 20 has_host app.t.localhost
check "after the restart the edge has the key origin" waitfor 20 has_host app-keys.t.localhost
sleep 8
check "browser loads after the restart (K from its own host)" drive_ok app load

echo "=== 5. retrofit: a wrap host that was claimed before the key origin existed"
R=$(provision alice old old.t.localhost false); OLDTOK=$(echo "$R" | json "['routing_token']")
OLDID=$(python3 -c "import sqlite3;print(sqlite3.connect('$L/cp.db').execute(\"select id from subject_tunnels where hostname='old.t.localhost'\").fetchone()[0])")
tunnel old 19444 $OLDTOK; sleep 4
check "the legacy host has no key origin at the edge" no_host old-keys.t.localhost
check "so the browser cannot load the application: no key origin to enrol with" drive_ok old refused
C=$(adm -X POST -o $L/retro.out -w '%{http_code}' $CPURL/admin/tunnels/$OLDID/key-host); check "retrofit answers 200" test "$C" = 200
check "the key origin is at the edge under the same token" test "$(tok_of old-keys.t.localhost)" = "$OLDTOK"
C=$(adm -X POST -o /dev/null -w '%{http_code}' $CPURL/admin/tunnels/$OLDID/key-host); check "a repeat is idempotent (200)" test "$C" = 200
check "the browser now enrols and loads old" drive_ok old enrol "$(invite old)"
check "key origin of old served from its own host" frames_have old

echo "=== 6. transfer moves both names"
for who in alice bob; do curl -s -o /dev/null -H "cookie: ct_portal_session=$(cookie $who $who@example.org)" $CPURL/portal/tunnels; done
C=$(adm -X POST -H 'content-type: application/json' -d '{"from_subject":"alice","to_subject":"bob"}' -o $L/transfer.out -w '%{http_code}' $CPURL/admin/tunnels/$OLDID/transfer)
check "transfer alice -> bob answers 200" test "$C" = 200
check "the tunnel row, with its key origin, now belongs to bob" test "$(python3 -c "import sqlite3;print(sqlite3.connect('$L/cp.db').execute(\"select subject||' '||key_host from subject_tunnels where id='$OLDID'\").fetchone()[0])")" = "bob old-keys.t.localhost"
check "both names still routed under the one token" test "$(tok_of old.t.localhost)" = "$OLDTOK" -a "$(tok_of old-keys.t.localhost)" = "$OLDTOK"
C=$(adm -X POST -H 'content-type: application/json' -d '{"from_subject":"bob","to_subject":"alice"}' -o /dev/null -w '%{http_code}' $CPURL/admin/tunnels/$OLDID/transfer); check "and back" test "$C" = 200

echo "=== 7. revoke (delete by the owner) ends both names"
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "cookie: ct_portal_session=$(cookie alice alice@example.org)" -H "sec-fetch-site: same-origin" $CPURL/portal/tunnels/$OLDID/delete)
check "delete answers a redirect" test "$C" = 303
check "edge dropped the application host" no_host old.t.localhost
check "edge dropped the key origin" no_host old-keys.t.localhost
check "the browser can no longer load old" drive_ok old refused

echo "=== 8. disable and re-enable of the application host brings the pair back"
SU=$(cookie admin lab@example.org)
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "cookie: ct_portal_session=$SU" -H "sec-fetch-site: same-origin" $CPURL/admin-ui/hostnames/app.t.localhost/disable); check "disable answers 200" test "$C" = 200
check "edge dropped the application host" no_host app.t.localhost
check "edge dropped the key origin" no_host app-keys.t.localhost
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "cookie: ct_portal_session=$SU" -H "sec-fetch-site: same-origin" $CPURL/admin-ui/hostnames/app.t.localhost/enable); check "enable answers 200" test "$C" = 200
check "after enable the edge has the application host again" waitfor 20 has_host app.t.localhost
check "after enable the edge has the key origin again" waitfor 20 has_host app-keys.t.localhost
check "both under the tunnel's token" test "$(tok_of app.t.localhost)" = "$APPTOK" -a "$(tok_of app-keys.t.localhost)" = "$APPTOK"
# Disabling revoked the token at the edge, and the edge has no un-revoke: the agent is refused until the
# edge restarts (the revocation lives in its memory only). That is how A came back before this change.
stop_edge; start_edge
check "after an edge restart both names are authorized" waitfor 20 has_host app-keys.t.localhost
sleep 10
check "the browser loads again" drive_ok app load

echo "=== result: $PASS passed, $FAIL failed"; echo "--- host-auth-dump at the end:"; dump; echo
exit $FAIL
