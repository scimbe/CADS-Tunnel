#!/usr/bin/env bash
# G22 a key change never ends a running connection (CTO decision 29, ADR-0027 section 7).
#
#   a) defaults: G22_BIG (default 4 GiB) in one stream in each direction over one session:
#      digests intact, at least 3 in-band key renewals on both sides, no second session, no
#      drain, no stream reset.
#   b) an interactive ssh session and one psql connection, each held over at least 3 key
#      renewals (key bound lowered to 10 s): every line and every row arrives, in order, the
#      database backend is the same from the first statement to the last.
#   c) a bad path: the session runs through a relay that loses, duplicates and reorders
#      datagrams (seeded); key bound 16 MiB: 128 MiB in each direction, digests intact, at
#      least 3 renewals, no reset.
#   d) a peer that cannot renew in-band (CT_REKEY_INBAND=off on the provider, then on the
#      member): keys are renewed by a new session, as before; a connection that outlives
#      the drain limit (30 s here) is reset in order (code rekey-drain, counted on both
#      sides), and the next connection works.
#   e) with G22_OLD_AGENT (a ct-agent binary from before in-band renewal): old member with
#      this provider, this member with an old provider, at the default bounds: sessions come
#      up, G22_OLD_BIG (default 1.5 GiB, past the key bound) arrives intact in each
#      direction, keys are renewed by a new session, no protocol error.
GATE=G22; . "$(dirname "$0")/lib.sh"; . "$GATES_DIR/legacy.sh"
need_agent
N=22
BIG=${G22_BIG:-4294967296}
# json <name> <path>: a value of the running entry <name> in `status --json` (0 if absent).
json() { python3 -c 'import json,sys
try:
    v = next((e.get("running") for e in json.load(sys.stdin) if e.get("name") == sys.argv[1]), None)
except ValueError:
    v = None
for k in sys.argv[2].split("."): v = v.get(k, 0) if isinstance(v, dict) else 0
print(v)' "$1" "$2"; }
ustat() { agent_u wrap status --json 2>/dev/null | json "$1" "$2"; }
pstat() { agent_p expose status --json 2>/dev/null | json "$1" "$2"; }
# renewed <name>: in-band renewals so far, the lower of the two sides' counts.
renewed() { local u p; u=$(ustat "$1" rekeys_inband); p=$(pstat "$1" rekeys_inband); echo $(( u < p ? u : p )); }
quiet_end() { # name: no reset, no forced end, no second session
  check "$1: no stream was reset and no session ended at a drain limit (member $(ustat "$1" rekey_drain.streams_reset)/$(ustat "$1" rekey_drain.forced_ends), provider $(pstat "$1" rekey_drain.streams_reset)/$(pstat "$1" rekey_drain.forced_ends))" \
    [ "$(ustat "$1" rekey_drain.streams_reset)$(ustat "$1" rekey_drain.forced_ends)$(pstat "$1" rekey_drain.streams_reset)$(pstat "$1" rekey_drain.forced_ends)" = 0000 ]
  check "$1: one session did all of it (member established $(ustat "$1" established), provider $(pstat "$1" established))" [ "$(ustat "$1" established)" = 1 -a "$(pstat "$1" established)" = 1 ]
}
ssh_to() { # port command
  ssh -p "$1" -i "$OUT/ssh/id" -o IdentitiesOnly=yes -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 -o HostKeyAlgorithms=ssh-ed25519 \
    -o HostKeyAlias=legacy-ssh -o UserKnownHostsFile="$OUT/ssh/known_hosts" -o StrictHostKeyChecking=accept-new \
    -o GlobalKnownHostsFile=/dev/null -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -F /dev/null legacy@127.0.0.1 "$2"
}

# ---- a) defaults, one big stream in each direction -----------------------------------
SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
stub svc "$OUT/svc" "$SVC"
channel_up g22a "$LISTEN" "bytes=127.0.0.1:$SVC@$LOCAL"
wrap_up g22a
grep -h 'key renewal:' "$OUT/wrap-g22a.log" "$OUT/expose-g22a.log" | sed 's/^/     /'
set +e; timeout "${G22_TIMEOUT:-2400}" python3 "$GATES_DIR/tools/bytes.py" --tcp "$LOCAL" --stub-dir "$OUT/svc" --big "$BIG" --only-big >"$OUT/big.log" 2>&1; rc=$?; set -e
sed 's/^/     /' "$OUT/big.log"
check "a) $BIG bytes up and $BIG bytes down in one stream each at the default key bound, digests intact" [ "$rc" = 0 ]
sleep 3
R=$(renewed g22a)
check "a) the session renewed its keys in-band at least 3 times meanwhile ($R on both sides)" [ "$R" -ge 3 ]
quiet_end g22a
grep -h 'renewed its keys in-band' "$OUT/wrap-g22a.log" | tail -2 | sed 's/^/     /'
agent_u wrap status g22a | tail -3 | sed 's/^/     /'
stop wrap-g22a; stop expose-g22a

# ---- b) ssh and psql over at least 3 renewals -----------------------------------------
PG=$(port $N 10); SSHD=$(port $N 11); LISTEN=$(port $N 32); PGLOC=$(port $N 20); SSHLOC=$(port $N 21)
legacy_start postgres "$PG"
legacy_start ssh "$SSHD"
export EXPOSE_ENV="CT_REKEY_MAX_SECS=10" WRAP_ENV="CT_REKEY_MAX_SECS=10"
channel_up g22b "$LISTEN" "pg=127.0.0.1:$PG@$PGLOC" "ssh=127.0.0.1:$SSHD@$SSHLOC"
wrap_up g22b
SECS=${G22_SESSION_SECS:-40}
R0=$(renewed g22b)
( ssh_to "$SSHLOC" "for i in \$(seq 1 $SECS); do echo tick-\$i; sleep 1; done; echo done-ssh" >"$OUT/ssh-session.txt" 2>"$OUT/ssh-session.err"; echo $? >"$OUT/ssh-session.rc" ) &
STEPS=$(( SECS / 8 ))
{ for i in $(seq 1 "$STEPS"); do echo "select 'row', $i, pg_backend_pid(), md5(string_agg(g::text, ',')) from generate_series(1, 50000) g; select pg_sleep(8);"; done; echo "select 'done-psql', pg_backend_pid();"; } >"$OUT/psql-session.sql"
set +e
docker run --rm -i --network host -e PGPASSWORD="$LEGACY_PW" -e PGSSLMODE=disable "$(legacy_image postgres)" \
  psql -h 127.0.0.1 -p "$PGLOC" -U postgres -At -v ON_ERROR_STOP=1 <"$OUT/psql-session.sql" >"$OUT/psql-session.txt" 2>"$OUT/psql-session.err"
PSQL_RC=$?
set -e
wait || true
R1=$(renewed g22b)
check "b) the key bound of 10 s renewed the keys in-band at least 3 times during the two sessions ($(( R1 - R0 )) renewals in about $SECS s)" [ "$(( R1 - R0 ))" -ge 3 ]
check "b) ssh: the session ran $SECS s to its own end, exit status 0" [ "$(cat "$OUT/ssh-session.rc" 2>/dev/null)" = 0 ]
check "b) ssh: all $SECS lines arrived, in order, then the last one" bash -c "diff -q <(for i in \$(seq 1 $SECS); do echo tick-\$i; done; echo done-ssh) '$OUT/ssh-session.txt' >/dev/null"
check "b) psql: the session ran to its own end, exit status 0" [ "$PSQL_RC" = 0 ]
check "b) psql: all $STEPS results and the last row arrived over one connection (one backend: $(grep -E '^(row|done-psql)' "$OUT/psql-session.txt" | awk -F'|' '{print ($1=="row") ? $3 : $2}' | sort -u | tr '\n' ' '))" \
  bash -c "[ \"\$(grep -c '^row|' '$OUT/psql-session.txt')\" = $STEPS ] && grep -q '^done-psql|' '$OUT/psql-session.txt' && [ \"\$(grep -E '^(row|done-psql)' '$OUT/psql-session.txt' | awk -F'|' '{print (\$1==\"row\") ? \$3 : \$2}' | sort -u | wc -l)\" = 1 ]"
quiet_end g22b
stop wrap-g22b; stop expose-g22b

# ---- c) loss, duplication and reordering under the session ---------------------------
SVC2=$(port $N 5); LISTEN=$(port $N 6); RELAY=$(port $N 8); LOCAL=$(port $N 9)
stub svc2 "$OUT/svc2" "$SVC2"
spawn relay python3 "$GATES_DIR/tools/udprelay.py" --listen "127.0.0.1:$RELAY" --to "127.0.0.1:$LISTEN" --pcap /dev/null \
  --loss "${G22_LOSS:-0.01}" --dup "${G22_DUP:-0.01}" --reorder "${G22_REORDER:-0.02}" --seed "${G22_SEED:-22}" --stats "$OUT/relay-stats.txt"
export EXPOSE_ENV="CT_REKEY_MAX_BYTES=16777216" WRAP_ENV="CT_REKEY_MAX_BYTES=16777216"
channel_up --via "$RELAY" g22c "$LISTEN" "bytes=127.0.0.1:$SVC2@$LOCAL"
wrap_up g22c
set +e; timeout "${G22_TIMEOUT:-2400}" python3 "$GATES_DIR/tools/bytes.py" --tcp "$LOCAL" --stub-dir "$OUT/svc2" --big "${G22_LOSSY_BIG:-134217728}" --only-big >"$OUT/lossy.log" 2>&1; rc=$?; set -e
sed 's/^/     /' "$OUT/lossy.log"
sleep 3
note "c) the relay under the session: $(cat "$OUT/relay-stats.txt" 2>/dev/null)"
stat_of() { tr ' ' '\n' <"$OUT/relay-stats.txt" 2>/dev/null | awk -v k="$1" 'p {print; exit} $0==k {p=1}'; }
check "c) the path was a bad one: datagrams were lost ($(stat_of lost)), duplicated ($(stat_of duplicated)) and reordered ($(stat_of reordered))" [ "$(stat_of lost || echo 0)" -ge 10 -a "$(stat_of duplicated || echo 0)" -ge 10 -a "$(stat_of reordered || echo 0)" -ge 10 ]
check "c) ${G22_LOSSY_BIG:-134217728} bytes up and down in one stream each over that path, digests intact" [ "$rc" = 0 ]
R=$(renewed g22c)
check "c) the session renewed its keys in-band at least 3 times meanwhile ($R on both sides, key bound 16 MiB)" [ "$R" -ge 3 ]
quiet_end g22c
stop wrap-g22c; stop expose-g22c; stop relay

# ---- d) a peer that cannot renew in-band ----------------------------------------------
drain_case() { # name listen-port local-port expose-env wrap-env who
  local name=$1 listen=$2 loc=$3 who=$6 t0 t1 rc
  export EXPOSE_ENV="CT_REKEY_MAX_SECS=10 CT_REKEY_DRAIN_MAX_SECS=30 $4" WRAP_ENV="CT_REKEY_MAX_SECS=10 CT_REKEY_DRAIN_MAX_SECS=30 $5"
  channel_up "$name" "$listen" "ssh=127.0.0.1:$SSHD@$loc"
  wrap_up "$name"
  t0=$(date +%s)
  set +e; ssh_to "$loc" 'for i in $(seq 1 120); do echo tick-$i; sleep 1; done; echo done-ssh' >"$OUT/$name-session.txt" 2>"$OUT/$name-session.err"; rc=$?; set -e
  t1=$(date +%s)
  note "d) $who without in-band renewal: the ssh session of 120 s ended after $(( t1 - t0 )) s with exit status $rc and $(grep -c '^tick-' "$OUT/$name-session.txt") lines"
  check "d) $who: the connection that outlived the drain limit was ended (key bound 10 s + drain limit 30 s; not before 35 s, not after 75 s)" [ "$rc" != 0 -a "$(( t1 - t0 ))" -ge 35 -a "$(( t1 - t0 ))" -le 75 ]
  check "d) $who: what arrived until then is complete and in order" bash -c "n=\$(grep -c '^tick-' '$OUT/$name-session.txt'); [ \"\$n\" -ge 30 ] && diff -q <(for i in \$(seq 1 \$n); do echo tick-\$i; done) '$OUT/$name-session.txt' >/dev/null"
  sleep 3
  check "d) $who: it was a reset in order: the log names the drain limit and the code, both sides count it (forced ends $(ustat "$name" rekey_drain.forced_ends)/$(pstat "$name" rekey_drain.forced_ends), streams reset $(ustat "$name" rekey_drain.streams_reset)/$(pstat "$name" rekey_drain.streams_reset))" \
    bash -c "grep -q -E 'reached its rekey drain limit .*resetting 1 stream\(s\) \(code rekey-drain\)' '$OUT/wrap-$name.log' '$OUT/expose-$name.log' && [ '$(ustat "$name" rekey_drain.forced_ends)' -ge 1 ] && [ '$(pstat "$name" rekey_drain.forced_ends)' -ge 1 ] && [ '$(ustat "$name" rekey_drain.streams_reset)' -ge 1 ] && [ '$(pstat "$name" rekey_drain.streams_reset)' -ge 1 ]"
  check "d) $who: no key was renewed in-band ($(ustat "$name" rekeys_inband)/$(pstat "$name" rekeys_inband)); the keys were renewed by new sessions (established $(ustat "$name" established))" [ "$(ustat "$name" rekeys_inband)$(pstat "$name" rekeys_inband)" = 00 -a "$(ustat "$name" established)" -ge 2 ]
  check "d) $who: the next connection works" bash -c "$(declare -f ssh_to); OUT='$OUT'; ssh_to $loc 'echo again' 2>/dev/null | grep -q -x again"
  grep -h -E 'key renewal:|rekey drain limit \(' "$OUT/wrap-$name.log" "$OUT/expose-$name.log" | cut -c1-230 | sed 's/^/     /'
  stop "wrap-$name"; stop "expose-$name"
}
drain_case g22d "$(port $N 12)" "$(port $N 22)" "CT_REKEY_INBAND=off" "" "provider"
drain_case g22e "$(port $N 14)" "$(port $N 24)" "" "CT_REKEY_INBAND=off" "member"

# ---- e) a real older ct-agent ------------------------------------------------------------
if [ -n "${G22_OLD_AGENT:-}" ] && [ -x "$G22_OLD_AGENT" ]; then
  NEW=$CT_AGENT_BIN
  note "e) older agent: $("$G22_OLD_AGENT" --version 2>/dev/null | head -1) ($(sha256sum "$G22_OLD_AGENT" | cut -c1-16)); it knows no in-band renewal: $(strings "$G22_OLD_AGENT" | grep -c 'renewed its keys in-band') mention(s) in the binary"
  old_case() { # name listen local svc expose-bin wrap-bin who
    local name=$1 listen=$2 loc=$3 svc=$4 who=$7 rc
    stub "svc-$name" "$OUT/svc-$name" "$svc"
    # Default bounds on both sides: the older agent does not know a lowered one, and a
    # provider with a lower bound than its member would take the member for one that does
    # not follow the policy.
    export EXPOSE_ENV="" WRAP_ENV=""
    CT_AGENT_BIN=$5 channel_up "$name" "$listen" "bytes=127.0.0.1:$svc@$loc"
    CT_AGENT_BIN=$6 wrap_up "$name"
    set +e; timeout 1200 python3 "$GATES_DIR/tools/bytes.py" --tcp "$loc" --stub-dir "$OUT/svc-$name" --big "${G22_OLD_BIG:-1610612736}" --only-big >"$OUT/$name.log" 2>&1; rc=$?; set -e
    sed 's/^/     /' "$OUT/$name.log"
    sleep 3
    check "e) $who: ${G22_OLD_BIG:-1610612736} bytes up and down in one stream each, digests intact" [ "$rc" = 0 ]
    check "e) $who: no protocol error on either side" bash -c "! grep -q -i -E 'protocol|unknown tag|did not agree' '$OUT/wrap-$name.log' '$OUT/expose-$name.log'"
    check "e) $who: keys were renewed by a new session (member established $(ustat "$name" established)), none in-band on the side that could ($(ustat "$name" rekeys_inband)/$(pstat "$name" rekeys_inband))" \
      [ "$(ustat "$name" established)" -ge 2 -a "$(ustat "$name" rekeys_inband)$(pstat "$name" rekeys_inband)" = 00 ]
    stop "wrap-$name"; stop "expose-$name"; stop "svc-$name"
  }
  old_case g22f "$(port $N 16)" "$(port $N 26)" "$(port $N 30)" "$NEW" "$G22_OLD_AGENT" "older member, this provider"
  old_case g22g "$(port $N 18)" "$(port $N 28)" "$(port $N 31)" "$G22_OLD_AGENT" "$NEW" "this member, older provider"
else
  note "e) skipped: no older ct-agent given (G22_OLD_AGENT)"
fi
finish
