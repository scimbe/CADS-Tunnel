#!/usr/bin/env bash
# G7 byte transparency: random streams through wrap/expose, SHA-256 in = SHA-256 out.
# Sizes 0 bytes to G7_BIG (default 1 GiB) in each direction, half-close by either side first,
# 64 streams at once, UDP datagram boundaries. Cases and their order: tools/bytes.py.
GATE=G7; . "$(dirname "$0")/lib.sh"
need_agent
N=7; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4); USVC=$(port $N 5); ULOCAL=$(port $N 6)
stub svc "$OUT/svc" "$SVC" "$USVC"
channel_up g7 "$LISTEN" "bytes=127.0.0.1:$SVC@$LOCAL" "dgram=udp:127.0.0.1:$USVC@$ULOCAL"
wrap_up g7
set +e
timeout "${G7_TIMEOUT:-1500}" python3 "$GATES_DIR/tools/bytes.py" --tcp "$LOCAL" --udp "$ULOCAL" --stub-dir "$OUT/svc" --big "${G7_BIG:-1073741824}" --parallel 64 ${G7_SEED:+--seed "$G7_SEED"} >"$OUT/bytes.log" 2>&1
rc=$?
set -e
while IFS= read -r line; do
  case $line in
    "ok   "*) ok "${line#ok   }" ;;
    "RED  "*) bad "${line#RED  }" ;;
    "note "*) note "${line#note }" ;;
    *) echo "     $line" ;;
  esac
done <"$OUT/bytes.log" | grep -v -E '^ok   (up|down|srv-fin) ' || true
grep -E '^(ok|RED)' "$OUT/bytes.log" | sed 's/^ok   /ok\t/; s/^RED  /red\t/' | sed "s/^/G7\t/" >>"$OUT/result.tsv"
[ "$rc" = 0 ] || { RED=1; RED_BY[G7]=1; [ "$rc" != 124 ] || echo "RED  the byte test did not finish within its time limit"; }
grep -E 'rekey|rebuilt|pq_e2e_established' "$OUT/wrap-g7.log" | tail -4 | sed 's/^/     /'
agent_u wrap status g7 | sed 's/^/     /'

# Across the key bound, on purpose (integration round 4). The cases above reach the key bound
# of a session (1 GiB) wherever their random sizes put it: the same commit was red with seed
# 1796550358 and green with seed 1796552772. Here the place is fixed: a new session carries
# 384 MiB, then one stream of 1 GiB. The session reaches its bound 640 MiB into that stream,
# which then has 384 MiB left -- more than the default rekey drain limit of 256 MiB (with
# CT_REKEY_DRAIN_MAX_BYTES=2147483648 the case is green: that isolates the cause).
# Byte transparency asks that the stream arrives whole.
BIG=${G7_BIG:-1073741824}
if [ "$BIG" -ge 1073741824 ]; then
  stop wrap-g7; sleep 1
  wrap_up g7
  set +e; timeout 900 python3 "$GATES_DIR/tools/bytes.py" --tcp "$LOCAL" --stub-dir "$OUT/svc" --only-big --pre $((384 << 20)) --big "$BIG" ${G7_SEED:+--seed "$G7_SEED"} >"$OUT/bound.log" 2>&1; rc=$?; set -e
  sed 's/^/     /' "$OUT/bound.log"
  check "a stream that is open when its session reaches the key bound and has 384 MiB left to carry arrives whole (384 MiB before it, then $BIG bytes up, then $BIG bytes down)" [ "$rc" = 0 ]
  grep -h -E 'rekey drain limit \(|resetting' "$OUT/wrap-g7.log" | tail -2 | sed 's/^/     /' || true
else
  note "across the key bound: not measured with G7_BIG=$BIG (needs a stream of 1 GiB)"
fi
finish
