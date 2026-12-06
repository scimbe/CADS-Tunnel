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
finish
