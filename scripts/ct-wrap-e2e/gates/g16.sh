#!/usr/bin/env bash
# G16 load and limits on this node, against thresholds fixed before the run:
#   - 200 parallel database connections (pgbench -c 200, select-only, 20 s) through
#     wrap/expose against the pinned postgres image: 200 clients, 0 failed transactions, no
#     aborted client, and at least G16_TPS_RATIO (default 0.25) of the direct throughput;
#   - 1 GiB in one stream in each direction in a fresh session: digest intact, at least
#     G16_MIBS (default 20) MiB/s.
#   - one RDP session through wrap/expose against the pinned xrdp image (FreeRDP on a
#     virtual display): the session is held for G16_RDP_SECS (default 30) seconds, the client
#     is still connected at the end, the picture of the session shows a desktop (at least
#     G16_RDP_COLORS, default 256, distinct colours at 1024x768; an empty screen has one), and
#     the server runs the user's desktop session. Control: the same session directly.
GATE=G16; . "$(dirname "$0")/lib.sh"; . "$GATES_DIR/legacy.sh"
need_agent
N=16; LISTEN=$(port $N 1); PG=$(port $N 10); PGLOC=$(port $N 20); SVC=$(port $N 0); LOCAL=$(port $N 4); RDP=$(port $N 11); RDPLOC=$(port $N 21)
RATIO=${G16_TPS_RATIO:-0.25}; MIBS=${G16_MIBS:-20}; RDP_SECS=${G16_RDP_SECS:-30}; RDP_COLORS=${G16_RDP_COLORS:-256}
legacy_start postgres "$PG"
legacy_start rdp "$RDP"
stub svc "$OUT/svc" "$SVC"
pgbench() { docker run --rm --network host -e PGPASSWORD="$LEGACY_PW" -e PGSSLMODE=disable "$(legacy_image postgres)" pgbench -h 127.0.0.1 -U postgres "$@" postgres; }
pgbench -p "$PG" -i -s 2 -q >"$OUT/pgbench-init.log" 2>&1
channel_up g16 "$LISTEN" "pg=127.0.0.1:$PG@$PGLOC" "bytes=127.0.0.1:$SVC@$LOCAL" "rdp=127.0.0.1:$RDP@$RDPLOC"
wrap_up g16
pgbench -p "$PG" -c 200 -j 8 -T 20 -S >"$OUT/pgbench-direct.log" 2>&1 || true
( sleep 10; docker run --rm --network host -e PGPASSWORD="$LEGACY_PW" -e PGSSLMODE=disable "$(legacy_image postgres)" psql -h 127.0.0.1 -p "$PG" -U postgres -Atc "select count(*) from pg_stat_activity where application_name = 'pgbench'" >"$OUT/active.txt" 2>&1 ) &
pgbench -p "$PGLOC" -c 200 -j 8 -T 20 -S >"$OUT/pgbench-wrapped.log" 2>&1 || true
wait || true
val() { sed -n "s/^$2: *\([0-9.]*\).*/\1/p" "$OUT/pgbench-$1.log" | head -1; }
tps() { sed -n 's/^tps = \([0-9.]*\).*/\1/p' "$OUT/pgbench-$1.log" | head -1; }
note "direct:  clients $(val direct 'number of clients'), transactions $(val direct 'number of transactions actually processed'), failed $(val direct 'number of failed transactions'), tps $(tps direct)"
note "wrapped: clients $(val wrapped 'number of clients'), transactions $(val wrapped 'number of transactions actually processed'), failed $(val wrapped 'number of failed transactions'), tps $(tps wrapped)"
check "200 clients ran through the channel" [ "$(val wrapped 'number of clients')" = 200 ]
check "the server saw 200 pgbench connections at once during the wrapped run ($(cat "$OUT/active.txt" 2>/dev/null))" [ "$(cat "$OUT/active.txt" 2>/dev/null)" = 200 ]
check "0 failed transactions and no aborted client through the channel" bash -c "[ '$(val wrapped 'number of failed transactions')' = 0 ] && ! grep -q -i -E 'aborted|connection to server .* failed|could not' '$OUT/pgbench-wrapped.log'"
check "throughput through the channel is at least $RATIO of the direct one ($(tps wrapped) / $(tps direct) tps)" python3 -c "import sys; sys.exit(0 if float('$(tps wrapped)' or 0) >= $RATIO * float('$(tps direct)' or 1e99) else 1)"
agent_u wrap status g16 | tail -1 | sed 's/^/     /'

# One RDP session: directly (control), then through the channel.
field() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
bytes_in() { agent_u wrap status g16 | sed -n 's/.*bytes in \([0-9]*\) out.*/\1/p' | tail -1; }
streams() { agent_u wrap status g16 | sed -n 's/.*streams \([0-9]*\),.*/\1/p' | tail -1; }
D=$(rdp_session "$RDP" direct 15 2>"$OUT/rdp-direct.err" || true)
note "RDP directly (control, 15 s): ${D:-no result}"
B0=$(bytes_in); S0=$(streams)
W=$(rdp_session "$RDPLOC" wrapped "$RDP_SECS" 2>"$OUT/rdp-wrapped.err" || true)
B1=$(bytes_in); S1=$(streams)
note "RDP through the channel ($RDP_SECS s): ${W:-no result}; meanwhile the channel opened $(( ${S1:-0} - ${S0:-0} )) stream(s) and carried $(( ${B1:-0} - ${B0:-0} )) bytes towards the client"
check "control: the RDP session works directly (connected, held, a desktop)" [ "$(field "$D" connected)" = 1 -a "$(field "$D" held)" = 1 -a "$(field "$D" colors || echo 0)" -ge "$RDP_COLORS" ]
check "RDP through the channel: the connection sequence completed" [ "$(field "$W" connected)" = 1 ]
check "RDP through the channel: the client was still connected after $RDP_SECS s" [ "$(field "$W" held)" = 1 ]
check "RDP through the channel: the session shows a desktop ($(field "$W" colors) distinct colours at $(field "$W" size), at least $RDP_COLORS; rdp-wrapped.png)" [ "$(field "$W" colors || echo 0)" -ge "$RDP_COLORS" -a "$(field "$W" size)" = 1024x768 ]
# xrdp compresses: the picture of this desktop is about 25 kB as a PNG and as RDP bitmap
# updates alike (measured 27481 bytes), so the floor is 16 kB, not megabytes.
check "RDP through the channel: the session was a stream of the channel and its picture data came through it (at least 1 stream and 16384 bytes towards the client)" [ "$(( ${S1:-0} - ${S0:-0} ))" -ge 1 -a "$(( ${B1:-0} - ${B0:-0} ))" -ge 16384 ]
check "the xrdp server runs the user's desktop session ($(rdp_desktops) xfce4-session)" [ "$(rdp_desktops)" -ge 1 ]
check "xrdp: image is the pinned digest" bash -c "docker image inspect --format '{{index .RepoDigests 0}}' \$(docker inspect --format '{{.Image}}' $(legacy_name rdp)) | grep -q '$(legacy_image rdp | cut -d@ -f2)'"

# 1 GiB in a fresh session of its own.
stop wrap-g16; sleep 1
wrap_up g16
T0=$(date +%s.%N)
set +e; timeout 900 python3 "$GATES_DIR/tools/bytes.py" --tcp "$LOCAL" --stub-dir "$OUT/svc" --big 1073741824 --only-big >"$OUT/big.log" 2>&1; rc=$?; set -e
T1=$(date +%s.%N)
sed 's/^/     /' "$OUT/big.log"
check "1 GiB up and 1 GiB down in one stream each, digests intact" [ "$rc" = 0 ]
RATE=$(python3 -c "print(f'{2*1024/($T1-$T0):.0f}')")
check "transfer rate at least $MIBS MiB/s (measured $RATE MiB/s over both directions, including digest computation)" [ "$RATE" -ge "$MIBS" ]
agent_u wrap status g16 | tail -1 | sed 's/^/     /'
grep -h -E 'ended \(rekey\)' "$OUT/expose-g16.log" | tail -2 | sed 's/^/     /' || true
finish
