#!/usr/bin/env bash
# G14 the way back: after `wrap remove` and `expose remove` the hosts file, the service
# definitions and the state directories are what they were, also after a crash (kill -9) and
# a restart; the legacy application answers on its old way; no listener of the channel and
# no stored object is left.
#
# Sandboxed: the hosts file is a copy (CT_WRAP_HOSTS_FILE), systemd user units go to an own
# XDG_CONFIG_HOME, `install` runs with --no-start. Loopback aliases are not used by the
# product (compared anyway).
GATE=G14; . "$(dirname "$0")/lib.sh"
need_agent
N=14; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4); SOCKS=$(port $N 6)
stub svc "$OUT/svc" "$SVC"
export XDG_CONFIG_HOME=$OUT/xdg; mkdir -p "$XDG_CONFIG_HOME" "$P_STATE" "$U_STATE"
printf '127.0.0.1 localhost\n::1 ip6-localhost\n# site entry\n10.9.8.7 nas.example\n' >"$OUT/hosts"
export CT_WRAP_HOSTS_FILE=$OUT/hosts
snapshot() {
  { echo "hosts $(sha256sum <"$OUT/hosts")"
    echo "provider-state $(cd "$P_STATE" && find . -mindepth 1 | sort | tr '\n' ' ')"
    echo "user-state $(cd "$U_STATE" && find . -mindepth 1 | sort | tr '\n' ' ')"
    echo "units $(cd "$XDG_CONFIG_HOME" && find . -mindepth 1 | sort | tr '\n' ' ')"
    echo "lo $(ip -o addr show lo | awk '{print $4}' | sort | tr '\n' ' ')"
    echo "listeners $(ss -Hltnu 2>/dev/null | awk '{print $1":"$5}' | grep -E ":($LISTEN|$LOCAL|$SOCKS)\$" | sort | tr '\n' ' ')"
  } >"$1"
}
canary() { printf 'canary %s\n' "$2" | timeout 5 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$1" 2>/dev/null || true; }
snapshot "$OUT/before.txt"

channel_up g14 "$LISTEN" "legacy=127.0.0.1:$SVC@$LOCAL"
wrap_up g14 --hostname --socks "$SOCKS"
check "in use: the channel carries data ($(canary "$LOCAL" one))" [ "$(canary "$LOCAL" one)" = "ack one" ]
check "in use: the hosts file names the channel" grep -q 'legacy.g14.wrap.internal' "$OUT/hosts"
set +e; agent_u wrap install g14 --socks "$SOCKS" --no-start >"$OUT/install.log" 2>&1; rc=$?; set -e
check "wrap install --no-start writes a unit (exit $rc): $(cd "$XDG_CONFIG_HOME" && find . -type f | tr '\n' ' ')" bash -c "[ $rc = 0 ] && find '$XDG_CONFIG_HOME' -name 'ct-wrap-g14.service' | grep -q ."
set +e; agent_u wrap install g14 --hostname --no-start >"$OUT/install-hostname.log" 2>&1; rc=$?; set -e
note "wrap install with --hostname: exit $rc ($(tail -1 "$OUT/install-hostname.log" | cut -c1-130))"

# Crash: both processes are killed hard.
stop wrap-g14 KILL; stop expose-g14 KILL; sleep 1
check "after kill -9 the hosts entries are still there (names keep pointing at 127.0.0.1, not at the legacy host)" grep -q 'legacy.g14.wrap.internal' "$OUT/hosts"
# Restart both, use, stop gracefully.
spawn expose2 env CT_AGENT_STATE_DIR="$P_STATE" "$CT_AGENT_BIN" expose run g14
wait_log "$OUT/expose2.log" 'session listener' || bad "expose does not start again after a crash: $(tail -2 "$OUT/expose2.log" | tr '\n' ' ')"
spawn wrap2 env CT_AGENT_STATE_DIR="$U_STATE" "$CT_AGENT_BIN" wrap run g14 --hostname --socks "$SOCKS"
wait_log "$OUT/wrap2.log" 'pq_e2e_established' 20 || bad "wrap does not start again after a crash: $(tail -2 "$OUT/wrap2.log" | tr '\n' ' ')"
check "after crash and restart the channel carries data ($(canary "$LOCAL" two))" [ "$(canary "$LOCAL" two)" = "ack two" ]
# Crash once more and remove without a running process: `remove` has to clean up alone.
stop wrap2 KILL; stop expose2 KILL; sleep 1
set +e
agent_u wrap uninstall g14 >"$OUT/uninstall.log" 2>&1; rc_un=$?
agent_u wrap remove g14 --yes >"$OUT/wrap-remove.log" 2>&1; rc_w=$?
agent_p expose remove g14 --yes >"$OUT/expose-remove.log" 2>&1; rc_e=$?
set -e
check "wrap uninstall, wrap remove and expose remove succeed after a crash (exit $rc_un/$rc_w/$rc_e: $(tail -q -n1 "$OUT/wrap-remove.log" "$OUT/expose-remove.log" | tr '\n' ' '))" [ "$rc_w" = 0 -a "$rc_e" = 0 ]
snapshot "$OUT/after.txt"
while IFS= read -r line; do
  key=${line%% *}
  if grep -qxF "$line" "$OUT/after.txt"; then ok "$key: identical to the snapshot taken before"; else
    bad "$key differs: before '$(echo "$line" | cut -d' ' -f2- | cut -c1-80)' after '$(grep "^$key " "$OUT/after.txt" | cut -d' ' -f2- | cut -c1-200)'"; fi
done <"$OUT/before.txt"
check "the hosts file is byte-identical" bash -c "printf '127.0.0.1 localhost\n::1 ip6-localhost\n# site entry\n10.9.8.7 nas.example\n' | cmp -s - '$OUT/hosts'"
check "the legacy application answers on its old way ($(canary "$SVC" old))" [ "$(canary "$SVC" old)" = "ack old" ]
check "nothing answers on the channel's ports any more" bash -c "! (exec 3<>/dev/tcp/127.0.0.1/$LOCAL) 2>/dev/null && ! (exec 3<>/dev/tcp/127.0.0.1/$LISTEN) 2>/dev/null"
note "control plane: the profile's byte store lives inside \`expose\`; with its state directory gone no channel, invitation or grant is stored anywhere"
finish
