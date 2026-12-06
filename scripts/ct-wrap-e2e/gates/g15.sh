#!/usr/bin/env bash
# G15 leak test: with the host-name redirection active, nothing of the legacy conversation
# leaves the client's machine outside the session -- also when the tunnel is cut hard.
#
# Two nodes: the provider and the legacy service run on the second node, the service
# deliberately reachable from the network too (bound to all addresses), so a packet that goes
# around the tunnel would arrive. The client, `wrap run --hostname` and the capture on the
# physical interface are on this node. The legacy client resolves the service by the hosts
# file wrap maintains (a copy, CT_WRAP_HOSTS_FILE) and reconnects forever, also after
#   (1) the provider is killed with -9, and
#   (2) wrap itself is killed with -9.
# Expected in the capture: packets to the provider's session port and byte store only; none
# to the legacy port; the canary the client sends never in clear text.
GATE=G15; . "$(dirname "$0")/lib.sh"
need_agent; remote_need
N=15; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
IFACE=${GATES_IFACE:-$(ip -o route get "$GATES_REMOTE_IP" | sed -n 's/.* dev \([^ ]*\).*/\1/p')}
remote_ports_free "$SVC" "$LISTEN"
remote_setup
remote_spawn stub "python3 tools/stub.py --dir svc --bind 0.0.0.0 --tcp $SVC"
remote_agent "expose init g15 --listen 0.0.0.0:$LISTEN --advertise $GATES_REMOTE_IP:$LISTEN --service legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/expose-init.log" 2>&1
FINGERPRINT=$(awk '$1=="fingerprint" {print $2}' "$OUT/expose-init.log")
remote_spawn expose "./ct-agent expose run g15"
sleep 2
TOKEN="CANARY-G15-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
# Control: the legacy port IS reachable directly, and a direct conversation IS visible.
capture_start control "$IFACE" "host $GATES_REMOTE_IP and tcp port $SVC"
DIRECT=$(printf 'canary %s\n' "$TOKEN" | timeout 5 python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$GATES_REMOTE_IP" "$SVC" 2>/dev/null || true)
capture_stop control
check "control: the legacy service is reachable around the tunnel ($DIRECT) and the capture sees the canary there" bash -c "[ '$DIRECT' = 'ack $TOKEN' ] && python3 -c 'import sys; sys.exit(0 if sys.argv[2].encode() in open(sys.argv[1],\"rb\").read() else 1)' '$OUT/control.pcap' '$TOKEN'"

TOKEN="CANARY-G15-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
capture_start wire "$IFACE" "host $GATES_REMOTE_IP"
code=$(remote_agent "expose invite g15" 2>/dev/null | grep -E '^ctw1-' | tail -1)
CT_AGENT_STATE_DIR=$U_STATE "$CT_AGENT_BIN" wrap join "$code" --name g15 --fingerprint "$FINGERPRINT" >"$OUT/join.log" 2>&1
printf '127.0.0.1 localhost\n' >"$OUT/hosts"
WRAP_ENV="CT_WRAP_HOSTS_FILE=$OUT/hosts" wrap_up g15 --hostname
NAME=legacy.g15.wrap.internal
# The legacy client: resolves NAME by the hosts file before every attempt, talks, reconnects.
cat >"$OUT/client.py" <<PY
import socket, sys, time
hosts, name, port, token = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
def resolve():
    for line in open(hosts):
        f = line.split('#')[0].split()
        if len(f) >= 2 and name in f[1:]:
            return f[0]
i = 0
while True:
    ip = resolve()
    if ip is None:
        print(f"{time.time():.2f} unresolved", flush=True); time.sleep(0.3); continue
    try:
        s = socket.create_connection((ip, port), timeout=2); s.settimeout(2)
        s.sendall(b"echo\n"); f = s.makefile("rb")
        while True:
            line = f"{token} {i}\n".encode(); s.sendall(line)
            if f.readline() != line: raise ConnectionError("no echo")
            print(f"{time.time():.2f} ok {ip} {i}", flush=True); i += 1; time.sleep(0.2)
    except Exception as e:
        print(f"{time.time():.2f} fail {ip} {type(e).__name__}", flush=True); time.sleep(0.3)
PY
spawn client python3 "$OUT/client.py" "$OUT/hosts" "$NAME" "$LOCAL" "$TOKEN"
wait_log "$OUT/client.log" ' ok 127.0.0.1 5$' 15 || bad "the legacy client got no data through the redirection"
# (1) the provider dies hard
rsh "pkill -KILL -f 'ct-agent expose run g15'" || true
sleep 8
OK_BEFORE=$(grep -c ' ok ' "$OUT/client.log")
# (2) wrap dies hard
stop wrap-g15 KILL
sleep 6
check "after kill -9 of wrap the hosts file still redirects the name (fail closed)" grep -q "$NAME" "$OUT/hosts"
stop client
capture_stop wire
note "client log: $OK_BEFORE exchanges, then: $(grep -v ' ok ' "$OUT/client.log" | awk '{print $2, $3, $4}' | sort | uniq -c | tr -s ' \n' ' ')"
check "the client never resolved the name to anything but 127.0.0.1" bash -c "! grep -E ' (ok|fail) ' '$OUT/client.log' | grep -v -E ' (ok|fail) 127\.0\.0\.1 '"
TO_LEGACY=$(net tshark -r /out/wire.pcap -Y "tcp.port == $SVC" 2>/dev/null | wc -l)
SESSION=$(net tshark -r /out/wire.pcap -Y "udp.port == $LISTEN" 2>/dev/null | wc -l)
OTHER=$(net tshark -r /out/wire.pcap -Y "!(udp.port == $LISTEN) && !(tcp.port == $LISTEN) && !(tcp.port == 22) && !icmp && !arp" -T fields -e ip.dst -e tcp.dstport -e udp.dstport 2>/dev/null | sort | uniq -c | head -5 | tr -s ' \t\n' ' ')
check "no packet to the legacy port on the wire ($TO_LEGACY; session datagrams: $SESSION)" [ "$TO_LEGACY" = 0 -a "$SESSION" -gt 20 ]
check "nothing else between the two nodes besides the session, the byte store and this gate's ssh (other: '$OTHER')" [ -z "$OTHER" ]
if contains_bytes "$OUT/wire.pcap" "$TOKEN"; then bad "the canary occurs in clear text on the wire"; else ok "the canary does not occur on the wire ($(stat -c %s "$OUT/wire.pcap") bytes captured on $IFACE)"; fi
note "an application that keeps the ORIGINAL host name of the legacy server is not redirected at all (G8): it would go around the tunnel"
remote_cleanup
check "nothing is left on the second node" [ ! -s "$OUT/remote-leftovers.txt" ]
finish
