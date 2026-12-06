#!/usr/bin/env python3
"""Recording UDP relay for the ct-wrap gates: the "edge in the middle" of a session.

  udprelay.py --listen IP:PORT --to IP:PORT --pcap FILE [--control FILE] [--drop-larger N]
              [--loss P] [--dup P] [--reorder P] [--seed N] [--stats FILE]

Every datagram that arrives is written to FILE (pcap, raw IPv4 with a synthetic IP/UDP header,
so tshark and a byte search read it) before it is forwarded. The relay learns the client from
the first datagram that does not come from --to.

--control FILE: while FILE contains "drop", nothing is forwarded (a tunnel cut hard).
--drop-larger N: datagrams with more than N payload bytes are recorded and not forwarded (a
middlebox that discards large packets).
--loss P, --dup P, --reorder P: a bad path. Each datagram is, independently and with the
given probability (0..1), not forwarded, forwarded twice, or held back until up to three later
datagrams of the same direction have passed it (at most 30 ms). The choices come from --seed
(default 1), so a run can be repeated. --stats FILE: the counts, rewritten as the relay runs
("forwarded N lost N duplicated N reordered N").
"""
import argparse, os, random, socket, struct, time


def addr(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def packet(src, dst, payload):
    udp = struct.pack(">HHHH", src[1], dst[1], 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    return ip + udp


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--pcap", required=True)
    p.add_argument("--control")
    p.add_argument("--drop-larger", type=int, default=0)
    p.add_argument("--loss", type=float, default=0.0)
    p.add_argument("--dup", type=float, default=0.0)
    p.add_argument("--reorder", type=float, default=0.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--stats")
    a = p.parse_args()
    rng = random.Random(a.seed)
    bad_path = a.loss > 0 or a.dup > 0 or a.reorder > 0
    count = {"forwarded": 0, "lost": 0, "duplicated": 0, "reordered": 0}
    held = []  # [datagrams of its direction still to pass, deadline, data, dst]
    last_stats = 0.0
    listen, to = addr(a.listen), addr(a.to)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(listen)
    if bad_path:
        s.settimeout(0.005)
    client = None
    with open(a.pcap, "wb", buffering=0) as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        while True:
            if bad_path:
                now = time.time()
                for h in [h for h in held if h[0] <= 0 or h[1] <= now]:
                    held.remove(h)
                    s.sendto(h[2], h[3])
                    count["forwarded"] += 1
                if a.stats and now - last_stats > 0.5:
                    last_stats = now
                    with open(a.stats + ".tmp", "w") as st:
                        st.write(" ".join(f"{k} {v}" for k, v in count.items()) + "\n")
                    os.replace(a.stats + ".tmp", a.stats)
            try:
                data, peer = s.recvfrom(65535)
            except socket.timeout:
                continue
            if peer != to:
                client = peer
            dst = client if peer == to else to
            if dst is None:
                continue
            now = time.time()
            frame = packet(peer, listen, data)
            f.write(struct.pack("<IIII", int(now), int(now % 1 * 1e6), len(frame), len(frame)) + frame)
            if a.drop_larger and len(data) > a.drop_larger:
                continue
            if a.control and os.path.exists(a.control):
                with open(a.control) as c:
                    if c.read().strip() == "drop":
                        continue
            if bad_path:
                for h in held:
                    if h[3] == dst:
                        h[0] -= 1
                if rng.random() < a.loss:
                    count["lost"] += 1
                    continue
                if rng.random() < a.reorder:
                    count["reordered"] += 1
                    held.append([rng.randint(1, 3), time.time() + 0.03, data, dst])
                    continue
                if rng.random() < a.dup:
                    count["duplicated"] += 1
                    s.sendto(data, dst)
            s.sendto(data, dst)
            count["forwarded"] += 1


if __name__ == "__main__":
    main()
