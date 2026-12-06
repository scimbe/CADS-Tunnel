#!/usr/bin/env python3
"""Recording UDP relay for the ct-wrap gates: the "edge in the middle" of a session.

  udprelay.py --listen IP:PORT --to IP:PORT --pcap FILE [--control FILE] [--drop-larger N]

Every datagram that arrives is written to FILE (pcap, raw IPv4 with a synthetic IP/UDP header,
so tshark and a byte search read it) before it is forwarded. The relay learns the client from
the first datagram that does not come from --to.

--control FILE: while FILE contains "drop", nothing is forwarded (a tunnel cut hard).
--drop-larger N: datagrams with more than N payload bytes are recorded and not forwarded (a
middlebox that discards large packets).
"""
import argparse, os, socket, struct, time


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
    a = p.parse_args()
    listen, to = addr(a.listen), addr(a.to)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(listen)
    client = None
    with open(a.pcap, "wb", buffering=0) as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        while True:
            data, peer = s.recvfrom(65535)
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
            s.sendto(data, dst)


if __name__ == "__main__":
    main()
