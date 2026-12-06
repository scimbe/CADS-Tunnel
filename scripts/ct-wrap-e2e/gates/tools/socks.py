#!/usr/bin/env python3
"""Minimal SOCKS5 client for the target-policy gate.

  socks.py PROXYPORT HOST PORT [LINE]

CONNECT to HOST:PORT (a name is sent as a name, an IPv4 literal as an address) through the
proxy on 127.0.0.1:PROXYPORT. Prints "reply <code>" (0 = granted) or "reply none", and if
granted and LINE is given, sends LINE and prints "answer <first line back>".
"""
import socket, struct, sys

proxy, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
s = socket.create_connection(("127.0.0.1", proxy), timeout=10)
s.settimeout(10)
try:
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        print("reply none")
        sys.exit(0)
    try:
        dst = b"\x01" + socket.inet_aton(host)
    except OSError:
        dst = b"\x03" + bytes([len(host)]) + host.encode()
    s.sendall(b"\x05\x01\x00" + dst + struct.pack(">H", port))
    r = s.recv(10)
    if len(r) < 2:
        print("reply none")
        sys.exit(0)
    print(f"reply {r[1]}")
    if r[1] == 0 and len(sys.argv) > 4:
        s.sendall(sys.argv[4].encode() + b"\n")
        print("answer " + s.makefile().readline().strip())
except (OSError, socket.timeout) as e:
    print(f"reply none ({type(e).__name__})")
