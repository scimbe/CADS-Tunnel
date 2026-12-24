#!/usr/bin/env python3
"""relay.py <listen port> <host:port>: a plain TCP relay on 127.0.0.1. The agent accepts a plain-http
control plane address only on the machine itself, and the lab has no certificate a real
client trusts; so each lab machine reaches the control plane (or the stale-answer proxy) through this."""
import socket, sys, threading
lp = int(sys.argv[1]); h, p = sys.argv[2].rsplit(":", 1); p = int(p)
def pump(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def one(c):
    try: u = socket.create_connection((h, p), timeout=10)
    except OSError: c.close(); return
    threading.Thread(target=pump, args=(c, u), daemon=True).start(); pump(u, c)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", lp)); s.listen(128)
while True:
    c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
