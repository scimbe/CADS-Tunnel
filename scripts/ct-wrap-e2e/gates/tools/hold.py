#!/usr/bin/env python3
"""A long-lived legacy connection for the revocation and leak gates.

  hold.py PORT [--token TEXT] [--interval 0.1]

Connects to 127.0.0.1:PORT (tools/stub.py behind it), sends "echo", then every --interval
seconds one line (TEXT and a counter) and waits for its echo. Prints "up <unix time>" after
the first echo and "broken <unix time> <reason>" when the connection stops carrying data,
then exits.
"""
import argparse, socket, sys, time

p = argparse.ArgumentParser()
p.add_argument("port", type=int)
p.add_argument("--token", default="hold")
p.add_argument("--interval", type=float, default=0.1)
a = p.parse_args()
try:
    s = socket.create_connection(("127.0.0.1", a.port), timeout=10)
    s.settimeout(3)
    s.sendall(b"echo\n")
    f = s.makefile("rb")
    i = 0
    while True:
        line = f"{a.token} {i}\n".encode()
        s.sendall(line)
        if f.readline() != line:
            raise ConnectionError("echo missing")
        if i == 0:
            print(f"up {time.time():.3f}", flush=True)
        i += 1
        time.sleep(a.interval)
except Exception as e:
    print(f"broken {time.time():.3f} {type(e).__name__}: {e}", flush=True)
    sys.exit(0)
