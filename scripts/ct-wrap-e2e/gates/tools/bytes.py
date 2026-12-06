#!/usr/bin/env python3
"""Byte transparency through a ct-wrap channel (gate G7). The other end is tools/stub.py.

  bytes.py --tcp PORT --stub-dir DIR [--udp PORT] [--big BYTES] [--parallel 64] [--seed N]

Every case compares SHA-256 of what went in with what came out:

  up       the client sends n bytes and half-closes; the service answers with the digest
  down     the service sends n bytes after the client's half-close
  srv-fin  the service sends n bytes and half-closes first; the client then sends m bytes,
           whose digest the service stores
  parallel --parallel streams at once, a random mix of the three with random sizes
  big      one stream of --big bytes in each direction
  udp      datagrams of random sizes: each one comes back exactly once, with its boundaries

Prints "ok ..." / "RED ..." lines; exit code 1 if any case failed.
"""
import argparse, hashlib, os, random, socket, struct, sys, threading, time

BLOCK = 1 << 20
failed = []
lock = threading.Lock()


def gen(n, seed):
    i = 0
    while n > 0:
        block = hashlib.shake_128(seed.encode() + struct.pack(">Q", i)).digest(min(BLOCK, n))
        yield block
        n -= len(block)
        i += 1


def digest_of(n, seed):
    h = hashlib.sha256()
    for b in gen(n, seed):
        h.update(b)
    return h.hexdigest()


def report(good, text):
    with lock:
        print(("ok   " if good else "RED  ") + text, flush=True)
        if not good:
            failed.append(text)


def connect(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.settimeout(600)
    return s


def read_all(s):
    h, n = hashlib.sha256(), 0
    while True:
        d = s.recv(1 << 16)
        if not d:
            return h.hexdigest(), n
        h.update(d)
        n += len(d)


def up_down(port, n_up, n_down, seed):
    """sum: n_up bytes up, half-close, digest line and n_down bytes down."""
    s = connect(port)
    s.sendall(f"sum {n_down} d{seed}\n".encode())
    h = hashlib.sha256()
    for b in gen(n_up, f"u{seed}"):
        h.update(b)
        s.sendall(b)
    s.shutdown(socket.SHUT_WR)
    f = s.makefile("rb")
    line = f.readline().decode().split()
    hd, nd = hashlib.sha256(), 0
    while True:
        d = f.read(1 << 16)
        if not d:
            break
        hd.update(d)
        nd += len(d)
    s.close()
    want_line = [h.hexdigest(), str(n_up)]
    if line != want_line:
        return f"up {n_up}: the service saw {line}, sent {want_line}"
    if (hd.hexdigest(), nd) != (digest_of(n_down, f"d{seed}"), n_down):
        return f"down {n_down} after the client's half-close: received {nd} bytes with another digest"
    return None


def srv_fin(port, stub_dir, n_down, n_up, seed):
    """gen: the service sends n_down and half-closes; then the client sends n_up."""
    ident = f"s{seed}x{n_down}x{n_up}x{random.getrandbits(32):08x}"
    s = connect(port)
    s.sendall(f"gen {n_down} d{seed} {ident}\n".encode())
    got = read_all(s)
    if got != (digest_of(n_down, f"d{seed}"), n_down):
        s.close()
        return f"srv-fin: {n_down} bytes down before the service's half-close: received {got[1]} bytes with another digest"
    h = hashlib.sha256()
    for b in gen(n_up, f"u{seed}"):
        h.update(b)
        s.sendall(b)
    s.close()
    path = os.path.join(stub_dir, "recv-" + ident)
    for _ in range(600):
        if os.path.exists(path):
            break
        time.sleep(0.05)
    else:
        return f"srv-fin: the service never saw the client's EOF after its own half-close ({n_up} bytes up)"
    seen = open(path).read().split()
    os.unlink(path)
    if seen != [h.hexdigest(), str(n_up)]:
        return f"srv-fin: {n_up} bytes up after the service's half-close: the service saw {seen[1]} bytes with another digest"
    return None


def run(name, fn, *a):
    t = time.time()
    try:
        err = fn(*a)
    except Exception as e:  # a reset, a timeout: the stream did not carry the bytes
        err = f"{type(e).__name__}: {e}"
    report(err is None, f"{name}" + (f" ({time.time() - t:.1f} s)" if err is None else f": {err}"))
    return err is None


def udp_case(port, rnd, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", port))
    s.settimeout(2)
    sizes = [1, 2, 3, 100, 512, 1000, 1100] + [rnd.randint(1, 1100) for _ in range(count)]
    lost, wrong = 0, 0
    for i, n in enumerate(sizes):
        payload = struct.pack(">I", i)[: min(4, n)] + rnd.randbytes(max(0, n - 4))
        s.send(payload)
        try:
            back = s.recv(65535)
        except socket.timeout:
            lost += 1
            continue
        if back != payload:
            wrong += 1
    report(wrong == 0 and lost <= len(sizes) // 100, f"udp: {len(sizes)} datagrams of 1..1100 bytes, {wrong} with changed content or boundaries, {lost} lost")
    largest = 0
    for n in (1200, 1300, 1400, 1472, 2000, 4000, 9000):
        payload = rnd.randbytes(n)
        s.send(payload)
        try:
            if s.recv(65535) == payload:
                largest = n
        except (socket.timeout, OSError):
            pass
    print(f"note udp: largest datagram of the probe (1200..9000) that came back intact: {largest} bytes", flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tcp", type=int, required=True)
    p.add_argument("--udp", type=int)
    p.add_argument("--stub-dir", required=True)
    p.add_argument("--big", type=int, default=1 << 30)
    p.add_argument("--parallel", type=int, default=64)
    p.add_argument("--seed", type=int, default=int(time.time()))
    p.add_argument("--only-big", action="store_true", help="skip the small, parallel and udp cases")
    p.add_argument("--pre", type=int, default=0, help="with --only-big: first one stream of this many bytes up, so that the big stream starts at a known count of session bytes")
    a = p.parse_args()
    rnd = random.Random(a.seed)
    print(f"note seed {a.seed}", flush=True)

    if a.only_big:
        pre = run(f"pre: {a.pre} bytes up in one stream", up_down, a.tcp, a.pre, 0, f"{a.seed}pre") if a.pre else True
        up = run(f"big: {a.big} bytes up in one stream", up_down, a.tcp, a.big, 0, f"{a.seed}bigu")
        down = run(f"big: {a.big} bytes down in one stream", up_down, a.tcp, 0, a.big, f"{a.seed}bigd")
        sys.exit(0 if pre and up and down else 1)

    sizes = [0, 1, 2, 255, 256, 1023, 1024, 16383, 16384, 65535, 65536, 65537, BLOCK - 1, BLOCK, BLOCK + 1] + [rnd.randint(0, 8 * BLOCK) for _ in range(6)]
    good = sum(run(f"up {n} bytes, then the client's half-close", up_down, a.tcp, n, 0, f"{a.seed}a{n}") for n in sizes)
    good += sum(run(f"down {n} bytes after the client's half-close", up_down, a.tcp, 7, n, f"{a.seed}b{n}") for n in sizes)
    good += sum(run(f"srv-fin {n} bytes down, service half-closes, then {m} bytes up", srv_fin, a.tcp, a.stub_dir, n, m, f"{a.seed}c{n}") for n, m in zip(sizes, reversed(sizes)))
    print(f"note sequential cases: {good} of {3 * len(sizes)} ok", flush=True)

    results = []

    def one(i):
        r = random.Random(a.seed * 1000 + i)
        kind, n, m = r.choice(["up", "down", "srv"]), r.randint(0, 4 * BLOCK), r.randint(0, 4 * BLOCK)
        try:
            if kind == "srv":
                err = srv_fin(a.tcp, a.stub_dir, n, m, f"{a.seed}p{i}")
            else:
                err = up_down(a.tcp, n if kind == "up" else m % 4096, m if kind == "down" else 0, f"{a.seed}p{i}")
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
        results.append((i, kind, n, m, err))

    t = time.time()
    threads = [threading.Thread(target=one, args=(i,)) for i in range(a.parallel)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    errs = [r for r in results if r[4]]
    report(not errs, f"parallel: {a.parallel} streams at once, {len(errs)} failed ({time.time() - t:.1f} s)" + "".join(f"; stream {r[0]} {r[1]} {r[2]}/{r[3]}: {r[4]}" for r in errs[:3]))

    if a.big:
        run(f"big: {a.big} bytes up in one stream", up_down, a.tcp, a.big, 0, f"{a.seed}bigu")
        run(f"big: {a.big} bytes down in one stream", up_down, a.tcp, 0, a.big, f"{a.seed}bigd")
        # The channel still carries a stream afterwards (sessions are rebuilt for fresh keys).
        run("after big: a 1 MiB stream in each direction", up_down, a.tcp, BLOCK, BLOCK, f"{a.seed}after")
    if a.udp:
        udp_case(a.udp, rnd, 300)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
