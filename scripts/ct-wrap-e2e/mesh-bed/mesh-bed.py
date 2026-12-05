#!/usr/bin/env python3
"""Test bed for profile mesh-pq with real binaries (see the header of mesh-run.sh).

One file, standard library only, so it can be copied to a second host as it is.

  echo        run `ct-agent channel` as a direct-address acceptor and echo every byte back;
              restart the process whenever its session ends
  drive       run `ct-agent channel` as a direct-address initiator, send random bytes and
              compare the echo byte for byte; restart whenever the session ends
  tcp-drive   the same check against a TCP port (a `ct-client` forward listener)
  tcp-echo    a TCP echo server: the Origin behind an agent
  udp-bridge  carry UDP datagrams over one TCP connection, datagram boundaries kept, for two
              hosts between which only TCP passes

Every command stops at --until (unix seconds) and writes JSON lines to --log: one `stats` line
every 30 s, one `session` line per ended session, one `summary` line at the end. Nothing here
prints a key: the agents read theirs from the environment file given with --env-file.
"""
import argparse
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time


def now():
    return time.time()


class Log:
    def __init__(self, path, name):
        self.f = open(path, "a", buffering=1)
        self.name = name
        self.lock = threading.Lock()

    def write(self, kind, **fields):
        line = {"t": round(now(), 3), "name": self.name, "kind": kind}
        line.update(fields)
        with self.lock:
            self.f.write(json.dumps(line, sort_keys=True) + "\n")


def load_env(path):
    env = {}
    for raw in open(path):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.removeprefix("export ")
        key, _, value = line.partition("=")
        env[key.strip()] = value.strip().strip("'\"")
    return env


def agent_env(args, role, addr):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp")}
    env.update(load_env(args.env_file))
    env["CT_CHANNEL_ROLE"] = role
    env["CT_CHANNEL_ADDR"] = addr
    env["CT_CHANNEL_PEER_NOISE_KEY"] = args.peer_noise
    env["CT_AGENT_STATE_DIR"] = args.state_dir
    for pair in args.set or []:
        key, _, value = pair.partition("=")
        env[key] = value
    return env


class Agent:
    """One `ct-agent channel` process; its stderr goes to a file and is scanned for the suite."""

    def __init__(self, args, role, addr, session):
        self.suite = None
        self.started = now()
        self.errlog = open(f"{args.log}.{session:04d}.stderr", "w", buffering=1)
        self.proc = subprocess.Popen(
            [args.agent, "channel"],
            env=agent_env(args, role, addr),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        self.ready = threading.Event()
        self.closed = threading.Event()
        threading.Thread(target=self._stderr, daemon=True).start()

    def _stderr(self):
        for raw in self.proc.stderr:
            line = raw.decode("utf-8", "replace")
            self.errlog.write(line)
            if "mesh-pq: channel session runs" in line:
                self.suite = line.split("runs", 1)[1].split()[0]
            if "event: channel_session" in line and "state=open" in line:
                if self.suite is None:
                    self.suite = "noise-ik(unconfigured)"
                self.ready.set()
            if "event: channel_session" in line and "state=close" in line:
                self.closed.set()
        self.ready.set()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.errlog.close()
        return self.proc.returncode


def cmd_echo(args):
    log = Log(args.log, args.name)
    session = 0
    while now() < args.until:
        session += 1
        agent = Agent(args, "accept", args.listen, session)
        echoed = 0
        last = [None]
        why = "until"

        def pump():
            nonlocal echoed
            try:
                while True:
                    chunk = agent.proc.stdout.read(65536)
                    if not chunk:
                        return
                    agent.proc.stdin.write(chunk)
                    echoed += len(chunk)
                    last[0] = now()
            except (BrokenPipeError, OSError):
                return

        thread = threading.Thread(target=pump, daemon=True)
        thread.start()
        # The supervisor's part. A one-shot `ct-agent channel` in the accept role does not end
        # by itself when its session does: it reads stdin through the runtime's blocking pool
        # and stays until stdin yields, and it does not notice a peer that vanished without a
        # close at all (both observed with v0.8.1 as well). So the bed restarts it when it
        # reports the session closed, or when a session that carried bytes goes silent.
        while now() < args.until:
            if agent.proc.poll() is not None:
                why = "exited"
                break
            if agent.closed.is_set():
                why = "closed"
                break
            if last[0] is not None and now() - last[0] > args.idle:
                why = "idle"
                break
            time.sleep(0.5)
        rc = agent.stop()
        log.write("session", session=session, rc=rc, suite=agent.suite, echoed=echoed, ended=why,
                  up_s=round(now() - agent.started, 1))
        time.sleep(0.3)
    log.write("summary", sessions=session)


class Checker:
    """Sends random bytes and compares what comes back with what was sent, in order."""

    def __init__(self):
        self.outstanding = bytearray()
        self.sent = 0
        self.verified = 0
        self.mismatch = 0
        self.lock = threading.Lock()

    def sending(self, chunk):
        with self.lock:
            self.outstanding += chunk
            self.sent += len(chunk)

    def received(self, chunk):
        with self.lock:
            n = len(chunk)
            if bytes(self.outstanding[:n]) == chunk:
                self.verified += n
            else:
                self.mismatch += n
            del self.outstanding[:n]


def drive_loop(args, log, open_session):
    totals = {"sent": 0, "verified": 0, "mismatch": 0, "unechoed": 0}
    session = 0
    suites = {}
    last_stats = now()
    rng = open("/dev/urandom", "rb")
    while now() < args.until:
        session += 1
        opened = open_session(session)
        if opened is None:
            time.sleep(1.0)
            continue
        write, read, alive, close, suite = opened
        check = Checker()
        started = now()
        stop = threading.Event()

        def reader():
            try:
                while not stop.is_set():
                    chunk = read()
                    if not chunk:
                        return
                    check.received(chunk)
            except OSError:
                return

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        failed = None
        while now() < args.until and alive() and thread.is_alive():
            chunk = rng.read(args.block)
            check.sending(chunk)
            try:
                write(chunk)
            except (BrokenPipeError, OSError) as e:
                failed = str(e)
                break
            time.sleep(args.block / args.rate)
            if now() - last_stats >= 30:
                last_stats = now()
                log.write("stats", session=session, up_s=round(now() - started, 1), sent=check.sent,
                          verified=check.verified, mismatch=check.mismatch, suite=suite())
        # Let the echo of the last blocks arrive before the session is judged.
        deadline = now() + 3
        while now() < deadline and alive() and check.verified + check.mismatch < check.sent:
            time.sleep(0.05)
        stop.set()
        rc = close()
        used = suite()
        suites[used] = suites.get(used, 0) + 1
        unechoed = check.sent - check.verified - check.mismatch
        log.write("session", session=session, rc=rc, suite=used, up_s=round(now() - started, 1), sent=check.sent,
                  verified=check.verified, mismatch=check.mismatch, unechoed=unechoed, write_error=failed)
        totals["sent"] += check.sent
        totals["verified"] += check.verified
        totals["mismatch"] += check.mismatch
        totals["unechoed"] += unechoed
        time.sleep(1.0)
    log.write("summary", sessions=session, suites=suites, **totals)


def cmd_drive(args):
    log = Log(args.log, args.name)

    def open_session(session):
        agent = Agent(args, "initiate", args.connect, session)
        if not agent.ready.wait(timeout=20) or agent.proc.poll() is not None:
            rc = agent.stop()
            log.write("session", session=session, rc=rc, suite=agent.suite, up_s=round(now() - agent.started, 1),
                      sent=0, verified=0, mismatch=0, unechoed=0, write_error="no session")
            return None
        return (
            agent.proc.stdin.write,
            lambda: agent.proc.stdout.read(65536),
            lambda: agent.proc.poll() is None,
            agent.stop,
            lambda: agent.suite,
        )

    drive_loop(args, log, open_session)


def cmd_tcp_drive(args):
    log = Log(args.log, args.name)
    host, _, port = args.connect.rpartition(":")

    def open_session(session):
        try:
            sock = socket.create_connection((host, int(port)), timeout=10)
        except OSError as e:
            log.write("session", session=session, rc=None, suite=args.suite, up_s=0, sent=0, verified=0,
                      mismatch=0, unechoed=0, write_error=f"connect: {e}")
            return None
        sock.settimeout(None)
        state = {"open": True}

        def read():
            try:
                chunk = sock.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                state["open"] = False
            return chunk

        def close():
            state["open"] = False
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
            return 0

        return (sock.sendall, read, lambda: state["open"], close, lambda: args.suite)

    drive_loop(args, log, open_session)


def cmd_tcp_echo(args):
    log = Log(args.log, args.name)
    host, _, port = args.listen.rpartition(":")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    server.settimeout(1.0)
    counters = {"connections": 0, "echoed": 0}

    def serve(conn):
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
                counters["echoed"] += len(chunk)
        except OSError:
            pass
        finally:
            conn.close()

    while now() < args.until:
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        counters["connections"] += 1
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
    log.write("summary", **counters)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("tcp closed")
        buf += chunk
    return buf


def bridge(tcp, args, log):
    """Frames on TCP: flow id (2 bytes), length (2 bytes), datagram."""
    tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    send_lock = threading.Lock()
    counters = {"to_tcp": 0, "to_udp": 0}

    def to_tcp(flow, datagram):
        with send_lock:
            tcp.sendall(struct.pack("!HH", flow, len(datagram)) + datagram)
        counters["to_tcp"] += 1

    stop = threading.Event()
    if args.udp_listen:
        host, _, port = args.udp_listen.rpartition(":")
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind((host, int(port)))
        flows, addrs = {}, {}

        def from_udp():
            while not stop.is_set():
                ready, _, _ = select.select([udp], [], [], 0.5)
                if not ready:
                    continue
                datagram, addr = udp.recvfrom(65535)
                flow = flows.get(addr)
                if flow is None:
                    flow = len(flows) % 65536
                    flows[addr] = flow
                    addrs[flow] = addr
                try:
                    to_tcp(flow, datagram)
                except OSError:
                    return

        threading.Thread(target=from_udp, daemon=True).start()
        try:
            while True:
                flow, length = struct.unpack("!HH", recv_exact(tcp, 4))
                datagram = recv_exact(tcp, length)
                if flow in addrs:
                    udp.sendto(datagram, addrs[flow])
                    counters["to_udp"] += 1
        except (ConnectionError, OSError):
            pass
        finally:
            stop.set()
            udp.close()
    else:
        host, _, port = args.udp_target.rpartition(":")
        target = (host, int(port))
        socks = {}

        def from_udp(flow, udp):
            while not stop.is_set():
                ready, _, _ = select.select([udp], [], [], 0.5)
                if not ready:
                    continue
                try:
                    datagram = udp.recv(65535)
                    to_tcp(flow, datagram)
                except OSError:
                    return

        try:
            while True:
                flow, length = struct.unpack("!HH", recv_exact(tcp, 4))
                datagram = recv_exact(tcp, length)
                udp = socks.get(flow)
                if udp is None:
                    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    udp.connect(target)
                    socks[flow] = udp
                    threading.Thread(target=from_udp, args=(flow, udp), daemon=True).start()
                try:
                    udp.send(datagram)
                    counters["to_udp"] += 1
                except OSError:
                    pass
        except (ConnectionError, OSError):
            pass
        finally:
            stop.set()
            for udp in socks.values():
                udp.close()
    log.write("bridge-closed", **counters)


def cmd_udp_bridge(args):
    log = Log(args.log, args.name)
    if bool(args.udp_listen) == bool(args.udp_target):
        sys.exit("give exactly one of --udp-listen and --udp-target")
    if args.tcp_listen:
        host, _, port = args.tcp_listen.rpartition(":")
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, int(port)))
        server.listen(1)
        server.settimeout(1.0)
        while now() < args.until:
            try:
                tcp, peer = server.accept()
            except socket.timeout:
                continue
            log.write("bridge-open", peer=peer[0])
            bridge(tcp, args, log)
            tcp.close()
    else:
        host, _, port = args.tcp_connect.rpartition(":")
        while now() < args.until:
            try:
                tcp = socket.create_connection((host, int(port)), timeout=5)
                tcp.settimeout(None)
            except OSError:
                time.sleep(1.0)
                continue
            log.write("bridge-open", peer=host)
            bridge(tcp, args, log)
            tcp.close()
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--name", required=True)
        p.add_argument("--log", required=True)
        p.add_argument("--until", type=float, required=True, help="unix seconds at which to stop")

    def agent(p):
        p.add_argument("--agent", required=True, help="path of the ct-agent binary")
        p.add_argument("--env-file", required=True, help="KEY=VALUE lines for the agent (keys, mesh-pq settings)")
        p.add_argument("--peer-noise", required=True, help="the peer's Noise public key, hex")
        p.add_argument("--state-dir", required=True)
        p.add_argument("--set", action="append", help="KEY=VALUE, overrides the environment file")

    def traffic(p):
        p.add_argument("--connect", required=True)
        p.add_argument("--rate", type=int, default=65536, help="bytes per second")
        p.add_argument("--block", type=int, default=4096)

    p = sub.add_parser("echo")
    common(p)
    agent(p)
    p.add_argument("--listen", required=True)
    p.add_argument("--idle", type=float, default=15.0, help="restart the agent after this many silent seconds")
    p.set_defaults(func=cmd_echo)

    p = sub.add_parser("drive")
    common(p)
    agent(p)
    traffic(p)
    p.set_defaults(func=cmd_drive)

    p = sub.add_parser("tcp-drive")
    common(p)
    traffic(p)
    p.add_argument("--suite", default="tunnel")
    p.set_defaults(func=cmd_tcp_drive)

    p = sub.add_parser("tcp-echo")
    common(p)
    p.add_argument("--listen", required=True)
    p.set_defaults(func=cmd_tcp_echo)

    p = sub.add_parser("udp-bridge")
    common(p)
    p.add_argument("--tcp-listen")
    p.add_argument("--tcp-connect")
    p.add_argument("--udp-listen")
    p.add_argument("--udp-target")
    p.set_defaults(func=cmd_udp_bridge)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
