#!/usr/bin/env python3
"""The member side of the measurement lab: runs inside a member container (see lab.sh).

One file, standard library only. Every command runs real `ct-agent channel` processes in
plane-brokered mode (edge, control plane, grant v1) and drives bytes through them:

  pipe-accept  acceptor of a pipe channel: echoes every byte back; restarts the agent whenever
               its session ends
  pipe-drive   initiator of a pipe channel: random bytes out, compare the echo in order
  fwd-accept   acceptor of a TCP forward (CT_CHANNEL_FORWARD_ALLOW) with the echo target next to it
  fwd-drive    initiator of a TCP forward (CT_CHANNEL_FORWARD) and a client on its local port
  mcp-serve    acceptor of an MCP channel (CT_CHANNEL_SERVE=1)
  mcp-call     initiator: one `ping` call (CT_CHANNEL_CALL=ping) per agent process, N times
  swarm        N agents of one role at once (memory series): PSS and VmHWM per agent process
  proc         PSS / VmRSS / VmHWM of the processes of a name (the edge, in the core container)

Each command writes JSON lines to --log: `session` per ended session, `progress`, one `summary`.
The agents read their keys from --env-file (mode 0600, removed by the orchestrator); no key is
ever written to a log line, and the agents' stderr is kept with the keys' names only.
"""
import argparse
import importlib.util
import json
import os
import random
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time

BLOCK = 65536
WINDOW = 4 * 1024 * 1024  # most bytes sent but not yet echoed back (keeps the driver's own memory flat)


def now():
    return time.time()


def _bed():
    """The shared helpers of the existing mesh bed (Log, load_env); the file name has a hyphen."""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(here, "..", "..", "ct-wrap-e2e", "mesh-bed", "mesh-bed.py"))
    spec = importlib.util.spec_from_file_location("meshbed", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BED = _bed()
Log = BED.Log


# --- one ct-agent channel process -------------------------------------------------------------

MEMBERS = []  # every agent process this node started, so a SIGTERM can end them all


STOP = threading.Event()  # set by SIGTERM: the loops of the commands end after the session in hand and write their records


def _end_all(signum, frame):
    """First signal: ask the loops to finish and log. A hard exit follows after 20 s, with every
    agent process stopped, in case a loop does not come back."""
    if STOP.is_set():
        return

    def hard():
        time.sleep(20)
        for m in list(MEMBERS):
            try:
                m.stop()
            except Exception:
                pass
        os._exit(0)

    STOP.set()
    threading.Thread(target=hard, daemon=True).start()


class Member:
    """One `ct-agent channel` process. Its stderr goes to a file and is read for what it says
    about the session: the suite (`mesh-pq: channel session runs <suite>`), the path (edge relay,
    the :443 front door, or neither of the two = a direct connection) and open/close."""

    def __init__(self, args, errpath, extra_env=None):
        self.started = now()
        self.suite = None
        self.path = None
        self.sent = self.recv = 0
        self.opened_at = None
        self.closed_at = None
        self.refused = None
        self.relay_marker = False
        self.front_marker = False
        self.ready = threading.Event()
        self.closed = threading.Event()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp")}
        env.update(BED.load_env(args.env_file))
        env.update(extra_env or {})
        env["CT_AGENT_STATE_DIR"] = args.state_dir
        os.makedirs(args.state_dir, exist_ok=True)
        self.errlog = open(errpath, "w", buffering=1)
        self.proc = subprocess.Popen([args.agent, "channel"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, bufsize=0, start_new_session=True)
        MEMBERS.append(self)
        threading.Thread(target=self._stderr, daemon=True).start()

    def _stderr(self):
        for raw in self.proc.stderr:
            line = raw.decode("utf-8", "replace")
            self.errlog.write(line)
            if "mesh-pq: channel session runs" in line or "mesh-pq: tunnel runs" in line:
                self.suite = line.split("runs", 1)[1].split()[0]
            if "peer is relay-only" in line or "relay-only acceptor" in line or "falling back to the edge relay" in line:
                self.relay_marker = True
            if "relay leg via the front-door(:443) rung" in line:
                self.front_marker = True
            m = re.search(r"status uptime=(\d+)s sent=(\d+)B recv=(\d+)B", line)
            if m:
                self.sent, self.recv = int(m.group(2)), int(m.group(3))
            if "event: channel_session" in line and "state=open" in line:
                self.opened_at = now()
                self.path = "front-door" if self.front_marker else ("relay" if self.relay_marker else "direct")
                if self.suite is None:
                    self.suite = "noise-ik"
                self.ready.set()
            if "event: channel_session" in line and "state=close" in line:
                self.closed_at = now()
                self.closed.set()
            if "event: channel_session" in line and "state=refused" in line:
                self.refused = line.strip()[:300]
        self.ready.set()

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                self.proc.wait()
        self.errlog.close()
        return self.proc.returncode


def mem_of(pid):
    """PSS, RSS and peak RSS of one process in KiB, from /proc (own container, own PIDs)."""
    out = {}
    try:
        for line in open(f"/proc/{pid}/smaps_rollup"):
            if line.startswith("Pss:"):
                out["pss_kib"] = int(line.split()[1])
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                out["rss_kib"] = int(line.split()[1])
            if line.startswith("VmHWM:"):
                out["hwm_kib"] = int(line.split()[1])
    except OSError:
        pass
    return out


# --- a deterministic byte stream, checked in order ---------------------------------------------

class Gen:
    """A seeded byte stream. Always drawn in whole blocks, so the stream is the same however the
    reader slices it (randbytes(n) on different n would give different bytes)."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.buf = b""

    def take(self, n):
        while len(self.buf) < n:
            self.buf += self.r.randbytes(BLOCK)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


class Verifier:
    def __init__(self, seed):
        self.gen = Gen(seed)
        self.buf = b""
        self.verified = 0
        self.mismatch_at = None

    def feed(self, chunk):
        """Compare `chunk` with the next bytes of the stream; returns True while all is equal."""
        want = self.gen.take(len(chunk)) if len(chunk) else b""
        if want != chunk and self.mismatch_at is None:
            for i, (x, y) in enumerate(zip(want, chunk)):
                if x != y:
                    self.mismatch_at = self.verified + i
                    break
        self.verified += len(chunk)
        return self.mismatch_at is None


def drive_loop(args, log, open_session, label):
    """Open sessions one after the other and, in each, send a seeded random stream, read the echo,
    compare it. `open_session` returns (write, read, alive, close, info) or None. A session ends
    when the connection ends, at --duration, or when --max-bytes were verified in total."""
    deadline = now() + args.duration
    total = {"sent": 0, "verified": 0, "mismatch_sessions": 0, "sessions": 0, "failed_opens": 0}
    session = 0
    last_end = None
    while now() < deadline and total["verified"] < (args.max_bytes or 1 << 62):
        session += 1
        opened = open_session(session)
        if opened is None:
            total["failed_opens"] += 1
            if total["failed_opens"] > args.max_failed_opens:
                break
            time.sleep(1.0)
            continue
        write, read, alive, close, info = opened
        gen, ver = Gen(f"{args.seed}/{session}"), Verifier(f"{args.seed}/{session}")
        sent = [0]
        first_at = [None]
        stop = threading.Event()
        t0 = now()

        def reader():
            try:
                while not stop.is_set():
                    chunk = read()
                    if not chunk:
                        return
                    if first_at[0] is None:
                        first_at[0] = now()
                    ver.feed(chunk)
            except OSError:
                return

        rt = threading.Thread(target=reader, daemon=True)
        rt.start()
        err = None
        next_t = t0
        last_prog = now()
        while now() < deadline and alive() and rt.is_alive() and total["verified"] + ver.verified < (args.max_bytes or 1 << 62):
            if sent[0] - ver.verified >= WINDOW:
                time.sleep(0.002)
            else:
                try:
                    write(gen.take(BLOCK))
                except (BrokenPipeError, OSError, ValueError) as e:
                    err = f"{type(e).__name__}: {e}"
                    break
                sent[0] += BLOCK
                if args.rate:
                    next_t += BLOCK / args.rate
                    pause = next_t - now()
                    if pause > 0:
                        time.sleep(pause)
            if now() - last_prog >= 5:
                last_prog = now()
                log.write("progress", session=session, up_s=round(now() - t0, 1), sent=sent[0], verified=ver.verified,
                          path=info().get("path"), suite=info().get("suite"))
        # let the echo of what was sent arrive before judging the session
        settle = now() + 4
        while now() < settle and alive() and rt.is_alive() and ver.verified < sent[0]:
            time.sleep(0.05)
        stop.set()
        rc = close()
        i = info()
        gap = None if last_end is None or first_at[0] is None else round(first_at[0] - last_end, 2)
        last_end = now()
        log.write("session", session=session, rc=rc, up_s=round(now() - t0, 2), sent=sent[0], verified=ver.verified,
                  unechoed=sent[0] - ver.verified, mismatch_at=ver.mismatch_at, write_error=err, gap_since_prev_end_s=gap,
                  first_echo_s=None if first_at[0] is None else round(first_at[0] - t0, 3), **i)
        total["sent"] += sent[0]
        total["verified"] += ver.verified
        total["sessions"] += 1
        total["mismatch_sessions"] += 1 if ver.mismatch_at is not None else 0
        time.sleep(0.5)
    log.write("summary", label=label, elapsed_s=round(now() - (deadline - args.duration), 2), **total)


# --- pipe ---------------------------------------------------------------------------------------

def cmd_pipe_accept(args):
    log = Log(args.log, args.name)
    n = 0
    until = now() + args.duration
    while now() < until and not STOP.is_set():
        n += 1
        m = Member(args, f"{args.log}.{n:04d}.stderr")
        echoed = [0]

        def pump():
            try:
                while True:
                    chunk = m.proc.stdout.read(BLOCK)
                    if not chunk:
                        return
                    m.proc.stdin.write(chunk)
                    echoed[0] += len(chunk)
            except (BrokenPipeError, OSError):
                return

        threading.Thread(target=pump, daemon=True).start()
        why = "until"
        while now() < until and not STOP.is_set():
            if not m.alive():
                why = "exited"
                break
            if m.closed.is_set():
                why = "closed"
                break
            time.sleep(0.3)
        rc = m.stop()
        log.write("session", session=n, rc=rc, suite=m.suite, path=m.path, echoed=echoed[0], ended=why,
                  up_s=round(now() - m.started, 1), refused=m.refused)
        time.sleep(0.3)
    log.write("summary", sessions=n)


def cmd_pipe_drive(args):
    log = Log(args.log, args.name)
    holder = {}

    def open_session(session):
        m = Member(args, f"{args.log}.{session:04d}.stderr")
        if not m.ready.wait(timeout=args.open_timeout) or not m.alive() or m.opened_at is None:
            rc = m.stop()
            log.write("session", session=session, rc=rc, suite=m.suite, path=m.path, sent=0, verified=0, unechoed=0,
                      write_error="no session", refused=m.refused, up_s=round(now() - m.started, 1))
            return None
        holder["m"] = m

        def close():
            rc = m.stop()
            return rc

        return (lambda b: (m.proc.stdin.write(b), m.proc.stdin.flush()), lambda: m.proc.stdout.read(BLOCK), m.alive, close,
                lambda: {"suite": m.suite, "path": m.path, "agent_sent": m.sent, "agent_recv": m.recv})

    drive_loop(args, log, open_session, "pipe")


# --- forward ------------------------------------------------------------------------------------

def echo_server(host, port, stop, counters):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(64)
    srv.settimeout(0.5)

    def serve(conn):
        try:
            while True:
                chunk = conn.recv(BLOCK)
                if not chunk:
                    break
                conn.sendall(chunk)
                counters["echoed"] += len(chunk)
        except OSError:
            pass
        finally:
            conn.close()

    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        counters["connections"] += 1
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
    srv.close()


def supervise(args, log, kind, extra_env, until, members=None):
    """Keep one agent process up until `until`: the forward initiator reconnects inside one
    process, but an acceptor that exits (or an initiator that died) is started again. Logs every
    process end with its exit code (75 = the session reached its rekey limit)."""
    n = 0
    members = [] if members is None else members
    while now() < until and not STOP.is_set():
        n += 1
        m = Member(args, f"{args.log}.{n:04d}.stderr", extra_env)
        members.append(m)
        while now() < until and m.alive() and not STOP.is_set():
            time.sleep(0.3)
        rc = m.stop()
        log.write("process", role=kind, n=n, rc=rc, suite=m.suite, path=m.path, up_s=round(now() - m.started, 1),
                  refused=m.refused)
        if now() >= until or STOP.is_set():
            break
        time.sleep(0.5)
    return members


def cmd_fwd_accept(args):
    log = Log(args.log, args.name)
    stop = threading.Event()
    counters = {"connections": 0, "echoed": 0}
    threading.Thread(target=echo_server, args=("127.0.0.1", args.target_port, stop, counters), daemon=True).start()
    until = now() + args.duration
    supervise(args, log, "fwd-accept", {"CT_CHANNEL_FORWARD_ALLOW": f"127.0.0.1:{args.target_port}"}, until)
    stop.set()
    log.write("summary", **counters)


def cmd_fwd_drive(args):
    log = Log(args.log, args.name)
    until = now() + args.duration + 5
    holder = {"members": []}
    extra = {"CT_CHANNEL_FORWARD": f"127.0.0.1:{args.local_port}=127.0.0.1:{args.target_port}"}
    sup = threading.Thread(target=lambda: supervise(args, log, "fwd-drive", extra, until, holder["members"]), daemon=True)
    sup.start()

    def current():
        return holder["members"][-1] if holder["members"] else None

    def open_session(session):
        end = now() + args.open_timeout
        while now() < end:
            m = current()
            if m is not None and m.alive() and m.opened_at is not None:
                try:
                    s = socket.create_connection(("127.0.0.1", args.local_port), timeout=5)
                except OSError:
                    time.sleep(0.5)
                    continue
                s.settimeout(None)
                st = {"open": True}

                def read():
                    try:
                        c = s.recv(BLOCK)
                    except OSError:
                        c = b""
                    if not c:
                        st["open"] = False
                    return c

                def close():
                    st["open"] = False
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    s.close()
                    return 0

                def info(m=m):
                    return {"suite": m.suite, "path": m.path, "agent_sent": m.sent, "agent_recv": m.recv,
                            "agent_alive": m.alive()}

                return (s.sendall, read, lambda: st["open"], close, info)
            time.sleep(0.3)
        return None

    drive_loop(args, log, open_session, "forward")
    for m in holder["members"]:
        m.stop()


# --- MCP ----------------------------------------------------------------------------------------

def cmd_mcp_serve(args):
    log = Log(args.log, args.name)
    until = now() + args.duration
    supervise(args, log, "mcp-serve", {"CT_CHANNEL_SERVE": "1"}, until)
    log.write("summary")


def cmd_mcp_call(args):
    log = Log(args.log, args.name)
    until = now() + args.duration
    ok = bad = 0
    lat = []
    n = 0
    while n < args.calls and now() < until:
        n += 1
        env = {"CT_CHANNEL_CALL": "tools/call", "CT_CHANNEL_CALL_PARAMS": '{"name":"ping","arguments":{}}'}
        t0 = now()
        # a one-shot client: the member prints the reply on stdout and exits
        m = Member(args, f"{args.log}.{n:04d}.stderr", env)
        try:
            out = m.proc.stdout.read()
        except OSError:
            out = b""
        rc = m.stop()
        dt = now() - t0
        text = out.decode("utf-8", "replace").strip()
        good = rc == 0 and '"result"' in text and "error" not in text.split('"result"')[0]
        ok += good
        bad += not good
        if good:
            lat.append(dt)
        log.write("call", n=n, rc=rc, ok=good, seconds=round(dt, 3), suite=m.suite, path=m.path, reply=text[:160],
                  refused=m.refused)
        time.sleep(args.pause)
    lat.sort()
    p = lambda q: round(lat[min(len(lat) - 1, int(q * len(lat)))], 3) if lat else None
    log.write("summary", calls=n, ok=ok, failed=bad, p50_s=p(0.5), p95_s=p(0.95), max_s=p(0.999))


# --- many agents at once: the memory series -------------------------------------------------------

def cmd_swarm(args):
    """N agents of one role, each with its own channel (env files <dir>/<i>.env). For `accept` the
    agents echo, for `initiate` they send --rate bytes/s while the load phase runs. PSS, RSS and
    peak RSS per agent process are sampled in the idle phase (all sessions open, no traffic) and
    in the load phase."""
    log = Log(args.log, args.name)
    members = []
    threads = []
    sent = {}

    def run(i):
        a = argparse.Namespace(**vars(args))
        a.env_file = os.path.join(args.env_dir, f"{i}.env")
        a.state_dir = os.path.join(args.state_dir, str(i))
        m = Member(a, f"{args.log}.{i:03d}.stderr")
        members.append((i, m))
        if args.role == "accept":
            def pump():
                try:
                    while True:
                        c = m.proc.stdout.read(BLOCK)
                        if not c:
                            return
                        m.proc.stdin.write(c)
                except (BrokenPipeError, OSError):
                    return
            threading.Thread(target=pump, daemon=True).start()
        else:
            def sink():
                try:
                    while m.proc.stdout.read(BLOCK):
                        pass
                except OSError:
                    return
            threading.Thread(target=sink, daemon=True).start()

    for i in range(args.n):
        t = threading.Thread(target=run, args=(i,), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(args.stagger)
    for t in threads:
        t.join()
    # wait until every session is open (or the join window is over)
    end = now() + args.join_window
    while now() < end and sum(1 for _, m in members if m.opened_at) < args.n:
        time.sleep(0.5)
    open_n = sum(1 for _, m in members if m.opened_at)
    log.write("joined", wanted=args.n, open=open_n, dead=sum(1 for _, m in members if not m.alive()),
              refused=sum(1 for _, m in members if m.refused),
              paths=sorted({m.path for _, m in members if m.path}), suites=sorted({m.suite for _, m in members if m.suite}))

    def sample(phase):
        rows = [mem_of(m.proc.pid) for _, m in members if m.alive()]
        rows = [r for r in rows if "pss_kib" in r]
        if not rows:
            log.write("memory", phase=phase, processes=0)
            return
        pss = sorted(r["pss_kib"] for r in rows)
        hwm = sorted(r.get("hwm_kib", 0) for r in rows)
        log.write("memory", phase=phase, processes=len(rows), pss_kib_min=pss[0], pss_kib_median=pss[len(pss) // 2],
                  pss_kib_max=pss[-1], pss_kib_total=sum(pss), hwm_kib_median=hwm[len(hwm) // 2], hwm_kib_max=hwm[-1])

    time.sleep(args.idle_s / 2)
    sample("idle")
    time.sleep(args.idle_s / 2)
    sample("idle")
    # load: every initiator writes a stream; the acceptors echo it
    if args.role == "initiate" and args.rate:
        load_end = now() + args.load_s
        gens = {i: Gen(f"{args.seed}/{i}") for i, _ in members}
        last_sample = now()
        sampled_hwm = False
        while now() < load_end:
            t0 = now()
            for i, m in members:
                if m.alive() and m.opened_at:
                    try:
                        m.proc.stdin.write(gens[i].take(int(args.rate * 0.25)))
                        m.proc.stdin.flush()
                    except (BrokenPipeError, OSError):
                        pass
            if now() - last_sample >= args.load_s / 3 and not sampled_hwm:
                sample("load")
                last_sample = now()
            time.sleep(max(0.0, 0.25 - (now() - t0)))
        sample("load")
    else:
        time.sleep(args.load_s)
        sample("load")
    alive = sum(1 for _, m in members if m.alive())
    log.write("summary", n=args.n, alive_at_end=alive, still_open=sum(1 for _, m in members if m.opened_at and not m.closed.is_set()))
    for _, m in members:
        m.stop()


# --- processes by name (the edge in the core container) -----------------------------------------

def cmd_cp_proxy(args):
    """A TCP forwarder 127.0.0.1:<port> -> the control plane. The agent's grant re-check (forward
    sessions) only accepts https or http to a loopback host as the control plane's address."""
    lh, _, lp = args.listen.rpartition(":")
    th, _, tp = args.target.rpartition(":")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, int(lp)))
    srv.listen(64)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(BLOCK)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    while True:
        c, _ = srv.accept()
        try:
            u = socket.create_connection((th, int(tp)), timeout=5)
        except OSError:
            c.close()
            continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()


def cmd_proc(args):
    rows = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            comm = open(f"/proc/{d}/comm").read().strip()
        except OSError:
            continue
        if comm.startswith(args.name_prefix):
            rows.append({"pid": int(d), "comm": comm, **mem_of(int(d))})
    print(json.dumps(rows))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s, agent=True):
        s.add_argument("--name", default="node")
        s.add_argument("--log", required=True)
        s.add_argument("--duration", type=float, default=30)
        if agent:
            s.add_argument("--agent", default="/bin-topo/ct-agent")
            s.add_argument("--env-file", required=True)
            s.add_argument("--state-dir", required=True)

    def traffic(s):
        s.add_argument("--rate", type=int, default=0, help="bytes per second, 0 = as fast as the echo allows")
        s.add_argument("--max-bytes", type=int, default=0, help="stop after this many verified bytes, 0 = until --duration")
        s.add_argument("--seed", default="topo")
        s.add_argument("--open-timeout", type=float, default=60)
        s.add_argument("--max-failed-opens", type=int, default=20)

    s = sub.add_parser("pipe-accept"); common(s); s.set_defaults(func=cmd_pipe_accept)
    s = sub.add_parser("pipe-drive"); common(s); traffic(s); s.set_defaults(func=cmd_pipe_drive)
    s = sub.add_parser("fwd-accept"); common(s); s.add_argument("--target-port", type=int, default=9000); s.set_defaults(func=cmd_fwd_accept)
    s = sub.add_parser("fwd-drive"); common(s); traffic(s)
    s.add_argument("--target-port", type=int, default=9000); s.add_argument("--local-port", type=int, default=7100)
    s.set_defaults(func=cmd_fwd_drive)
    s = sub.add_parser("mcp-serve"); common(s); s.set_defaults(func=cmd_mcp_serve)
    s = sub.add_parser("mcp-call"); common(s)
    s.add_argument("--calls", type=int, default=10); s.add_argument("--pause", type=float, default=0.5)
    s.set_defaults(func=cmd_mcp_call)
    s = sub.add_parser("swarm"); common(s, agent=False)
    s.add_argument("--agent", default="/bin-topo/ct-agent")
    s.add_argument("--role", choices=["accept", "initiate"], required=True)
    s.add_argument("--n", type=int, required=True)
    s.add_argument("--env-dir", required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--env-file", default="")
    s.add_argument("--stagger", type=float, default=0.3)
    s.add_argument("--join-window", type=float, default=120)
    s.add_argument("--idle-s", type=float, default=12)
    s.add_argument("--load-s", type=float, default=20)
    s.add_argument("--rate", type=int, default=65536)
    s.add_argument("--seed", default="topo")
    s.set_defaults(func=cmd_swarm)
    s = sub.add_parser("cp-proxy"); s.add_argument("--listen", required=True); s.add_argument("--target", required=True)
    s.set_defaults(func=cmd_cp_proxy)
    s = sub.add_parser("proc"); s.add_argument("--name-prefix", required=True); s.set_defaults(func=cmd_proc)
    args = p.parse_args()
    signal.signal(signal.SIGTERM, _end_all)
    signal.signal(signal.SIGINT, _end_all)
    args.func(args)


if __name__ == "__main__":
    main()
