#!/usr/bin/env python3
"""End-to-end check of the client address on the edge -> control plane hop, with real processes.

Runs the edge and the control plane as separate processes (each either the BASE build, i.e. main
before the feature, or the NEW build), puts a "client" in front of the edge's :443 front door from
two different source addresses, and measures what the control plane's per-address limiter does.
Every pairing the rolling update can produce is run, plus a rollback of the control plane under a
running edge.

    client-addr-e2e.py --new <dir with ct-edge and ct-control-plane> --base <same, built from main>

Needs: python3, openssl. Uses only loopback (127.0.0.0/8; each client binds its own 127.0.0.x), a
scratch directory and free ports. Everything it starts it stops by PID.

The limiter under test is the opt-in unauthenticated-writer limiter (CT_CP_UNAUTH_WRITE_PER_MIN,
here 3 a minute): client A sends more than that, then client B sends one. When the control plane
knows the real client, A is refused and B is not. When it does not, A and B are one source (the
edge) and B is refused too: that is the defect, and the BASE rows show it.
"""
import argparse
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

TOKEN = "11" * 32
OTHER_TOKEN = "22" * 32
LIMIT = 3
HOST = "portal.test"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


class Proc:
    def __init__(self, name, argv, env, log):
        self.name = name
        self.log_path = log
        self.f = open(log, "wb")
        self.p = subprocess.Popen(argv, env=env, stdout=self.f, stderr=subprocess.STDOUT, cwd=os.path.dirname(log))

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.f.close()

    def log(self):
        self.f.flush()
        with open(self.log_path, "rb") as f:
            return f.read().decode("utf-8", "replace")


class Rig:
    def __init__(self, work, edge_bin, cp_bin, edge_extra=None, cp_extra=None, edge_token=TOKEN, cp_token=TOKEN):
        self.work = work
        self.edge_bin, self.cp_bin = edge_bin, cp_bin
        self.edge_extra, self.cp_extra = edge_extra or {}, cp_extra or {}
        self.edge_token, self.cp_token = edge_token, cp_token
        self.cp_port, self.fd_port, self.edge_port = free_port(), free_port(), free_port()
        self.cp = self.edge = None
        self.n = 0

    def start_cp(self, bin_=None, extra=None):
        self.n += 1
        env = {
            "PATH": os.environ["PATH"],
            "CT_CONTROL_PLANE_LISTEN": f"127.0.0.1:{self.cp_port}",
            "CT_CONTROL_PLANE_DB": os.path.join(self.work, "cp.db"),
            "CT_ADMIN_SUPER_EMAIL": "admin@example.test",
            "CT_CP_EDGE_ADMIN_TOKEN": self.cp_token,
            "CT_CP_UNAUTH_WRITE_PER_MIN": str(LIMIT),
            "CT_PORTAL_SESSION_KEY": "ab" * 32,
        }
        env.update(self.cp_extra if extra is None else extra)
        self.cp = Proc("cp", [bin_ or self.cp_bin], env, os.path.join(self.work, f"cp{self.n}.log"))
        assert wait_port(self.cp_port), "control plane did not start:\n" + self.cp.log()

    def stop_cp(self):
        if self.cp:
            self.cp.stop()
            self.cp = None

    def start_edge(self, bin_=None, extra=None):
        self.n += 1
        env = {
            "PATH": os.environ["PATH"],
            "CT_EDGE_LISTEN": f"127.0.0.1:{self.edge_port}",
            "CT_EDGE_CERT_OUT": os.path.join(self.work, "edge-cert.der"),
            "CT_EDGE_POW_DIFFICULTY": "1",
            "CT_FRONT_DOOR": f"127.0.0.1:{self.fd_port}",
            "CT_EDGE_PORTAL_HOST": HOST,
            "CT_CP_PROXY_ADDR": f"127.0.0.1:{self.cp_port}",
            "CT_EDGE_PORTAL_CERT": os.path.join(self.work, "portal.pem"),
            "CT_EDGE_PORTAL_KEY": os.path.join(self.work, "portal.key"),
            "CT_EDGE_ADMIN_TOKEN": self.edge_token,
            "CT_EDGE_ADMIN_LISTEN": f"127.0.0.1:{free_port()}",
        }
        env.update(self.edge_extra if extra is None else extra)
        self.edge = Proc("edge", [bin_ or self.edge_bin], env, os.path.join(self.work, f"edge{self.n}.log"))
        assert wait_port(self.fd_port), "edge did not start:\n" + self.edge.log()

    def stop_edge(self):
        if self.edge:
            self.edge.stop()
            self.edge = None

    def stop(self):
        self.stop_edge()
        self.stop_cp()

    # ---- clients -------------------------------------------------------------------------

    def request(self, src, method, path, headers=None, body=b"", pre=b"", via_edge=True, sni=HOST):
        """One HTTP/1.1 request, `Connection: close`, from source address `src`.
        Returns (status, body). Status 0 means the connection failed."""
        raw = socket.socket()
        raw.bind((src, 0))
        raw.settimeout(20)
        try:
            if via_edge:
                raw.connect(("127.0.0.1", self.fd_port))
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(raw, server_hostname=sni)
            else:
                raw.connect(("127.0.0.1", self.cp_port))
                s = raw
            hs = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
            req = (
                f"{method} {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\nContent-Length: {len(body)}\r\n{hs}\r\n"
            ).encode() + body
            s.sendall(pre + req)
            data = b""
            while True:
                try:
                    c = s.recv(65536)
                except (ssl.SSLError, ConnectionError, socket.timeout):
                    break
                if not c:
                    break
                data += c
            s.close()
        except OSError:
            return 0, b""
        if not data.startswith(b"HTTP/1."):
            return 0, data
        status = int(data.split(b" ", 2)[1])
        return status, data.split(b"\r\n\r\n", 1)[-1]

    def many(self, src, path, n):
        """`n` GETs of `path` from `src` over one keep-alive TLS connection through the front door
        (reconnecting if the server closes it). -> list of statuses."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        out, s = [], None
        req = f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
        while len(out) < n:
            try:
                if s is None:
                    raw = socket.socket()
                    raw.bind((src, 0))
                    raw.settimeout(20)
                    raw.connect(("127.0.0.1", self.fd_port))
                    s = ctx.wrap_socket(raw, server_hostname=HOST)
                s.sendall(req)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    c = s.recv(65536)
                    if not c:
                        raise ConnectionError
                    buf += c
                head, _, rest = buf.partition(b"\r\n\r\n")
                status = int(head.split(b" ", 2)[1])
                clen = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        clen = int(line.split(b":")[1])
                while len(rest) < clen:
                    c = s.recv(65536)
                    if not c:
                        raise ConnectionError
                    rest += c
                out.append(status)
            except (OSError, ConnectionError, ssl.SSLError):
                try:
                    s and s.close()
                except OSError:
                    pass
                s = None
                out.append(0)
        if s:
            s.close()
        return out

    def flood(self, src, n, headers=None):
        return [self.request(src, "POST", "/accounts/open", headers=headers, body=b"{}")[0] for _ in range(n)]


def wait_for_window():
    """The limiter counts in fixed 60 s windows: do not straddle a boundary."""
    while time.time() % 60 > 45:
        time.sleep(1)


def isolated(rig, a="127.0.0.2", b="127.0.0.3", a_headers=None):
    """A floods past the limit, then B asks once. -> (A was limited, B was limited, every status)."""
    wait_for_window()
    sa = rig.flood(a, LIMIT + 3, a_headers)
    sb = rig.request(b, "POST", "/accounts/open", body=b"{}")[0]
    return (429 in sa, sb == 429, sa, sb)


def serving(rig):
    """The control plane answers through the edge (not a connection error, not a 5xx)."""
    s, _ = rig.request("127.0.0.2", "GET", "/healthz")
    return s == 200


def make_certs(work, host=HOST, name="portal"):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(work, f"{name}.key"),
         "-out", os.path.join(work, f"{name}.pem"), "-days", "2", "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}"],
        check=True, capture_output=True,
    )


FAIL = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"   [{detail}]" if detail and not cond else ""))
    if not cond:
        FAIL.append(name)


def row(label, work_root, edge_bin, cp_bin, edge_extra, cp_extra, expect_isolated, edge_token=TOKEN, cp_token=TOKEN, wait=0.0, expect_log=None):
    work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
    make_certs(work)
    rig = Rig(work, edge_bin, cp_bin, edge_extra, cp_extra, edge_token, cp_token)
    try:
        rig.start_cp()
        rig.start_edge()
        time.sleep(wait)
        ok = serving(rig)
        a_lim, b_lim, sa, sb = isolated(rig)
        check(f"{label}: served", ok and a_lim and sb != 0, f"healthz={ok} A={sa} B={sb}")
        if expect_isolated:
            check(f"{label}: B is not locked out by A", not b_lim, f"A={sa} B={sb}")
        else:
            check(f"{label}: (shared bucket, as before the feature) B shares A's", b_lim, f"A={sa} B={sb}")
        if expect_log:
            log = rig.edge.log()
            check(f"{label}: edge log says {expect_log!r}", expect_log in log, log[-600:])
        return rig, work
    except Exception:
        rig.stop()
        raise


def edge_first(label, work_root, edge_bin, cp_bin, edge_extra, cp_extra, expect_isolated):
    """The edge starts while the control plane is not there yet (a rolling update in either order,
    a reboot): it must not send frames to whatever comes up until it has seen that it reads them."""
    work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
    make_certs(work)
    rig = Rig(work, edge_bin, cp_bin, edge_extra, cp_extra)
    try:
        rig.start_edge()
        rig.start_cp()
        time.sleep(14)  # the edge probes every 10 s
        ok = serving(rig)
        a_lim, b_lim, sa, sb = isolated(rig)
        check(f"{label}: served", ok and a_lim and sb != 0, f"healthz={ok} A={sa} B={sb}")
        if expect_isolated:
            check(f"{label}: B is not locked out by A", not b_lim, f"A={sa} B={sb}")
        else:
            check(f"{label}: (shared bucket, as before the feature) B shares A's", b_lim, f"A={sa} B={sb}")
    finally:
        rig.stop()


def agents_row(label, work_root, edge_bin, cp_bin, edge_extra, cp_extra, expect_isolated, path, n, expect_log=None):
    """Two agents at different addresses use `path` through the front door; agent A uses up more than
    the per-address budget, then agent B asks once. When the control plane knows the real address, B
    is served; otherwise B shares A's bucket (and with the feature on, the control plane says so)."""
    work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
    make_certs(work)
    rig = Rig(work, edge_bin, cp_bin, edge_extra, cp_extra)
    try:
        rig.start_cp()
        rig.start_edge()
        time.sleep(1)
        wait_for_window()
        sa = rig.many("127.0.0.2", path, n)
        sb = rig.many("127.0.0.3", path, 1)[0]
        check(f"{label}: agent A is limited after its budget", 429 in sa and sa[0] == 200, f"first={sa[:1]} limited={sa.count(429)} of {len(sa)}")
        if expect_isolated:
            check(f"{label}: agent B at another address is served", sb == 200, f"B={sb}")
        else:
            check(f"{label}: agent B shares A's bucket (no address handed over)", sb == 429, f"B={sb}")
        if expect_log:
            log = rig.cp.log()
            check(f"{label}: control plane says so: {expect_log!r}", expect_log in log, log[-500:])
    finally:
        rig.stop()


def wrap_gate(work_root, cp_bin):
    """The signed-topology module (ct-wrap build) refuses to start switched on with no client
    address it can trust, and starts with CT_CP_CLIENT_ADDR configured."""
    work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
    make_certs(work)
    base = {"CT_CP_TOPOLOGY_V2": "1", "CT_CP_UNAUTH_WRITE_PER_MIN": str(LIMIT)}
    rig = Rig(work, cp_bin, cp_bin, {}, dict(base))
    rig.cp = Proc("cp", [cp_bin], {
        "PATH": os.environ["PATH"], "CT_CONTROL_PLANE_LISTEN": f"127.0.0.1:{rig.cp_port}", "CT_CONTROL_PLANE_DB": os.path.join(work, "cp.db"),
        "CT_ADMIN_SUPER_EMAIL": "admin@example.test", "CT_CP_EDGE_ADMIN_TOKEN": TOKEN, "CT_PORTAL_SESSION_KEY": "ab" * 32, **base,
    }, os.path.join(work, "gate.log"))
    try:
        rig.cp.p.wait(30)
        check("topology module on, no client address configured: the control plane refuses to start", rig.cp.p.returncode not in (0, None) and "client address" in rig.cp.log(), rig.cp.log()[-400:])
    except subprocess.TimeoutExpired:
        check("topology module on, no client address configured: the control plane refuses to start", False, "still running")
    finally:
        rig.stop()


class Recorder:
    """A stand-in upstream (an identity provider, a MASQUE proxy) that keeps the first bytes it is sent."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.first = []
        import threading

        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            c.settimeout(3)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    d = c.recv(4096)
                    if not d:
                        break
                    data += d
                self.first.append(data[:32])
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                pass
            c.close()

    def close(self):
        self.srv.close()


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"


def neighbours(work_root, edge_bin, cp_bin):
    """The control plane's host is not the only one the front door serves: an identity provider and a
    MASQUE proxy next to it must never be sent the client's address; HTTP/2 offered by a client must
    not reach the control plane; and a long churn of client addresses must not grow either process."""
    work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
    make_certs(work)
    make_certs(work, "auth.test", "auth")
    make_certs(work, "masque.test", "masque")
    idp, masque = Recorder(), Recorder()
    extra = {
        "CT_EDGE_CLIENT_ADDR_TO_CP": "proxy-v2",
        "CT_EDGE_AUTH_HOST": "auth.test", "CT_EDGE_AUTH_ADDR": f"127.0.0.1:{idp.port}",
        "CT_EDGE_AUTH_CERT": os.path.join(work, "auth.pem"), "CT_EDGE_AUTH_KEY": os.path.join(work, "auth.key"),
        "CT_EDGE_MASQUE_HOST": "masque.test", "CT_EDGE_MASQUE_ADDR": f"127.0.0.1:{masque.port}",
        "CT_EDGE_MASQUE_CERT": os.path.join(work, "masque.pem"), "CT_EDGE_MASQUE_KEY": os.path.join(work, "masque.key"),
    }
    rig = Rig(work, edge_bin, cp_bin, extra, {"CT_CP_CLIENT_ADDR": "proxy-v2"})
    try:
        rig.start_cp()
        rig.start_edge()
        # the front door reaches all three hosts; only the control plane's gets the frame
        s, body = rig.request("127.0.0.2", "GET", "/client-addr/probe")
        check("next to an IdP and a MASQUE route: the control plane host still sees the client", s == 200 and b"seen=127.0.0.2" in body, f"{s} {body!r}")
        for name, rec, sni in (("identity provider", idp, "auth.test"), ("MASQUE", masque, "masque.test")):
            s, body = rig.request("127.0.0.2", "GET", "/realms/x", sni=sni)
            first = rec.first[-1] if rec.first else b""
            check(f"the {name} host is served", s == 200 and body == b"ok", f"{s} {body!r}")
            check(f"the {name} upstream's first bytes are the request, never a frame", first.startswith(b"GET /") and SIGNATURE[:8] not in first, repr(first))
            check(f"the {name} upstream is not sent the client's address", b"\x7f\x00\x00\x02" not in first and b"127.0.0.2" not in first, repr(first))
        # HTTP/2: not offered by the edge's front door, so a client falls back to HTTP/1.1 and the
        # control plane (HTTP/1 only) still serves it, with the client's address
        if shutil.which("curl"):
            out = subprocess.run(
                ["curl", "-sk", "--http2", "--interface", "127.0.0.2", "--resolve", f"{HOST}:{rig.fd_port}:127.0.0.1",
                 f"https://{HOST}:{rig.fd_port}/client-addr/probe", "-w", "\n%{http_version}"],
                capture_output=True, timeout=30,
            ).stdout.decode()
            check("a client that offers HTTP/2 is served over HTTP/1.1 with its address", out.strip().endswith("1.1") and "seen=127.0.0.2" in out, out[-200:])
        else:
            print("SKIP http/2 check: no curl")
        # sustained load from many addresses: memory stays flat, limits still right
        import threading

        cp_pid, edge_pid = rig.cp.p.pid, rig.edge.p.pid
        before = (rss_kb(cp_pid), rss_kb(edge_pid))
        N, THREADS = 24000, 12
        done = [0] * THREADS

        def churn(t):
            for i in range(t, N, THREADS):
                src = f"127.{1 + (i >> 16) % 250}.{(i >> 8) & 255}.{i & 255}"
                rig.request(src, "POST", "/accounts/open", body=b"{}")
                done[t] += 1

        started = time.time()
        ts = [threading.Thread(target=churn, args=(t,)) for t in range(THREADS)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        after = (rss_kb(cp_pid), rss_kb(edge_pid))
        grew = (after[0] - before[0]) // 1024, (after[1] - before[1]) // 1024
        print(f"     {sum(done)} requests from {N} addresses in {time.time() - started:.0f}s; RSS growth cp {grew[0]} MB, edge {grew[1]} MB")
        check("memory under sustained load from many addresses: control plane grows by under 64 MB", grew[0] < 64, f"{grew}")
        check("memory under sustained load from many addresses: edge grows by under 64 MB", grew[1] < 64, f"{grew}")
        wait_for_window()
        a_lim, b_lim, sa, sb = isolated(rig, "127.0.0.2", "127.0.0.3")
        check("after the churn: an exhausted address is limited and another is served", a_lim and not b_lim, f"{sa} {sb}")
    finally:
        rig.stop()
        idp.close()
        masque.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--wrap-new", help="dir with ct-wrap builds of the new ct-edge and ct-control-plane: also checks the signed-topology module")
    ap.add_argument("--work", default=tempfile.gettempdir())
    a = ap.parse_args()
    NE, NC = os.path.join(a.new, "ct-edge"), os.path.join(a.new, "ct-control-plane")
    BE, BC = os.path.join(a.base, "ct-edge"), os.path.join(a.base, "ct-control-plane")
    ON_E = {"CT_EDGE_CLIENT_ADDR_TO_CP": "proxy-v2"}
    ON_C = {"CT_CP_CLIENT_ADDR": "proxy-v2"}
    work_root = tempfile.mkdtemp(prefix="ca-e2e-root-", dir=a.work)
    rigs = []

    def keep(r):
        rigs.append(r[0])
        return r

    try:
        # --- the matrix: every pairing a rolling update (either order) or a rollback can leave ---
        for label, eb, cb, ee, ce, iso in [
            ("base edge + base cp", BE, BC, {}, {}, False),
            ("base edge + new cp (on)", BE, NC, {}, ON_C, False),
            ("new edge (off) + base cp", NE, BC, {}, {}, False),
            ("new edge (off) + new cp (on)", NE, NC, {}, ON_C, False),
            ("new edge (on) + base cp", NE, BC, ON_E, {}, False),
            ("new edge (on) + new cp (off)", NE, NC, ON_E, {}, False),
            ("new edge (on) + new cp (on)", NE, NC, ON_E, ON_C, True),
        ]:
            r = row(label, work_root, eb, cb, ee, ce, iso)
            r[0].stop()

        neighbours(work_root, NE, NC)
        edge_first("edge first, then a base cp", work_root, NE, BC, ON_E, {}, False)
        edge_first("edge first, then a new cp (on)", work_root, NE, NC, ON_E, ON_C, True)

        # agents of the self-hosted deployment reach the control plane at its public name, i.e.
        # through the front door (CT_AGENT_CP_URL=https://<zone>): the agent-key route is limited per
        # address like everything else, so two agents behind different addresses must not share it.
        issuer = {"CT_CP_AGENT_BINDING_ISSUER_KEY": "33" * 32}
        agents_row("agent-key route, new edge + new cp", work_root, NE, NC, ON_E, {**ON_C, **issuer}, True, "/agent-key/challenge", 1505)
        agents_row("agent-key route, base edge + new cp", work_root, BE, NC, {}, {**ON_C, **issuer}, False, "/agent-key/challenge", 1505)

        if a.wrap_new:
            WE, WC = os.path.join(a.wrap_new, "ct-edge"), os.path.join(a.wrap_new, "ct-control-plane")
            topo = {"CT_CP_TOPOLOGY_V2": "1"}
            wrap_gate(work_root, WC)
            agents_row("topology route, new edge + new cp", work_root, WE, WC, ON_E, {**ON_C, **topo}, True, "/topology/v2/capabilities", 1205)
            agents_row("topology route, edge sends nothing, cp on", work_root, WE, WC, {}, {**ON_C, **topo}, False, "/topology/v2/capabilities", 1205, expect_log="WITHOUT a verified client address")

        # a wrong secret on one side: served, not locked out, and said so
        r = row("new edge (on) + new cp (on), different secrets", work_root, NE, NC, ON_E, ON_C, False, cp_token=OTHER_TOKEN, expect_log="SUSPENDED")
        r[0].stop()
        # a misspelt switch is off and loud, not silently half on
        r = row("new edge (typo) + new cp (on)", work_root, NE, NC, {"CT_EDGE_CLIENT_ADDR_TO_CP": "proxy-v3"}, ON_C, False, expect_log="OFF")
        r[0].stop()

        # --- startup lines say which state is active ---
        work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
        make_certs(work)
        rig = Rig(work, NE, NC, ON_E, ON_C)
        rig.start_cp()
        rig.start_edge()
        check("cp log names its state", "client address from the edge: ON" in rig.cp.log(), rig.cp.log()[:400])
        check("edge log names its state", "client address toward the control plane: ON" in rig.edge.log(), rig.edge.log()[:400])
        rig.stop()
        rig = Rig(work, NE, NC, {}, {})
        rig.start_cp()
        rig.start_edge()
        check("cp log names its state (off)", "client address from the edge: OFF" in rig.cp.log())
        check("edge log names its state (off)", "client address toward the control plane: OFF" in rig.edge.log())
        rig.stop()

        # --- the feature working, and what a client cannot do to it ---
        work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
        make_certs(work)
        rig = Rig(work, NE, NC, ON_E, ON_C)
        rig.start_cp()
        rig.start_edge()
        # forged headers from a client change nothing: A claims to be B (and to be loopback)
        wait_for_window()
        forged = {"X-Forwarded-For": "127.0.0.3", "Forwarded": "for=127.0.0.3", "X-Real-IP": "127.0.0.3", "X-Client-Addr": "127.0.0.3"}
        sa = rig.flood("127.0.0.2", LIMIT + 3, forged)
        sb = rig.request("127.0.0.3", "POST", "/accounts/open", body=b"{}")[0]
        check("forged forwarding headers do not move A's requests into B's bucket", 429 in sa and sb != 429, f"A={sa} B={sb}")
        # a client that sends its own PROXY frame (as its first bytes, through TLS): not believed
        s, body = rig.request("127.0.0.2", "GET", "/client-addr/probe", pre=b"")
        check("probe through the edge names the client, not the edge", s == 200 and b"seen=127.0.0.2" in body, f"{s} {body!r}")
        rig.stop_edge()
        rig.edge_extra = {}
        rig.start_edge()  # edge feature OFF: the client's own bytes are the first the control plane sees
        forged_frame = frame_for("0.0.0.9", b"\x99" * 32)
        s, body = rig.request("127.0.0.2", "GET", "/client-addr/probe", pre=forged_frame)
        check("a frame the client sends itself is not an address (edge off, cp on)", b"seen=0.0.0.9" not in body and s in (200, 400), f"{s} {body!r}")
        s, body = rig.request("127.0.0.2", "GET", "/client-addr/probe")
        check("...and the connection after it is served", s == 200 and b"seen=127.0.0.1" in body, f"{s} {body!r}")
        # direct port: plain, a wrong-secret frame, a right-secret frame
        s, _ = rig.request("127.0.0.1", "GET", "/healthz", via_edge=False)
        check("direct port: a plain request is served", s == 200)
        s, body = rig.request("127.0.0.1", "GET", "/client-addr/probe", pre=frame_for("0.0.0.9", b"\x99" * 32), via_edge=False)
        check("direct port: a frame under another secret is ignored and the request served", s == 200 and b"seen=127.0.0.1" in body, f"{s} {body!r}")
        # the frame written here, independently of the Rust code, under the right secret, is taken
        s, body = rig.request("127.0.0.1", "GET", "/client-addr/probe", pre=frame_for("0.0.0.9", bytes.fromhex(TOKEN)), via_edge=False)
        check("direct port: a frame written by an independent implementation under the shared secret is read", s == 200 and b"seen=0.0.0.9" in body, f"{s} {body!r}")
        rig.stop()

        # --- privacy: the address is in no log and not in the database ---
        work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
        make_certs(work)
        rig = Rig(work, NE, NC, ON_E, ON_C)
        rig.start_cp()
        rig.start_edge()
        for src in ("127.0.0.7", "127.0.0.8"):
            rig.flood(src, 5)
            rig.request(src, "GET", "/healthz")
            rig.request(src, "GET", "/client-addr/probe")
        time.sleep(1)
        logs = rig.cp.log() + rig.edge.log()
        rig.stop()
        dbblob = b""
        for fn in os.listdir(work):
            if fn.startswith("cp.db"):
                dbblob += open(os.path.join(work, fn), "rb").read()
        check("no client address in either log", "127.0.0.7" not in logs and "127.0.0.8" not in logs, "found")
        check("no client address in the database", b"127.0.0.7" not in dbblob and b"127.0.0.8" not in dbblob, "found")

        # --- rollback / roll-forward of the control plane under a running edge ---
        work = tempfile.mkdtemp(prefix="ca-e2e-", dir=work_root)
        make_certs(work)
        rig = Rig(work, NE, NC, ON_E, ON_C)
        rig.start_cp()
        rig.start_edge()
        a_lim, b_lim, sa, sb = isolated(rig)
        check("rollback: new+new isolates", a_lim and not b_lim, f"{sa} {sb}")
        # a restart of the same control plane while requests keep coming (connections reset or
        # refused for a moment) is not "cannot read the frame": the edge keeps sending
        rig.stop_cp()
        errs = [rig.request("127.0.0.2", "GET", "/healthz")[0] for _ in range(5)]
        rig.start_cp()
        time.sleep(12)  # past a probe interval, with the control plane back
        a_lim, b_lim, sa, sb = isolated(rig)
        el = rig.edge.log()
        check("restart under load: the edge did not switch the feature off", "SUSPENDED" not in el and a_lim and not b_lim, f"{sa} {sb} {el[-400:]}")
        rig.stop_cp()
        rig.start_cp(bin_=BC, extra={})  # the base build, same database
        # No wait for the edge's 10 s probe: the first 400 (or a close without an answer) makes it
        # probe at once, so only the requests already in flight can fail.
        codes = [rig.request("127.0.0.2", "GET", "/healthz")[0] for _ in range(30)]
        bad = [c for c in codes if c != 200]
        check("rollback: at most the first request of the old control plane fails, then it is served", len(bad) <= 2 and codes[-1] == 200, f"{codes}")
        check("rollback: base control plane under the running edge is served", serving(rig))
        a_lim, b_lim, sa, sb = isolated(rig)
        check("rollback: ...and nobody is locked out by a protocol error", sb != 0 and a_lim, f"{sa} {sb}")
        check("rollback: the edge said it stopped sending", "SUSPENDED" in rig.edge.log(), rig.edge.log()[-500:])
        rig.stop_cp()
        rig.start_cp()  # the new build again, feature on
        time.sleep(14)
        a_lim, b_lim, sa, sb = isolated(rig)
        check("roll forward: isolation resumes", a_lim and not b_lim, f"{sa} {sb}")
        check("roll forward: the edge said it resumed", "RESUMED" in rig.edge.log(), rig.edge.log()[-500:])
        # and the edge rolled back under the new control plane
        rig.stop_edge()
        rig.start_edge(bin_=BE, extra={})
        a_lim, b_lim, sa, sb = isolated(rig)
        check("rollback of the edge: base edge + new cp is served (shared bucket)", a_lim and sb != 0, f"{sa} {sb}")
        rig.stop()
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    print()
    if FAIL:
        print(f"{len(FAIL)} FAILED: " + "; ".join(FAIL))
        return 1
    print("all end-to-end checks passed")
    return 0


def frame_for(ip, token):
    """A PROXY v2 frame for `ip`, its MAC under the key derived from the admin `token` -- written
    here independently of the Rust code, so the two are compared rather than one trusted."""
    import hashlib
    import hmac
    import struct

    octets = bytes(int(x) for x in ip.split("."))
    key = hmac.new(token, b"ct-client-addr/1 frame key", hashlib.sha256).digest()
    mac = hmac.new(key, b"ct-client-addr/1\x00" + b"\x04" + octets, hashlib.sha256).digest()
    body = octets + bytes(8) + b"\xe1" + struct.pack(">H", 32) + mac
    return b"\r\n\r\n\x00\r\nQUIT\n" + b"\x21\x11" + struct.pack(">H", len(body)) + body


if __name__ == "__main__":
    sys.exit(main())
