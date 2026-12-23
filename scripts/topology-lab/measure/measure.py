#!/usr/bin/env python3
"""Measurement of profile `mesh-pq` through the edge: the cells of AP-09, run on one Docker host.

Runs on the host that has Docker; the lab (lab.sh) is an isolated network with a core container
(control plane + one edge) and two member containers. Every cell is a real channel: both members
are `ct-agent channel` processes, admitted by the edge with a grant v1, with the peer-grant check
on and each member pinned to its partner's holder. A cell is one combination of

  kind   pipe | mcp | forward
  path   direct | relay (QUIC relay) | front-door (the :443 front door, no UDP rung)
  edge   plain (built without feature ct-wrap) | wrap (built with it)       -- fixed per lab run
  mode   classic (CT_MESH_E2E unset)  |  pq-required (profile mesh-pq)

and its verdict says what happened, with the evidence the cell collected. The classic cell of the
same kind, path and edge is the positive control of the pq-required cell: if it fails, the pq cell
is `inconclusive`, never `fail`. The negative cells show that the rig can tell a refused session
from an accepted one.

  measure.py matrix  --edge plain|wrap --out DIR      kinds x paths x modes (+ negative cells)
  measure.py limits  --edge ... --out DIR             1 GiB and the time limit of ct-e2e/1
  measure.py memory  --edge ... --out DIR             memory per channel process at 1, 10, 50
  measure.py cell    --kind K --path P --mode M ...   one cell (for a re-run)

Everything a run writes goes under --out: one directory per cell with the member logs (stderr of
every agent, JSON lines of the drivers), the evidence and `cell.json`. Keys, grants and ML-KEM key
files live in `<cell>/secrets` while the cell runs and are removed when it ends.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = "/repo/scripts/topology-lab/measure/node.py"
PROVISION = "/repo/scripts/channel-ops/provision-link-channel.sh"
LAB = os.environ.get("LAB_ID", "")
P = "topo-ap09" + (f"-{LAB}" if LAB else "")
CORE_IP = os.environ.get("CORE_IP", "203.0.113.2")
A_IP = os.environ.get("A_IP", "203.0.113.20")
B_IP = os.environ.get("B_IP", "203.0.113.21")
AGENT = "/bin-topo/ct-agent"
SUITE_PQ = "ct-e2e/1"
SUITE_CLASSIC = "noise-ik"
GIB = 1 << 30

KINDS = ["pipe", "mcp", "forward"]
PATHS = ["direct", "relay", "front-door"]


def now():
    return time.time()


def sh(cmd, check=True, timeout=300, inp=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=inp)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:6])}... failed ({r.returncode}): {r.stderr.strip()[:400]}")
    return r


def dx(container, *args, envfile=None, timeout=120, check=True, inp=None):
    cmd = ["docker", "exec", "-i"]
    if envfile:
        cmd += ["--env-file", envfile]
    return sh(cmd + [f"{P}-{container}", *args], check=check, timeout=timeout, inp=inp)


def dx_bg(container, *args):
    """A node command in a member container, as a child process of this script."""
    return subprocess.Popen(["docker", "exec", "-i", f"{P}-{container}", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)


def read_jsonl(path):
    rows = []
    try:
        for line in open(path):
            line = line.strip()
            if line.startswith("{"):
                rows.append(json.loads(line))
    except OSError:
        pass
    return rows


def net_counters():
    """Bytes the core container's interface carried since the container started: the independent
    evidence of the path (a direct session leaves the core almost untouched, a relayed one does not)."""
    out = dx("core", "cat", "/proc/net/dev").stdout
    for line in out.splitlines():
        if line.strip().startswith("eth0:"):
            f = line.split(":", 1)[1].split()
            return {"rx_bytes": int(f[0]), "tx_bytes": int(f[8])}
    return {"rx_bytes": 0, "tx_bytes": 0}


def edge_proc():
    out = dx("core", "python3", NODE, "proc", "--name-prefix", "ct-edge").stdout
    rows = json.loads(out or "[]")
    return rows[0] if rows else {}


def reset_members():
    """Clean slate: no agent process of an earlier cell stays behind (the members' PID 1 is sleep).
    Each member then gets a loopback forwarder to the control plane (see node.py cp-proxy)."""
    sh(["docker", "restart", "-t", "1", f"{P}-a", f"{P}-b"], timeout=60)
    for n in ("a", "b"):
        sh(["docker", "exec", "-d", f"{P}-{n}", "python3", NODE, "cp-proxy", "--listen", "127.0.0.1:8081", "--target", f"{CORE_IP}:8081"])
    time.sleep(0.5)


# --- identities, grants, mesh-pq descriptors -------------------------------------------------------

def parse_exports(text):
    env = {}
    for line in text.splitlines():
        if line.startswith("export "):
            k, _, v = line[len("export "):].partition("=")
            env[k.strip()] = v.strip().strip("'\"")
    return env


def write_env(path, env):
    old = os.umask(0o077)
    try:
        with open(path, "w") as f:
            for k, v in env.items():
                f.write(f"{k}={v}\n")
    finally:
        os.umask(old)


class Channel:
    """The material of one channel: two members' keys, the operator, both grants, optional mesh-pq keys."""

    def __init__(self, sec, label, grant_ttl, pq, subject="owner-lab"):
        self.sec = sec
        self.subject = subject
        self.label = label
        os.makedirs(sec, exist_ok=True)
        self.keys = {}
        for n, cont in (("a", "a"), ("b", "b")):
            self.keys[n] = parse_exports(dx(cont, AGENT, "channel", "init").stdout)
        op = dx("a", AGENT, "channel", "operator-init").stdout
        self.op_key = re.search(r"^export CT_CHANNEL_OPERATOR_KEY=(\S+)", op, re.M).group(1)
        self.op_pub = re.search(r"operator_pubkey = (\S+)", op).group(1)
        self.holder_pub = {n: self._holder_pub(n) for n in ("a", "b")}
        provenv = os.path.join(sec, f"provision-{label}.env")
        write_env(provenv, {
            "CT_AGENT": AGENT, "CT_AGENT_CP_URL": f"http://{CORE_IP}:8081", "OIDC_TOKEN": self._jwt(), "OPERATOR_KEY": self.op_key, "OPERATOR_PUBKEY": self.op_pub,
            "SIDE_A_NAME": "ini", "SIDE_A_HOLDER_KEY": self.keys["b"]["CT_CHANNEL_HOLDER_KEY"],
            "SIDE_A_NOISE_KEY": self.keys["b"]["CT_CHANNEL_NOISE_KEY"], "SIDE_A_NOISE_PUBKEY": self.keys["b"]["CT_CHANNEL_NOISE_PUBKEY"],
            "SIDE_B_NAME": "acc", "SIDE_B_HOLDER_KEY": self.keys["a"]["CT_CHANNEL_HOLDER_KEY"],
            "SIDE_B_NOISE_KEY": self.keys["a"]["CT_CHANNEL_NOISE_KEY"], "SIDE_B_NOISE_PUBKEY": self.keys["a"]["CT_CHANNEL_NOISE_PUBKEY"],
            "GRANT_TTL_SECS": str(grant_ttl)})
        out = dx("a", "bash", PROVISION, envfile=provenv, timeout=120).stdout
        os.remove(provenv)
        # B initiates, A accepts (container a is the acceptor everywhere)
        self.grant = {"b": re.search(r"^ini_GRANT=(\S+)", out, re.M).group(1), "a": re.search(r"^acc_GRANT=(\S+)", out, re.M).group(1)}
        self.channel_id = re.search(r"^CHANNEL_ID=(\S+)", out, re.M).group(1)
        self.pq = {}
        if pq:
            for n in ("a", "b"):
                keyfile = os.path.join(sec, f"{label}-{n}.pq.key")
                env = os.path.join(sec, f"{label}-{n}.keys.env")
                write_env(env, {"CT_MESH_PQ_KEY": f"/run/lab/{self._rel(keyfile)}", **self.keys[n]})
                dx(n, AGENT, "mesh-pq", "keygen", envfile=env)
                desc = dx(n, AGENT, "mesh-pq", "descriptor", envfile=env).stdout.strip()
                os.remove(env)
                self.pq[n] = {"key": f"/run/lab/{self._rel(keyfile)}", "descriptor": desc}

    def _rel(self, p):
        return os.path.relpath(p, RUN_ROOT[0])

    def _jwt(self):
        """A token of the lab's own issuer for `subject`: every subject is its own account, so the
        per-account channel quota of the control plane does not end a long series."""
        if self.subject == "owner-lab":
            return open(os.path.join(RUN_ROOT[0], "core", "owner.jwt")).read().strip()
        core = os.path.join(RUN_ROOT[0], "core")
        out = sh(["python3", os.path.join(HERE, "..", "..", "ct-wrap-e2e", "gates", "tools", "testjwt.py"), os.path.join(core, "oidc.key"),
                  "https://oidc.lab.invalid/realms/lab", self.subject, "86400"]).stdout
        return out.strip()

    def _holder_pub(self, n):
        return self.keys[n]["CT_CHANNEL_HOLDER_PUBKEY"]


RUN_ROOT = [""]  # the run directory as the host sees it; the containers see it as /run/lab


def path_env(path, who_ip, edge_cert_hex):
    env = {}
    if path == "direct":
        env["CT_CHANNEL_LISTEN"] = "0.0.0.0:7001"
        env["CT_CHANNEL_ADVERTISE"] = f"{who_ip}:7001"
    elif path == "relay":
        env["CT_CHANNEL_RELAY_ONLY"] = "1"
    elif path == "front-door":
        env["CT_CHANNEL_RELAY_ONLY"] = "1"
        env["CT_CHANNEL_FRONT_DOOR_ONLY"] = "1"
        env["CT_CHANNEL_FRONT_DOOR"] = f"{CORE_IP}:443"
        env["CT_CHANNEL_FRONT_DOOR_CERT"] = edge_cert_hex
    else:
        raise ValueError(path)
    return env


def member_env(ch, n, path, mode, edge_cert_hex, extra=None, peer_pq=None, pin_holder=None, operator=None):
    """The environment of member `n` (a = acceptor, b = initiator) of channel `ch`."""
    peer = "b" if n == "a" else "a"
    env = {
        "CT_CHANNEL_BROKER": f"{CORE_IP}:4440", "CT_CHANNEL_RELAY": f"{CORE_IP}:4441", "CT_AGENT_CP_URL": "http://127.0.0.1:8081",
        "CT_CHANNEL_ROLE": "accept" if n == "a" else "initiate",
        "CT_CHANNEL_HOLDER_KEY": ch.keys[n]["CT_CHANNEL_HOLDER_KEY"], "CT_CHANNEL_NOISE_KEY": ch.keys[n]["CT_CHANNEL_NOISE_KEY"],
        "CT_CHANNEL_GRANT": ch.grant[n],
        # grant checking on: the peer's grant is verified under the operator key held here, and each
        # member is pinned to its partner's holder and Noise key
        "CT_CHANNEL_REQUIRE_PEER_GRANT": "1", "CT_CHANNEL_OPERATOR_PUBKEY": operator or ch.op_pub,
        "CT_CHANNEL_PEER_PIN": f"holder:{pin_holder or ch.holder_pub[peer]},noise:{ch.keys[peer]['CT_CHANNEL_NOISE_PUBKEY']}",
    }
    env.update(path_env(path, A_IP if n == "a" else B_IP, edge_cert_hex))
    if mode == "pq-required":
        peers = peer_pq if peer_pq is not None else ch.pq[peer]["descriptor"]
        pf = os.path.join(ch.sec, f"{ch.label}-{n}.peers")
        old = os.umask(0o077)
        open(pf, "w").write(peers + "\n")
        os.umask(old)
        env.update({"CT_MESH_E2E": "pq-required", "CT_MESH_PQ_KEY": ch.pq[n]["key"], "CT_MESH_PQ_PEERS": f"/run/lab/{ch._rel(pf)}"})
    env.update(extra or {})
    return env


# --- one cell -----------------------------------------------------------------------------------------

def expected_suite(mode):
    return SUITE_PQ if mode == "pq-required" else SUITE_CLASSIC


def run_cell(out_root, edge, kind, path, mode, *, name=None, duration=15, rate=262144, calls=10, max_bytes=0, grant_ttl=86400,
             node_env=None, negative=None, label=None, min_bytes=2 << 20, a_extra=None, b_extra=None, chaos=None,
             open_timeout=40):
    """Run one cell and return its record. `negative` names a deliberate fault (see NEGATIVE)."""
    name = name or f"{edge}-{kind}-{path}-{mode}" + (f"-{negative}" if negative else "")
    cell = os.path.join(out_root, "cells", name)
    shutil.rmtree(cell, ignore_errors=True)
    os.makedirs(os.path.join(cell, "secrets"))
    os.makedirs(os.path.join(cell, "raw"))
    t_start = now()
    rec = {"cell": name, "edge": edge, "kind": kind, "path": path, "mode": mode, "negative": negative, "started": t_start}
    try:
        reset_members()
        cert_hex = open(os.path.join(RUN_ROOT[0], "core", "edge-cert.der"), "rb").read().hex()
        ch = Channel(os.path.join(cell, "secrets"), "c", grant_ttl, pq=(mode == "pq-required"), subject=f"cell-{name}")
        rec["channel_id_prefix"] = ch.channel_id[:12]
        peer_pq = pin_holder = operator = None
        if negative == "foreign-descriptor":
            # b is given an ML-KEM key that is not a's: the descriptor of a stranger under a's Noise key
            other = Channel(os.path.join(cell, "secrets"), "x", 3600, pq=True, subject=f"cell-{name}-x")
            bogus = other.pq["a"]["descriptor"]
            # keep a's Noise key in the line, swap the ML-KEM part for the stranger's: a descriptor is
            # `ct-mesh-pq-peer:v1:<noise hex>:<mlkem hex>` -- see the first cell for what is checked
            peer_pq = swap_mlkem(ch.pq["a"]["descriptor"], bogus)
        elif negative == "wrong-pin":
            pin_holder = "11" * 32
        elif negative == "wrong-operator":
            operator = "22" * 32
        elif negative == "classic-vs-pq":
            pass
        envs = {}
        for n in ("a", "b"):
            m = "classic" if (negative == "classic-vs-pq" and n == "a") else mode
            ex = dict(node_env or {})
            ex.update((a_extra if n == "a" else b_extra) or {})
            ep, ph, op = (peer_pq, None, None) if n == "b" else (None, None, None)
            if n == "b":
                ph, op = pin_holder, operator
            if m == "classic" and mode == "pq-required":
                envs[n] = member_env(ch, n, path, "classic", cert_hex, ex)
            else:
                envs[n] = member_env(ch, n, path, m, cert_hex, ex, peer_pq=ep, pin_holder=ph, operator=op)
            write_env(os.path.join(cell, "secrets", f"{n}.env"), envs[n])
        rel = os.path.relpath(cell, RUN_ROOT[0])
        envfile = {n: f"/run/lab/{rel}/secrets/{n}.env" for n in ("a", "b")}
        logs = {n: f"/run/lab/{rel}/raw/{n}.jsonl" for n in ("a", "b")}
        state = {n: f"/tmp/state-{n}" for n in ("a", "b")}
        total = duration + 25
        before = net_counters()
        e0 = edge_proc()
        base = ["--agent", AGENT]
        if kind == "pipe":
            a_cmd = ["pipe-accept", "--duration", str(duration + 12)]
            b_cmd = ["pipe-drive", "--duration", str(duration), "--rate", str(rate), "--max-bytes", str(max_bytes), "--open-timeout", str(open_timeout)]
        elif kind == "forward":
            a_cmd = ["fwd-accept", "--duration", str(duration + 12)]
            b_cmd = ["fwd-drive", "--duration", str(duration), "--rate", str(rate), "--max-bytes", str(max_bytes), "--open-timeout", str(open_timeout)]
        else:
            a_cmd = ["mcp-serve", "--duration", str(duration + 12)]
            b_cmd = ["mcp-call", "--duration", str(duration + 20), "--calls", str(calls)]
        pa = dx_bg("a", "timeout", "--signal=TERM", str(total + 10), "python3", NODE, a_cmd[0], *a_cmd[1:], *base, "--env-file", envfile["a"],
                   "--state-dir", state["a"], "--log", logs["a"], "--name", "a")
        time.sleep(3)
        pb = dx_bg("b", "timeout", "--signal=TERM", str(total), "python3", NODE, b_cmd[0], *b_cmd[1:], *base, "--env-file", envfile["b"],
                   "--state-dir", state["b"], "--log", logs["b"], "--name", "b")
        if chaos:
            import threading
            threading.Thread(target=run_chaos, args=(rec, chaos), daemon=True).start()
        try:
            pb.wait(timeout=total + 20)
        except subprocess.TimeoutExpired:
            pb.kill()
            rec["driver_timeout"] = True
        time.sleep(1.5)
        after = net_counters()
        e1 = edge_proc()
        # the acceptor is asked to finish (it writes its records first); its own duration is only a bound
        rec["pkill_rc"] = dx("a", "pkill", "-TERM", "-f", "node.py (pipe-accept|fwd-accept|mcp-serve)", check=False).returncode
        try:
            pa.wait(timeout=45)
        except subprocess.TimeoutExpired:
            pa.kill()
            rec["acceptor_timeout"] = True
        for n_, p_ in (("a", pa), ("b", pb)):  # what the node commands themselves printed (tracebacks, if any)
            try:
                err = p_.stderr.read()
            except (OSError, ValueError):
                err = ""
            if err.strip():
                open(os.path.join(cell, "raw", f"{n_}.node.stderr"), "w").write(err)
                rec.setdefault("node_stderr", {})[n_] = err.strip().splitlines()[-1][:200]
        rec["wall_s"] = round(now() - t_start, 1)
        rec["core_net"] = {"rx_bytes": after["rx_bytes"] - before["rx_bytes"], "tx_bytes": after["tx_bytes"] - before["tx_bytes"]}
        rec["edge_proc"] = {"before": e0, "after": e1}
        evaluate(rec, cell, kind, path, mode, negative, min_bytes)
    except Exception as e:  # a harness fault is reported as such, never as a result
        rec["verdict"] = "harness-error"
        import traceback
        rec["reasons"] = [f"{type(e).__name__}: {e}"] + traceback.format_exc().strip().splitlines()[-4:]
    finally:
        shutil.rmtree(os.path.join(cell, "secrets"), ignore_errors=True)
        # keep what the containers wrote as raw data: it is in the cell directory already (bind mount)
        json.dump(rec, open(os.path.join(cell, "cell.json"), "w"), indent=1, sort_keys=True)
    return rec


def _b32d(body):
    import base64
    return base64.b32decode(body.upper() + "=" * (-len(body) % 8))


def _b32e(raw):
    import base64
    return base64.b32encode(raw).decode().lower().rstrip("=")


PEER_PREFIX = "ct-mesh-pq-peer:v1:"


def run_chaos(rec, chaos):
    """A network outage of the core: the container leaves the lab network for `seconds` and comes back
    with the same address, its processes (edge, control plane) untouched -- what a relay host that is
    unreachable for a while looks like to the members."""
    delay, seconds = chaos
    time.sleep(delay)
    net, name = f"{P}-net", f"{P}-core"
    rec["outage"] = {"start": now(), "seconds": seconds}
    sh(["docker", "network", "disconnect", net, name])
    time.sleep(seconds)
    sh(["docker", "network", "connect", "--ip", CORE_IP, net, name])
    rec["outage"]["end"] = now()


def swap_mlkem(own_line, stranger_line):
    """A descriptor with a's Noise key (the first 32 bytes) and the ML-KEM key of a stranger."""
    own, other = own_line.strip(), stranger_line.strip()
    if not own.startswith(PEER_PREFIX) or not other.startswith(PEER_PREFIX):
        raise RuntimeError("unexpected descriptor shape")
    raw_own, raw_other = _b32d(own[len(PEER_PREFIX):]), _b32d(other[len(PEER_PREFIX):])
    if PEER_PREFIX + _b32e(raw_own) != own:
        raise RuntimeError("base32 round trip of a descriptor does not reproduce it")
    return PEER_PREFIX + _b32e(raw_own[:32] + raw_other[32:])


def stderr_stats(cell):
    """What the agents' own stderr says, over all processes of the cell: sessions opened and closed,
    and the rekey end of a ct-e2e/1 session (the agent says so in words)."""
    out = {"opened": {"a": 0, "b": 0}, "closed": {"a": 0, "b": 0}, "rekey_end": {"a": 0, "b": 0}}
    raw = os.path.join(cell, "raw")
    for f in sorted(os.listdir(raw)):
        m = re.match(r"([ab])\.jsonl\.\d+\.stderr$", f)
        if not m:
            continue
        for line in open(os.path.join(raw, f), errors="replace"):
            if "event: channel_session" in line and "state=open" in line:
                out["opened"][m.group(1)] += 1
            if "event: channel_session" in line and "state=close" in line:
                out["closed"][m.group(1)] += 1
            if "reached its rekey limit" in line:
                out["rekey_end"][m.group(1)] += 1
    return out


def evaluate(rec, cell, kind, path, mode, negative, min_bytes):
    a = read_jsonl(os.path.join(cell, "raw", "a.jsonl"))
    b = read_jsonl(os.path.join(cell, "raw", "b.jsonl"))
    rec["agent_stderr"] = stderr_stats(cell)
    rec["process_rcs"] = {"a": [e.get("rc") for e in a if e.get("kind") == "process"][:20],
                          "b": [e.get("rc") for e in b if e.get("kind") == "process"][:20]}
    rec["a_events"] = [e for e in a if e.get("kind") in ("session", "process", "summary")][:20]
    reasons = []
    want_suite = expected_suite(mode)
    b_sum = next((e for e in b if e.get("kind") == "summary"), {})
    if kind in ("pipe", "forward"):
        b_sess = [e for e in b if e.get("kind") == "session"]
        verified = sum(e.get("verified", 0) for e in b_sess)
        mism = [e for e in b_sess if e.get("mismatch_at") is not None]
        suites = sorted({e.get("suite") for e in b_sess if e.get("suite")})
        paths = sorted({e.get("path") for e in b_sess if e.get("path")})
        a_suites = sorted({e.get("suite") for e in a if e.get("suite")})
        a_paths = sorted({e.get("path") for e in a if e.get("path")})
        refused = [e.get("refused") for e in a + b if e.get("refused")]
        rec.update({"verified_bytes": verified, "sent_bytes": sum(e.get("sent", 0) for e in b_sess), "sessions_b": len(b_sess),
                    "b_suites": suites, "b_paths": paths, "a_suites": a_suites, "a_paths": a_paths, "mismatch_sessions": len(mism),
                    "refused": refused[:2]})
        ok_data = verified >= min_bytes and not mism
        evidence_ok = suites == [want_suite] and a_suites == [want_suite] and paths == [path] and a_paths == [path]
        rec["session_rcs"] = [e.get("rc") for e in b_sess][:10]
        rec["sessions_detail"] = [{k: e.get(k) for k in ("session", "up_s", "sent", "verified", "unechoed", "rc", "gap_since_prev_end_s",
                                                         "first_echo_s", "mismatch_at", "write_error")} for e in b_sess][:30]
    else:
        calls = [e for e in b if e.get("kind") == "call"]
        good = [e for e in calls if e.get("ok")]
        suites = sorted({e.get("suite") for e in calls if e.get("suite")})
        paths = sorted({e.get("path") for e in calls if e.get("path")})
        a_suites = sorted({e.get("suite") for e in a if e.get("suite")})
        a_paths = sorted({e.get("path") for e in a if e.get("path")})
        refused = [e.get("refused") for e in a + b if e.get("refused")]
        rec.update({"calls": len(calls), "calls_ok": len(good), "b_suites": suites, "b_paths": paths, "a_suites": a_suites,
                    "a_paths": a_paths, "p50_s": b_sum.get("p50_s"), "p95_s": b_sum.get("p95_s"), "refused": refused[:2]})
        ok_data = len(good) >= max(1, int(0.9 * max(1, len(calls)))) and len(calls) > 0
        evidence_ok = suites == [want_suite] and paths == [path] and a_suites == [want_suite] and a_paths == [path]
    # independent evidence of the path: how much the core container's interface carried
    vol = rec.get("verified_bytes", 0) * 2
    rx = rec["core_net"]["rx_bytes"]
    if kind in ("pipe", "forward") and vol:
        if path == "direct":
            net_ok = rx < max(0.1 * vol, 2 << 20)
        else:
            net_ok = rx > 0.5 * vol
        rec["core_rx_over_payload"] = round(rx / vol, 3)
        if rec.get("outage"):
            # taking the core off the network and putting it back recreates its interface: the
            # counter then restarts and no longer counts the whole cell. Kept as raw data, not judged.
            net_ok = True
            rec["core_net_consistent_with_path"] = "not judged (interface recreated by the outage)"
        else:
            rec["core_net_consistent_with_path"] = net_ok
    else:
        net_ok = True
    if negative:
        # a deliberate fault: the cell passes when NO session carries data
        carried = rec.get("verified_bytes", 0) > 0 or rec.get("calls_ok", 0) > 0
        rec["verdict"] = "refused-as-expected" if not carried else "ACCEPTED-DESPITE-FAULT"
        if carried:
            reasons.append("traffic was carried although the fault was injected")
    else:
        if not ok_data:
            reasons.append("no verified traffic" if kind != "mcp" else "MCP calls did not succeed")
        if not evidence_ok:
            reasons.append(f"evidence mismatch: b suites {rec.get('b_suites')}, a suites {rec.get('a_suites')}, b paths {rec.get('b_paths')}, "
                           f"a paths {rec.get('a_paths')} (wanted {want_suite}/{path})")
        if kind in ("pipe", "forward") and not net_ok:
            reasons.append("core interface counters do not fit the path")
        rec["verdict"] = "pass" if (ok_data and evidence_ok and net_ok) else "fail"
    rec["reasons"] = reasons


# --- the matrix ---------------------------------------------------------------------------------------

def attribute(records):
    """pq-required cells get their classic positive control attached: a failing pq cell with a failing
    control is `inconclusive`, with a passing control it is a result."""
    by = {(r["edge"], r["kind"], r["path"], r["mode"]): r for r in records if not r.get("negative")}
    for (edge, kind, path, mode), r in by.items():
        if mode != "pq-required":
            continue
        c = by.get((edge, kind, path, "classic"))
        r["control"] = c["cell"] if c else None
        r["control_verdict"] = c["verdict"] if c else "not run"
        if r["verdict"] == "fail" and (c is None or c["verdict"] != "pass"):
            r["verdict"] = "inconclusive"
            r["reasons"].append("the classic positive control of this cell did not pass")


def cmd_matrix(args):
    out = os.path.abspath(args.out)
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    recs = []
    kinds = args.kinds.split(",")
    paths = args.paths.split(",")
    for kind in kinds:
        for path in paths:
            for mode in ("classic", "pq-required"):
                r = run_cell(out, args.edge, kind, path, mode, duration=args.duration, rate=args.rate)
                print(f"{r['cell']}: {r['verdict']} {r.get('reasons', '')}", flush=True)
                recs.append(r)
    if not args.no_negative:
        for neg in ("foreign-descriptor", "classic-vs-pq", "wrong-pin", "wrong-operator"):
            r = run_cell(out, args.edge, "pipe", "direct", "pq-required", negative=neg, duration=12, min_bytes=1)
            print(f"{r['cell']}: {r['verdict']} {r.get('reasons', '')}", flush=True)
            recs.append(r)
    attribute(recs)
    json.dump(recs, open(os.path.join(out, f"matrix-{args.edge}.json"), "w"), indent=1, sort_keys=True)


def cmd_cell(args):
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    r = run_cell(os.path.abspath(args.out), args.edge, args.kind, args.path, args.mode, duration=args.duration, rate=args.rate,
                 max_bytes=args.max_bytes)
    print(json.dumps(r, indent=1, sort_keys=True))


# --- limits: 1 GiB and the time limit -------------------------------------------------------------------

def cmd_limits(args):
    """Sessions of `ct-e2e/1` end at CT_MESH_PQ_REKEY_BYTES (default 1 GiB) and CT_MESH_PQ_REKEY_SECS
    (default 3600 s). Every cell runs a stream through the channel past the limit and records how the
    session ends (exit code, bytes), whether the traffic comes back by itself and after how long. The
    classic cell of the same kind and path shows what the same stream does without a limit."""
    out = os.path.abspath(args.out)
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    recs = []
    for kind in args.kinds.split(","):
        for path in args.paths.split(","):
            for mode in ("classic", "pq-required"):
                if args.what == "bytes":
                    r = run_cell(out, args.edge, kind, path, mode, name=f"{args.edge}-limit-bytes-{kind}-{path}-{mode}",
                                 duration=args.duration, rate=0, max_bytes=int(args.gib * GIB), min_bytes=1 << 20)
                else:
                    r = run_cell(out, args.edge, kind, path, mode, name=f"{args.edge}-limit-secs{args.secs}-{kind}-{path}-{mode}",
                                 duration=args.duration, rate=args.rate, node_env={"CT_MESH_PQ_REKEY_SECS": str(args.secs)},
                                 min_bytes=1 << 20)
                r["limit"] = {"what": args.what, "gib": args.gib, "secs": args.secs}
                print(f"{r['cell']}: {r['verdict']} verified={r.get('verified_bytes')} sessions={r.get('sessions_b')} "
                      f"rekey_end={r.get('agent_stderr', {}).get('rekey_end')} rcs={r.get('process_rcs')}", flush=True)
                recs.append(r)
    json.dump(recs, open(os.path.join(out, f"limits-{args.what}-{args.edge}.json"), "w"), indent=1, sort_keys=True)


def cmd_outage(args):
    """ct-agent#502 part B, re-staged: a forward leg over the :443 rung (relay-only members, peer-grant
    check on) while the core is off the network for --seconds. Per mode: when does the forward port
    take connections again, does the stream resume, and does the agent log a refusal for a missing
    grant ("did not present its grant") on either side."""
    out = os.path.abspath(args.out)
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    recs = []
    for mode in ("classic", "pq-required"):
        r = run_cell(out, args.edge, "forward", args.path, mode, name=f"{args.edge}-outage-{args.path}-{mode}-{args.seconds}s",
                     duration=args.duration, rate=65536, chaos=(args.after, args.seconds), min_bytes=1 << 18, open_timeout=args.duration)
        raw = os.path.join(out, "cells", r["cell"], "raw")
        refusals = {"a": 0, "b": 0}
        redials = 0
        for f in sorted(os.listdir(raw)):
            m = re.match(r"([ab])\.jsonl\.\d+\.stderr$", f)
            if not m:
                continue
            for line in open(os.path.join(raw, f), errors="replace"):
                if "did not present its grant" in line or "state=refused" in line:
                    refusals[m.group(1)] += 1
                if "reconnecting in" in line:
                    redials += 1
        r["grant_refusals"] = refusals
        r["reconnect_lines"] = redials
        json.dump(r, open(os.path.join(out, "cells", r["cell"], "cell.json"), "w"), indent=1, sort_keys=True)
        print(f"{r['cell']}: {r['verdict']} outage={r.get('outage')} refusals={refusals} redials={redials} "
              f"sessions={r.get('sessions_detail')}", flush=True)
        recs.append(r)
    json.dump(recs, open(os.path.join(out, f"outage-{args.edge}-{args.seconds}s.json"), "w"), indent=1, sort_keys=True)


def cmd_long(args):
    """The time limit at its real value: two channels at once on the relay, one classic and one
    pq-required, a low-rate stream through each for --seconds, default limits (3600 s)."""
    out = os.path.abspath(args.out)
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    cell = os.path.join(out, "cells", f"{args.edge}-long-{args.path}")
    shutil.rmtree(cell, ignore_errors=True)
    os.makedirs(os.path.join(cell, "secrets"))
    os.makedirs(os.path.join(cell, "raw"))
    reset_members()
    cert_hex = open(os.path.join(RUN_ROOT[0], "core", "edge-cert.der"), "rb").read().hex()
    rel = os.path.relpath(cell, RUN_ROOT[0])
    procs = []
    chans = {}
    t0 = now()
    for mode in ("classic", "pq-required"):
        ch = Channel(os.path.join(cell, "secrets"), mode[:2], 86400 * 3, pq=(mode == "pq-required"), subject=f"long-{mode}")
        chans[mode] = ch
        for n in ("a", "b"):
            envf = os.path.join(cell, "secrets", f"{mode}-{n}.env")
            write_env(envf, member_env(ch, n, args.path, mode, cert_hex))
    # acceptors first, then the drivers
    for mode in ("classic", "pq-required"):
        procs.append(dx_bg("a", "timeout", "--signal=TERM", str(args.seconds + 120), "python3", NODE, "pipe-accept", "--duration", str(args.seconds + 60),
                           "--agent", AGENT, "--env-file", f"/run/lab/{rel}/secrets/{mode}-a.env", "--state-dir", f"/tmp/st-{mode}-a",
                           "--log", f"/run/lab/{rel}/raw/{mode}-a.jsonl", "--name", f"{mode}-a"))
    time.sleep(3)
    for mode in ("classic", "pq-required"):
        procs.append(dx_bg("b", "timeout", "--signal=TERM", str(args.seconds + 120), "python3", NODE, "pipe-drive", "--duration", str(args.seconds),
                           "--rate", str(args.rate), "--agent", AGENT, "--env-file", f"/run/lab/{rel}/secrets/{mode}-b.env",
                           "--state-dir", f"/tmp/st-{mode}-b", "--log", f"/run/lab/{rel}/raw/{mode}-b.jsonl", "--name", f"{mode}-b",
                           "--open-timeout", "60"))
    for pr in procs:
        try:
            pr.wait(timeout=args.seconds + 150)
        except subprocess.TimeoutExpired:
            pr.kill()
    shutil.rmtree(os.path.join(cell, "secrets"), ignore_errors=True)
    rec = {"cell": f"{args.edge}-long-{args.path}", "edge": args.edge, "path": args.path, "seconds": args.seconds, "rate": args.rate,
           "wall_s": round(now() - t0, 1)}
    for mode in ("classic", "pq-required"):
        sess = [e for e in read_jsonl(os.path.join(cell, "raw", f"{mode}-b.jsonl")) if e.get("kind") == "session"]
        rec[mode] = {"sessions": [{k: e.get(k) for k in ("session", "up_s", "sent", "verified", "unechoed", "rc", "suite", "path", "gap_since_prev_end_s",
                                                      "mismatch_at", "write_error")} for e in sess]}
    json.dump(rec, open(os.path.join(cell, "cell.json"), "w"), indent=1, sort_keys=True)
    print(json.dumps(rec, indent=1, sort_keys=True))


# --- memory per channel process at 1, 10, 50 ----------------------------------------------------------------

def cmd_memory(args):
    out = os.path.abspath(args.out)
    RUN_ROOT[0] = os.path.abspath(args.run_root)
    results = []
    cert_hex = open(os.path.join(RUN_ROOT[0], "core", "edge-cert.der"), "rb").read().hex()
    for n in [int(x) for x in args.counts.split(",")]:
        for mode in ("classic", "pq-required"):
            name = f"{args.edge}-memory-{args.path}-{mode}-n{n}"
            cell = os.path.join(out, "cells", name)
            shutil.rmtree(cell, ignore_errors=True)
            os.makedirs(os.path.join(cell, "secrets", "ea"))
            os.makedirs(os.path.join(cell, "secrets", "eb"))
            os.makedirs(os.path.join(cell, "raw"))
            rec = {"cell": name, "edge": args.edge, "path": args.path, "mode": mode, "n": n}
            try:
                reset_members()
                t0 = now()
                for i in range(n):
                    ch = Channel(os.path.join(cell, "secrets"), f"c{i}", 86400, pq=(mode == "pq-required"), subject=f"mem-{mode}-n{n}")
                    write_env(os.path.join(cell, "secrets", "ea", f"{i}.env"), member_env(ch, "a", args.path, mode, cert_hex))
                    write_env(os.path.join(cell, "secrets", "eb", f"{i}.env"), member_env(ch, "b", args.path, mode, cert_hex))
                rec["provision_s"] = round(now() - t0, 1)
                rel = os.path.relpath(cell, RUN_ROOT[0])
                e0 = edge_proc()
                core0 = net_counters()
                common = ["--n", str(n), "--agent", AGENT, "--idle-s", str(args.idle_s), "--load-s", str(args.load_s), "--rate", str(args.rate),
                          "--stagger", str(args.stagger)]
                total = int(n * args.stagger + args.idle_s + args.load_s + 150)
                pa = dx_bg("a", "timeout", "--signal=TERM", str(total + 30), "python3", NODE, "swarm", "--role", "accept", *common,
                           "--env-dir", f"/run/lab/{rel}/secrets/ea", "--state-dir", "/tmp/sw-a", "--log", f"/run/lab/{rel}/raw/a.jsonl", "--name", "a")
                time.sleep(3 + n * 0.05)
                pb = dx_bg("b", "timeout", "--signal=TERM", str(total + 30), "python3", NODE, "swarm", "--role", "initiate", *common,
                           "--env-dir", f"/run/lab/{rel}/secrets/eb", "--state-dir", "/tmp/sw-b", "--log", f"/run/lab/{rel}/raw/b.jsonl", "--name", "b")
                # the edge while everything is up: sample in the middle of the load phase
                time.sleep(n * args.stagger + args.idle_s + 8)
                rec["edge_during"] = edge_proc()
                for pr in (pb, pa):
                    try:
                        pr.wait(timeout=total + 60)
                    except subprocess.TimeoutExpired:
                        pr.kill()
                rec["edge_before"], rec["edge_after"] = e0, edge_proc()
                rec["core_net"] = {k: v - core0[k] for k, v in net_counters().items()}
                for side in ("a", "b"):
                    rows = read_jsonl(os.path.join(cell, "raw", f"{side}.jsonl"))
                    rec[side] = {"joined": next((e for e in rows if e.get("kind") == "joined"), None),
                                 "memory": [e for e in rows if e.get("kind") == "memory"],
                                 "summary": next((e for e in rows if e.get("kind") == "summary"), None)}
            except Exception as e:
                import traceback
                rec["verdict"] = "harness-error"
                rec["reasons"] = [f"{type(e).__name__}: {e}"] + traceback.format_exc().strip().splitlines()[-3:]
            finally:
                shutil.rmtree(os.path.join(cell, "secrets"), ignore_errors=True)
                json.dump(rec, open(os.path.join(cell, "cell.json"), "w"), indent=1, sort_keys=True)
            j = (rec.get("b") or {}).get("joined") or {}
            print(f"{name}: joined {j.get('open')}/{n} paths={j.get('paths')} suites={j.get('suites')}", flush=True)
            results.append(rec)
    json.dump(results, open(os.path.join(out, f"memory-{args.edge}.json"), "w"), indent=1, sort_keys=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("--edge", choices=["plain", "wrap"], required=True)
        s.add_argument("--out", required=True)
        s.add_argument("--run-root", required=True, help="the directory lab.sh was given (mounted as /run/lab)")

    s = sub.add_parser("matrix"); common(s)
    s.add_argument("--kinds", default=",".join(KINDS)); s.add_argument("--paths", default=",".join(PATHS))
    s.add_argument("--duration", type=int, default=15); s.add_argument("--rate", type=int, default=262144)
    s.add_argument("--no-negative", action="store_true")
    s.set_defaults(func=cmd_matrix)
    s = sub.add_parser("cell"); common(s)
    s.add_argument("--kind", choices=KINDS, required=True); s.add_argument("--path", choices=PATHS, required=True)
    s.add_argument("--mode", choices=["classic", "pq-required"], required=True)
    s.add_argument("--duration", type=int, default=15); s.add_argument("--rate", type=int, default=262144)
    s.add_argument("--max-bytes", type=int, default=0)
    s.set_defaults(func=cmd_cell)
    s = sub.add_parser("limits"); common(s)
    s.add_argument("--what", choices=["bytes", "secs"], required=True)
    s.add_argument("--kinds", default="pipe,forward"); s.add_argument("--paths", default=",".join(PATHS))
    s.add_argument("--gib", type=float, default=1.25, help="bytes: verified bytes per direction to push through")
    s.add_argument("--secs", type=int, default=60, help="secs: CT_MESH_PQ_REKEY_SECS for the cell")
    s.add_argument("--duration", type=int, default=300); s.add_argument("--rate", type=int, default=65536)
    s.set_defaults(func=cmd_limits)
    s = sub.add_parser("outage"); common(s)
    s.add_argument("--path", choices=PATHS, default="front-door"); s.add_argument("--seconds", type=int, default=45)
    s.add_argument("--after", type=int, default=25); s.add_argument("--duration", type=int, default=180)
    s.set_defaults(func=cmd_outage)
    s = sub.add_parser("long"); common(s)
    s.add_argument("--path", choices=PATHS, default="relay"); s.add_argument("--seconds", type=int, default=3700)
    s.add_argument("--rate", type=int, default=16384)
    s.set_defaults(func=cmd_long)
    s = sub.add_parser("memory"); common(s)
    s.add_argument("--path", choices=PATHS, default="relay"); s.add_argument("--counts", default="1,10,50")
    s.add_argument("--idle-s", type=float, default=15); s.add_argument("--load-s", type=float, default=24)
    s.add_argument("--rate", type=int, default=65536); s.add_argument("--stagger", type=float, default=0.3)
    s.set_defaults(func=cmd_memory)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
