"""The user flow of a signed topology, as commands. Each function is what a person would type."""
import json, os, re
from e2elib import *

TOPO_FILE = {"format": "ct-topology/2", "name": "demo",
             "nodes": {"a": {"kind": "single"}, "b": {"kind": "single", "services": {"web": "203.0.116.30:8080"}}},
             "connections": {"c": {"from": "a", "to": "b", "use": ["web"]}}}


def write_topology(name, doc):
    p = f"{RUN}/owner/{name}"
    json.dump(doc, open(p, "w"))
    return f"/run/lab/owner/{name}"


def create(doc=TOPO_FILE, machine="owner", who="owner", scope="default", lease_secs=None, grant_secs=None):
    """login (token file), init, backup, approve the first plan. Returns the topology id and the recovery code."""
    f = write_topology("demo.json", doc)
    extra = (["--lease-secs", str(lease_secs)] if lease_secs else []) + (["--grant-secs", str(grant_secs)] if grant_secs else [])
    rc, out = ct(machine, "topology", "init", "--url", "http://127.0.0.1:8081", "--scope", scope, "--file", f, *extra, env=owner_env(who), check=True)
    tid = re.search(r"topology ([0-9a-f]{64}) created", out).group(1)
    plan = re.search(r"first plan: ([0-9a-f]{64})", out).group(1)
    rc, out = ct(machine, "topology", "backup", "--scope", scope, "--file", f"/run/lab/escrow/backup-{scope}.bin", "--show-code", check=True)
    os.makedirs(f"{RUN}/escrow", exist_ok=True)
    code = re.search(r"^\s+([a-z0-9]{5}(?:-[a-z0-9]{5}){5})\s*$", out, re.M).group(1)
    ct(machine, "topology", "approve", plan, "--scope", scope, "--confirm", plan, check=True)
    TOPO["id"] = tid
    return tid, code


MISMATCH = []     # joins where the fingerprint the keeper printed was refused by join
V2 = os.environ.get("E2E_JOIN", "v2") == "v2"      # v2: the invitation carries edge, relay and certificate; the machine only types the owner fingerprint


def issue(node, scope=None, owner="owner"):
    """an invitation for a place: returns (code, owner fingerprint as told)"""
    route = ["--edge", f"{EDGE}:4440", "--relay", f"{EDGE}:4441", "--edge-cert", "/run/lab/edge/edge-cert.der"] if V2 else []
    rc, out = ct(owner, "topology", "codes", node, *(["--scope", scope] if scope else []), *route)
    m = re.search(r"^(ct-join-\d\.\S+)$", out, re.M); fp = re.search(r"this fingerprint[^:]*: (\S+)", out)
    return (m.group(1) if m else ""), (fp.group(1) if fp else None)


def raw_join(machine, code, fp=None, scope=None, label=None, run_kw=None):
    args = ["topology", "join"] + (["--scope", scope] if scope else [])
    if V2:
        if fp: args += ["--expect", fp]
    else: args += ["--edge", f"{EDGE}:4440", "--edge-cert-file", "/run/lab/edge/edge-cert.hex"]
    if label: args += ["--label", label]
    rc, out = ct(machine, *args, inp=code + "\n", **(run_kw or {}))
    if V2 and rc != 0 and "not the one of this invitation" in out:
        MISMATCH.append(1)                      # recorded in the results: what the owner was told is not what join expects
        shown = re.search(r"owner key fingerprint (\S+)", out)
        if shown:
            args = [x if x != fp else shown.group(1) for x in args]
            rc, out = ct(machine, *args, inp=code + "\n", **(run_kw or {}))
    return rc, out


def invite_join(node, machine=None, scope="default", label=None, owner="owner", extra_node_args=()):
    """codes -> join on the machine -> (keeper run) -> confirm. Returns the seconds from `codes` to `confirm`."""
    machine = machine or node
    t0 = now()
    route = ["--edge", f"{EDGE}:4440", "--relay", f"{EDGE}:4441", "--edge-cert", "/run/lab/edge/edge-cert.der"] if V2 else []
    rc, out = ct(owner, "topology", "codes", node, "--scope", scope, *route, check=True)
    code = re.search(r"^(ct-join-\d\.\S+)$", out, re.M).group(1)
    ofp = re.search(r"this fingerprint[^:]*: (\S+)", out)
    args = ["topology", "join", "--scope", scope]
    if V2: args += ["--expect", ofp.group(1)] if ofp else []
    else: args += ["--edge", f"{EDGE}:4440", "--edge-cert-file", "/run/lab/edge/edge-cert.hex"]
    if label: args += ["--label", label]
    rc, out = ct(machine, *args, *extra_node_args, inp=code + "\n")
    if V2 and rc != 0 and "not the one of this invitation" in out:
        MISMATCH.append(1); shown = re.search(r"owner key fingerprint (\S+)", out)
        args = [x if x != (ofp.group(1) if ofp else None) else shown.group(1) for x in args]
        rc, out = ct(machine, *args, *extra_node_args, inp=code + "\n")
    if rc: raise RuntimeError(f"join failed: {out[-300:]}")
    fp = re.search(r"Fingerprint of this machine: (\S+)", out).group(1)
    rc, lst = ct(owner, "topology", "codes", "list", "--scope", scope)
    m = re.search(rf"claim (\d+): .* for {node}#0 .* fingerprint {re.escape(fp)}", lst)
    if not m: raise RuntimeError(f"claim of {node} not listed: {lst[-300:]}")
    rc, out = ct(owner, "topology", "codes", "confirm", m.group(1), fp, "--scope", scope, check=True)
    return now() - t0, out.strip()


_NEWK = []


def keeper_asks_removal():
    """True when `plan` has the --lost / --no-longer-needed choice (keeper f8f5cc1 and later): a removed place then needs one of them"""
    if not _NEWK: _NEWK.append("--lost" in ct("owner", "topology", "plan", "--help")[1])
    return _NEWK[0]


def plan_approve(doc, scope="default", machine="owner", who="owner", name="demo2.json", plan_args=None, removed=None):
    """removed: the place names that this plan takes out and how: ("c", "lost"|"gone") -> only passed to keepers that ask"""
    plan_args = list(plan_args or [])
    if removed and keeper_asks_removal(): plan_args += ["--lost" if removed[1] == "lost" else "--no-longer-needed", removed[0]]
    f = write_topology(name, doc)
    rc, out = ct(machine, "topology", "plan", "--scope", scope, "--file", f, *plan_args, env=owner_env(who), check=True)
    d = re.search(r"approve ([0-9a-f]{64})", out).group(1)
    rc, out = ct(machine, "topology", "approve", d, "--scope", scope, "--confirm", d, env=owner_env(who))
    return rc, out


def start_nodes(*names):
    for n in names:
        node_start(n)


DOC_WITH_C = {"format": "ct-topology/2", "name": "demo",
              "nodes": {"a": {"kind": "single"}, "b": {"kind": "single", "services": {"web": "203.0.116.30:8080"}}, "c": {"kind": "single"}},
              "connections": {"c": {"from": "a", "to": "b", "use": ["web"]}, "d": {"from": "c", "to": "b", "use": ["web"]}}}


def base(lease_secs=None, grant_secs=None, keeper=True):
    """create, invite and join a and b, start both nodes; a reaches web on 127.0.0.1:18080. Returns seconds to the first 200."""
    open(f"{RUN}/edge/edge-cert.hex", "w").write(open(f"{RUN}/edge/edge-cert.der", "rb").read().hex())
    create(lease_secs=lease_secs, grant_secs=grant_secs)
    invite_join("a"); invite_join("b")
    if not V2: fix_relay("a"); fix_relay("b")
    if keeper: keeper_start()
    node_start("b"); node_start("a", "--forward", "web=18080")
    t = wait_for(lambda: curl_via("a", "http://127.0.0.1:18080/").startswith("200"), 90, 1)
    if t is None: raise RuntimeError("base: a does not reach the service")
    return t


def add_c(doc=DOC_WITH_C, port=18080):
    """plan + approve the revision with c, c joins and runs. Returns (seconds from approve to first 200 on c, approve output)."""
    t0 = now()
    rc, out = plan_approve(doc)
    if rc: raise RuntimeError("approve failed: " + out[-300:])
    invite_join("c")
    if not V2: fix_relay("c")
    node_start("c", "--forward", f"web={port}")
    t = wait_for(lambda: curl_via("c", f"http://127.0.0.1:{port}/").startswith("200"), 90, 1)
    return (None if t is None else now() - t0), out
