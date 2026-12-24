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


def create(doc=TOPO_FILE, machine="owner", who="owner", scope="default"):
    """login (token file), init, backup, approve the first plan. Returns the topology id and the recovery code."""
    f = write_topology("demo.json", doc)
    rc, out = ct(machine, "topology", "init", "--url", "http://127.0.0.1:8081", "--scope", scope, "--file", f, env=owner_env(who), check=True)
    tid = re.search(r"topology ([0-9a-f]{64}) created", out).group(1)
    plan = re.search(r"first plan: ([0-9a-f]{64})", out).group(1)
    rc, out = ct(machine, "topology", "backup", "--scope", scope, "--file", f"/run/lab/escrow/backup-{scope}.bin", check=True)
    os.makedirs(f"{RUN}/escrow", exist_ok=True)
    code = re.search(r"^\s+([a-z0-9]{5}(?:-[a-z0-9]{5}){5})\s*$", out, re.M).group(1)
    ct(machine, "topology", "approve", plan, "--scope", scope, "--confirm", plan, check=True)
    TOPO["id"] = tid
    return tid, code


def invite_join(node, machine=None, scope="default", label=None, owner="owner"):
    """codes -> join on the machine -> keeper run -> confirm. Returns the seconds from `codes` to `confirm`."""
    machine = machine or node
    t0 = now()
    rc, out = ct(owner, "topology", "codes", node, "--scope", scope, check=True)
    code = re.search(r"^(ct-join-1\.\S+)$", out, re.M).group(1)
    args = ["topology", "join", "--scope", scope, "--label", label or f"machine-{machine}"]
    rc, out = ct(machine, *args, inp=code + "\n", check=True)
    fp = re.search(r"Fingerprint of this machine: (\S+)", out).group(1)
    keeper_once(owner)
    rc, lst = ct(owner, "topology", "codes", "list", "--scope", scope)
    m = re.search(rf"claim (\d+): .* for {node}#0 .* fingerprint {re.escape(fp)}", lst)
    if not m: raise RuntimeError(f"claim of {node} not listed: {lst[-300:]}")
    rc, out = ct(owner, "topology", "codes", "confirm", m.group(1), fp, "--scope", scope, check=True)
    return now() - t0, out.strip()


def plan_approve(doc, scope="default", machine="owner", who="owner", name="demo2.json"):
    f = write_topology(name, doc)
    rc, out = ct(machine, "topology", "plan", "--scope", scope, "--file", f, env=owner_env(who), check=True)
    d = re.search(r"approve ([0-9a-f]{64})", out).group(1)
    rc, out = ct(machine, "topology", "approve", d, "--scope", scope, "--confirm", d, env=owner_env(who))
    return rc, out


def start_nodes(*names, relay_only=False):
    for n in names:
        machine_settings(n, *(["--relay-only"] if relay_only else []))
        node_start(n)
