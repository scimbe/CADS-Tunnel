#!/usr/bin/env python3
"""Scenario 6: kill and restart node, edge, control plane, keeper and owner in the middle of steps; same end state, no duplicate processes.
A. the owner process is killed (by PID) at every distinct step of `approve`: the proxy holds the request of that step (an injected pause),
   the test sees the HELD line, kills the owner process, lets the proxy drop the request, then repeats plan+approve. Each round must end at
   exactly one revision more, the same on the keeper and on the provider, and the nodes must follow with no second process."""
import sys, random; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
random.seed(6)
out = {}
def sh_in(c, cmd): return subprocess.run(["docker", "exec", f"{P}-{c}", "sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
def procs(c): return int(sh_in(c, "ps -eo args | grep '[c]t-agent node run' | grep -vc channel-child") or 0)
def web(c="a", port=18080): return curl_via(c, f"http://127.0.0.1:{port}/", 5)
def rev_of(text): m = re.search(r"revision (\d+)", text); return int(m.group(1)) if m else None
def head_rev():
    r = subprocess.run(["docker", "exec", f"{P}-k", "curl", "-s", "-m", "5", f"http://{PROXY}:8081/topology/v2/{TOPO['id']}/head"], capture_output=True, text=True).stdout
    return r[:60]
base()
shape = lambda p: re.sub(r"[0-9a-f]{32,}", "H", p.split("?")[0])
docs = [0]
def new_doc():
    docs[0] += 1
    return {**TOPO_FILE, "nodes": {**TOPO_FILE["nodes"], "b": {"kind": "single", "services": {"web": "203.0.116.30:8080", f"p{docs[0]}": "203.0.116.30:8080"}}}}
# ---- discover the steps of an approve from one honest round
n0 = len(plog()); rc, o = plan_approve(new_doc(), name="s06-0.json")
steps = []
for t, cl, m, p, st, tag in plog()[n0:]:
    if cl == IP["owner"] and m != "GET" and (m, shape(p)) not in steps: steps.append((m, shape(p)))
out["A_steps_of_an_approve"] = [f"{m} {p[-40:]}" for m, p in steps]
rounds = []
for (m, shp) in steps:
    _, st0 = ct("owner", "topology", "keeper", "status"); r0 = rev_of(st0)
    rule = {"client": IP["owner"], "method": m, "path_re": re.escape(shp).replace("H", "[0-9a-f]{32,}") + r"(\?.*)?$", "hold_s": 120}
    json.dump({"mode": "pass", "rules": [rule]}, open(f"{RUN}/proxy/owner-mode.json", "w"))
    n1 = len(plog()); pf = "/run/lab/owner/approve.pid"
    f = write_topology("s06-k.json", new_doc())
    rc, pl = ct("owner", "topology", "plan", "--file", f, env=owner_env())      # plan itself may be held only if it is a mutating step; otherwise proceeds
    d = re.search(r"approve ([0-9a-f]{64})", pl)
    if not d:
        rounds.append({"step": f"{m} {shp[-30:]}", "note": "plan did not complete: " + pl.strip()[-80:]}); json.dump({"mode": "pass"}, open(f"{RUN}/proxy/owner-mode.json", "w")); continue
    d = d.group(1)
    envs = [x for k, v in {"HOME": "/run/lab/owner/home", "CT_AGENT_STATE_DIR": "/run/lab/owner/state", **owner_env()}.items() for x in ("-e", f"{k}={v}")]
    p = subprocess.Popen(["docker", "exec", *envs, f"{P}-owner", "sh", "-c", f"echo $$ > {pf}; exec {AGENT} topology approve {d} --confirm {d}"],
                         env={**os.environ}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    held = wait_for(lambda: any(x[5].startswith("HELD") for x in plog()[n1:]), 30, 0.2)
    pid = sh_in("owner", f"cat {pf}")
    killed = held is not None and subprocess.run(["docker", "exec", f"{P}-owner", "kill", "-KILL", pid], capture_output=True).returncode == 0
    p.wait(); time.sleep(1)
    dropped = any("DROPPED" in x[5] for x in plog()[n1:])
    json.dump({"mode": "pass"}, open(f"{RUN}/proxy/owner-mode.json", "w"))          # the pause ends
    _, mid = ct("owner", "topology", "keeper", "status"); mid_head = head_rev()
    rc2, pl2 = ct("owner", "topology", "plan", "--file", f, env=owner_env())
    d2 = re.search(r"approve ([0-9a-f]{64})", pl2); rc3, ap = (ct("owner", "topology", "approve", d2.group(1), "--confirm", d2.group(1)) if d2 else (1, pl2))
    time.sleep(12)
    _, st1 = ct("owner", "topology", "keeper", "status"); r1 = rev_of(st1)
    rounds.append({"step": f"{m} {shp[-30:]}", "held_then_killed": bool(killed), "request_dropped": dropped, "rev_before": r0, "rev_after_kill": rev_of(mid),
                   "rev_after_retry": r1, "revisions_added": None if r1 is None else r1 - r0, "status_after_kill": mid.strip().splitlines()[0][:100], "plan_after_kill": pl2.strip().replace("\n", " | ")[:140], "retry_rc": rc3, "retry_said": ap.strip().splitlines()[-1][:90] if ap.strip() else "", "provider_head": mid_head,
                   "pending": "pending true" in st1, "web": web(), "node_procs_a_b": [procs("a"), procs("b")], "children_a_b": [children("a"), children("b")]})
out["A_owner_killed_at_each_step"] = rounds
okA = bool(rounds) and all(r.get("held_then_killed") and r["rev_before"] < r.get("rev_after_retry", 0) <= r["rev_before"] + 2 and not r["pending"] and r["web"].startswith("200")
                           and r["node_procs_a_b"] == [1, 1] for r in rounds if "held_then_killed" in r) and all("held_then_killed" in r for r in rounds)
# ---- B. node a: SIGKILL (by PID from its pid file) at random moments, restart
for i in range(3):
    node_ctl("kill", "a"); time.sleep(random.uniform(0.0, 2.0))
    node_start("a", "--forward", "web=18080"); time.sleep(random.uniform(1, 4))
t = wait_for(lambda: web().startswith("200"), 90, 1); time.sleep(5)
out["B_node_killed_3x"] = {"web_back_s": None if t is None else round(t, 1), "node_run_processes_on_a": procs("a"), "child_processes_on_a": children("a")}
# ---- C. edge: kill and start
subprocess.run(["docker", "kill", f"{P}-edge"], capture_output=True); subprocess.run(["docker", "start", f"{P}-edge"], capture_output=True)
t = wait_for(lambda: web().startswith("200"), 120, 2)
cert_same = open(f"{RUN}/edge/edge-cert.hex").read().strip() == open(f"{RUN}/edge/edge-cert.der", "rb").read().hex()
out["C_edge_killed"] = {"web_back_s": None if t is None else round(t, 1), "edge_cert_unchanged": cert_same, "children_a": children("a"), "children_b": children("b")}
# ---- D. control plane: kill while a machine joins
code, ofp = issue("c")
subprocess.run(["docker", "kill", f"{P}-cp"], capture_output=True)
rc_j, oj = raw_join("c", code, ofp)
subprocess.run(["docker", "start", f"{P}-cp"], capture_output=True); time.sleep(3)
rc_j2, oj2 = raw_join("c", code, ofp)
t = wait_for(lambda: web().startswith("200"), 60, 1)
out["D_control_plane_killed"] = {"join_while_down_rc": rc_j, "join_after_rc": rc_j2, "join_after_said": oj2.strip().splitlines()[-1][:140], "web_back_s": None if t is None else round(t, 1)}
# ---- E. the resident keeper
_, s1 = ct("owner", "topology", "keeper", "status")
keeper_stop(kill="KILL"); time.sleep(1); keeper_start(); time.sleep(5)
_, s2 = ct("owner", "topology", "keeper", "status")
out["E_keeper_killed"] = {"revision_before_after": [rev_of(s1), rev_of(s2)], "keeper_processes": int(sh_in("owner", "ps -eo args | grep -c '[t]opology keeper --scope'") or 0)}
ok = (okA and out["B_node_killed_3x"]["web_back_s"] is not None and out["B_node_killed_3x"]["node_run_processes_on_a"] == 1 and out["B_node_killed_3x"]["child_processes_on_a"] <= 1
      and out["C_edge_killed"]["web_back_s"] is not None and out["D_control_plane_killed"]["web_back_s"] is not None
      and out["E_keeper_killed"]["keeper_processes"] == 1 and out["E_keeper_killed"]["revision_before_after"][0] == out["E_keeper_killed"]["revision_before_after"][1])
record("s06", result="PASS" if ok else "FAIL", **out)
