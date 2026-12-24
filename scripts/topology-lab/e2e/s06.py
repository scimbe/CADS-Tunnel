#!/usr/bin/env python3
"""Scenario 6: kill and restart node, edge, control plane and owner in the middle of steps; same end state, no duplicate processes."""
import sys, random; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
random.seed(6)
out = {}
def sh_in(c, cmd): return subprocess.run(["docker", "exec", f"{P}-{c}", "sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
def procs(c): return int(sh_in(c, "ps -eo args | grep '[c]t-agent node run' | grep -vc channel-child") or 0)
def web(c="a", port=18080): return curl_via(c, f"http://127.0.0.1:{port}/", 5)

# ---- A. owner: kill the commands in the middle of approve, three times at random moments, then finish
open(f"{RUN}/edge/edge-cert.hex", "w").write(open(f"{RUN}/edge/edge-cert.der", "rb").read().hex())
f = write_topology("demo.json", TOPO_FILE)
rc, o = ct("owner", "topology", "init", "--url", "http://127.0.0.1:8081", "--file", f, env=owner_env(), check=True)
plan = re.search(r"first plan: ([0-9a-f]{64})", o).group(1)
ct("owner", "topology", "backup", "--file", "/run/lab/escrow/b.bin", "--show-code", check=True)
kills = []
for i in range(5):
    p = subprocess.Popen(["docker", "exec", f"{P}-owner", AGENT, "topology", "approve", plan, "--confirm", plan], env={**os.environ},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(random.uniform(0.0, 0.12))
    r = subprocess.run(["docker", "exec", f"{P}-owner", "sh", "-c", "pkill -KILL -f 'topology approve'"], capture_output=True, text=True)
    kills.append(r.returncode == 0); p.wait()
rc, o = ct("owner", "topology", "approve", plan, "--confirm", plan)
rc_s, st = ct("owner", "topology", "keeper", "status")
out["A_owner_killed_in_approve"] = {"kills_that_hit": sum(kills), "final_approve_rc": rc, "approve_said": o.strip().splitlines()[-1][:120], "status": st.strip()}
# ---- join a and b, start
invite_join("a"); invite_join("b"); keeper_start()
node_start("b"); node_start("a", "--forward", "web=18080")
out["base_web"] = wait_for(lambda: web().startswith("200"), 60, 1)
# ---- B. node a: SIGKILL the node (children stay behind as orphans?), restart; three times at random moments
for i in range(3):
    node_ctl("kill", "a"); time.sleep(random.uniform(0.0, 2.0))
    node_start("a", "--forward", "web=18080"); time.sleep(random.uniform(1, 4))
t = wait_for(lambda: web().startswith("200"), 90, 1)
time.sleep(5)
out["B_node_killed_3x"] = {"web_back_s": None if t is None else round(t, 1), "node_run_processes_on_a": procs("a"), "child_processes_on_a": children("a"),
                          "all_ct_agent_on_a": sh_in("a", "ps -eo pid,args | grep '[c]t-agent' | cut -c1-90")}
# ---- C. edge: kill and start in the middle of a transfer
subprocess.run(["docker", "kill", f"{P}-edge"], capture_output=True); subprocess.run(["docker", "start", f"{P}-edge"], capture_output=True)
t = wait_for(lambda: web().startswith("200"), 120, 2)
cert_same = open(f"{RUN}/edge/edge-cert.hex").read().strip() == open(f"{RUN}/edge/edge-cert.der", "rb").read().hex()
out["C_edge_killed"] = {"web_back_s": None if t is None else round(t, 1), "edge_cert_unchanged": cert_same, "children_a": children("a"), "children_b": children("b")}
# ---- D. control plane: kill and start while a revision is being approved and a machine joins
rc, o = ct("owner", "topology", "codes", "c"); code = re.search(r"^(ct-join-1\.\S+)$", o, re.M).group(1)
subprocess.run(["docker", "kill", f"{P}-cp"], capture_output=True)
rc_j, oj = ct("c", "topology", "join", "--edge", f"{EDGE}:4440", "--edge-cert-file", "/run/lab/edge/edge-cert.hex", inp=code + "\n")
subprocess.run(["docker", "start", f"{P}-cp"], capture_output=True); time.sleep(3)
rc_j2, oj2 = ct("c", "topology", "join", "--edge", f"{EDGE}:4440", "--edge-cert-file", "/run/lab/edge/edge-cert.hex", inp=code + "\n")
t = wait_for(lambda: web().startswith("200"), 60, 1)
out["D_control_plane_killed"] = {"join_while_down_rc": rc_j, "join_after_rc": rc_j2, "join_after_said": oj2.strip().splitlines()[-1][:140], "web_back_s": None if t is None else round(t, 1)}
# ---- E. the resident keeper: kill -9, start again; revision count unchanged
_, s1 = ct("owner", "topology", "keeper", "status")
keeper_stop(kill="KILL"); time.sleep(1); keeper_start(); time.sleep(5)
_, s2 = ct("owner", "topology", "keeper", "status")
out["E_keeper_killed"] = {"status_before": s1.strip(), "status_after": s2.strip(), "keeper_processes": int(sh_in("owner", "ps -eo args | grep -c '[t]opology keeper --scope'") or 0)}
ok = (out["A_owner_killed_in_approve"]["final_approve_rc"] == 0 and "revision 1" in out["A_owner_killed_in_approve"]["status"]
      and out["B_node_killed_3x"]["web_back_s"] is not None and out["B_node_killed_3x"]["node_run_processes_on_a"] == 1 and out["B_node_killed_3x"]["child_processes_on_a"] <= 1
      and out["C_edge_killed"]["web_back_s"] is not None and out["D_control_plane_killed"]["web_back_s"] is not None
      and out["E_keeper_killed"]["keeper_processes"] == 1)
record("s06", result="PASS" if ok else "FAIL", **out)
