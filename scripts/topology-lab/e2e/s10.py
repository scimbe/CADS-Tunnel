#!/usr/bin/env python3
"""Scenario 10: a classic tunnel and a classic channel on the same edge and control plane keep working while the topology
is created, extended, shrunk, and while the control plane is restarted."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
here = os.path.join(HERE, "classic.py")
def classic(*a, **kw): return subprocess.run(["python3", here, *a], capture_output=True, text=True, env={**os.environ, **kw})
probes = []
def probe(tag):
    r = classic("probe"); 
    try: ok = json.loads(r.stdout.strip().splitlines()[-1])["tunnel"]
    except Exception: ok = False
    probes.append((tag, ok)); return ok
s = classic("start", CHAN_SECS="150"); assert '"started"' in s.stdout, s.stderr[-300:] + s.stdout[-200:]
probe("before topology")
base(); probe("topology up")
add_c(); probe("c added")
rc, out = plan_approve(TOPO_FILE, name="back.json", removed=("c", "gone")); probe("c removed")
subprocess.run(["docker", "restart", "-t", "1", f"{P}-cp"], check=True); time.sleep(5); probe("control plane restarted")
subprocess.run(["docker", "restart", "-t", "1", f"{P}-edge"], check=True); time.sleep(10)
tun_after_edge = wait_for(lambda: probe("edge restarted"), 60, 5)
fin = None
for _ in range(40):
    r = classic("finish")
    try: fin = json.loads(r.stdout.strip().splitlines()[-1])["channel"]
    except Exception: fin = None
    if isinstance(fin, dict) and fin.get("kind") == "summary": break
    time.sleep(10)
chan_ok = isinstance(fin, dict) and fin.get("mismatch_sessions") == 0 and fin.get("verified", 0) > 1_000_000
topo = curl_via("a", "http://127.0.0.1:18080/")
tun_all = all(ok for tag, ok in probes if tag != "edge restarted") 
record("s10", result="PASS" if (chan_ok and tun_all and topo.startswith("200")) else "FAIL", tunnel_probes=probes,
       tunnel_back_after_edge_restart_s=None if tun_after_edge is None else round(tun_after_edge, 1),
       channel_summary=fin, topology_service=topo)
