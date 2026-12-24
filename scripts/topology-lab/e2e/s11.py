#!/usr/bin/env python3
"""Scenario 11: a machine whose keys were revoked (`plan --lost c`). c's own process may run until its last proof ends (the control plane answers
a non-member with a uniform 404), but the OTHER side has to drop it. Measured after approve:
  - when b's channel to c ends (limit 75 s), and when the data c receives stops, and that nothing passes afterwards,
  - that c cannot open a new channel (its node restarted with the old state: nothing reaches the service),
  - that a copy of c's state folder started on another machine (k) cannot either,
  - that a and b keep working.
  s11.py honest     c's node reads the control plane normally (it only gets 404)
  s11.py ignoring   c is kept at old answers by the proxy: it never sees anything newer, and it keeps running while it is revoked"""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
mode = sys.argv[1] if len(sys.argv) > 1 else "honest"
base(); add_c()
N = 600 * 1024 * 1024
longget("c", 18080, N, rate="3M")   # fast, so that no already-delivered bytes sit in socket buffers and look like data after the cut; time.sleep(8)
assert longget_state("c", N)[0] == "running"
if mode == "ignoring":
    json.dump({"mode": "pass", "rules": [{"client": IP["c"], "path_re": ".", "stale": True}]}, open(f"{RUN}/proxy/mode.json", "w"))
time.sleep(3)
t0 = now(); n_pl = len(plog())
rc, out = plan_approve(TOPO_FILE, name="s11.json", removed=("c", "lost"))
t_appr = now()
samples = []                      # (seconds after approve, bytes c has received)
while now() - t_appr < 120:
    samples.append((round(now() - t_appr, 1), longget_state("c", N)[1])); time.sleep(1)
grew = [t for (t, b), (_, b0) in zip(samples[1:], samples) if b > b0]
t_data_stop = grew[-1] if grew else 0.0
frozen_for = round(samples[-1][0] - t_data_stop, 1)
b_end = node_events("b", t_appr, pat=r"state=close|did not stay up|no longer a member|grant_ended")
t_b_end = b_end[0][0] if b_end else None
edge_lines = edge_log(t_appr, pat=r"revoked|not-member|REFUSED|membership|reaped|splice")[:6]
t_edge_cut = next((t for t, l in edge_log(t_appr, pat=r"cutting .* splice") ), None)
# c opens a new channel: its node restarted with the old state (when it ignores everything, it also gets only old answers)
c_before = curl_via("c", "http://127.0.0.1:18080/", 5)
node_ctl("kill", "c"); time.sleep(1); node_start("c", "--forward", "web=18080")
new_open = wait_for(lambda: curl_via("c", "http://127.0.0.1:18080/", 5).startswith("200"), 60, 3)
# a copy of c's state folder on k
for sub in ("home", "state"):
    subprocess.run(["docker", "exec", f"{P}-k", "sh", "-c", f"rm -rf /run/lab/k/{sub}; mkdir -p /run/lab/k/{sub}; cp -a /run/lab/c/{sub}/. /run/lab/k/{sub}/"], capture_output=True)
node_start("k", "--forward", "web=18081")
clone_open = wait_for(lambda: curl_via("k", "http://127.0.0.1:18081/", 5).startswith("200"), 60, 3)
edge_after = edge_log(t_appr + 80, pat=r"not-member|REFUSED|revoked|grant")[:4]
a_ok = curl_via("a", "http://127.0.0.1:18080/", 5)
ok = (t_b_end is not None and t_b_end <= 75 and t_data_stop <= 75 and frozen_for >= 40 and t_edge_cut is not None and new_open is None and clone_open is None and a_ok.startswith("200"))
record("s11_" + mode, result="PASS" if ok else "FAIL", plan_keys=re.findall(r"\d+ keys revoked for good", out)[:1],
       b_channel_to_c_ends_s=t_b_end, edge_cuts_c_splice_s=t_edge_cut, c_data_stops_s=t_data_stop, no_data_for_s=frozen_for, c_200_before_restart=c_before,
       c_restarted_opens_a_channel=new_open is not None, clone_on_k_opens_a_channel=clone_open is not None, a_still_works=a_ok,
       b_lines=[l[:150] for _, l in b_end[:2]], edge_lines=[(t, l[:150]) for t, l in edge_lines], edge_refusals_after_restart=[(t, l[:150]) for t, l in edge_after],
       c_node_lines=[(t, l[:150]) for t, l in node_events("c", t_appr, pat=r"remov|no connection|proof|refus|not-member")[:4]])
