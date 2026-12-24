#!/usr/bin/env python3
"""Scenario 5: control plane down. usage: s05.py short   (down for 600 s, one long download through a-b, checksum over the whole time)
                                         s05.py longer  (down 900 s: more than 10 minutes after the proof ended, recovery by design takes up to 5 minutes)
                                         s05.py long    (down for lease + 60 s; needs the lease option; what happens, does it recover by itself)"""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
mode = sys.argv[1]
down_s = 600 if mode == "short" else (900 if mode == "longer" else int(os.environ.get("DOWN_S", "240")))
lease = None if mode == "short" else int(os.environ.get("LEASE_S", "120"))
base(lease_secs=lease)
rate = 200 * 1024
N = (down_s + 120) * rate
longget("a", 18080, N, rate="200k")
time.sleep(10)
samples = []
def snap(tag):
    st, size = longget_state("a", N)
    samples.append((tag, round(now() - T0), st, size))
T0 = now(); snap("before")
subprocess.run(["docker", "stop", "-t", "1", f"{P}-cp"], check=True)
t_down = now()
while now() - t_down < down_s:
    time.sleep(30); snap("down")
subprocess.run(["docker", "start", f"{P}-cp"], check=True)
t_up = now()
time.sleep(20); snap("after-20s")
grew_while_down = all(samples[i + 1][3] > samples[i][3] for i in range(len(samples) - 1) if samples[i + 1][1] <= round(t_up - T0))
alive = children("a")
fin = wait_for(lambda: longget_state("a", N)[0] != "running", 200, 2)
st = longget_state("a", N)
new_conn = curl_via("k", "http://127.0.0.1:1/") if False else None
fresh_ok = wait_for(lambda: curl_via("a", "http://127.0.0.1:18080/blob/1000").startswith("200"), int(os.environ.get("RECOVER_S", "300")), 3)
record("s05_" + mode, result=("PASS" if (mode == "short" and st[0] == "ok" and grew_while_down) else "INFO"), down_s=down_s, lease_s=lease,
       samples=samples, download=st[0], bytes=st[1], grew_while_down=grew_while_down, a_children_after=alive,
       new_request_after_cp_back_s=None if fresh_ok is None else round(fresh_ok, 1),
       keeper_log_tail=[l[:200] for l in stamped_log(f"{RUN}/owner/keeper.log", t_up - 5)][-8:], a_log_after_cp_back=[(t, l[:150]) for t, l in node_events("a", t_up)][:14],
       a_log_tail=[l[:150] for l in node_log("a").strip().splitlines()[-4:]])
