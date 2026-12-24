#!/usr/bin/env python3
"""Scenario 2: add c; the running connection a-b must not break (one long TCP download through it, checksum over the whole transfer,
and the channel child processes of the a-b connection keep their process ids)."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *

base()
N = 12 * 1024 * 1024
def pids(n):
    r = subprocess.run(["docker", "exec", f"{P}-{n}", "sh", "-c", "pgrep -f '[n]ode run --channel-child' | sort -n | tr '\\n' ' '"], capture_output=True, text=True)
    return r.stdout.split()
pa, pb = pids("a"), pids("b")
longget("a", 18080, N, rate="150k")
time.sleep(5)
st0 = longget_state("a", N)
t_c, out = add_c()
time.sleep(1)
pa2, pb2 = pids("a"), pids("b")
# wait for the download to finish (12 MiB at 150 kB/s ~ 85 s)
done = wait_for(lambda: longget_state("a", N)[0] != "running", 200, 2)
st = longget_state("a", N)
c_ok = curl_via("c", "http://127.0.0.1:18080/blob/1000000")
res = "PASS" if (st[0] == "ok" and set(pa) <= set(pa2) and set(pb) <= set(pb2) and t_c is not None) else "FAIL"
record("s02", result=res, download_a_b=st[0], bytes=st[1], approve_to_c_first_200_s=None if t_c is None else round(t_c, 1),
       a_child_pids_before=pa, a_child_pids_after=pa2, b_child_pids_before=pb, b_child_pids_after=pb2, c_fetch_1MB=c_ok,
       plan_text=out.strip().replace("\n", " | ")[:300])
