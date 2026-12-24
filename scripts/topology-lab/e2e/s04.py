#!/usr/bin/env python3
"""Scenario 4: a pipe/forward whose peer has an expired grant is refused, between two real processes (nodes a and b, grants of 120 s,
the keeper is not running so nothing renews them).
   s04.py expired   what a and b do when the grants run out: the established session, then every new attempt, then the keeper comes back
   s04.py renewal   with the keeper running (grants of 120 s renewed): how long the forward is cut at each renewal over ~6 minutes"""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
mode = sys.argv[1]
G = int(sys.argv[2]) if len(sys.argv) > 2 else 120
def stamped(n, since):
    out = []
    for l in node_log(n).splitlines():
        ts, _, rest = l.partition(" ")
        try: t = float(ts)
        except ValueError: continue
        if t >= since: out.append((round(t - since, 1), rest[:170]))
    return out
def edge_lines(since):
    return [l[:160] for l in open(f"{RUN}/logs/edge.log", errors="replace").read().splitlines() if re.search(r"authorize|grant|expired|REFUSED", l)][-6:]

if mode == "expired":
    base(lease_secs=3600, grant_secs=G, keeper=False)
    t_issue = now()                       # the grants were issued by the last revision, a few seconds ago
    N = 60 * 1024 * 1024
    longget("a", 18080, N, rate="150k")
    samples = []
    t_end = None; first_refuse = None
    while now() - t_issue < G + 150:
        time.sleep(5)
        st = longget_state("a", N)
        samples.append((round(now() - t_issue), st[0], st[1]))
        if st[0] != "running" and t_end is None: t_end = now() - t_issue
    refused_curl = curl_via("a", "http://127.0.0.1:18080/", 5)       # a new request after the expiry
    log_a = stamped("a", t_issue); log_b = stamped("b", t_issue)
    key = [x for x in log_a if re.search(r"grant|expired|refus|ended|lost|closed|exit|77", x[1], re.I)][:8]
    keyb = [x for x in log_b if re.search(r"grant|expired|refus|ended|lost|closed|exit|77", x[1], re.I)][:8]
    # the keeper comes back: grants are renewed, does the connection come back by itself
    keeper_start(); t_k = now()
    back = wait_for(lambda: curl_via("a", "http://127.0.0.1:18080/", 5).startswith("200"), 240, 3)
    ok = t_end is not None and not refused_curl.startswith("200")
    record("s04_expired", result="PASS" if ok else "FAIL", grant_secs=G, established_session_ended_s_after_issue=None if t_end is None else round(t_end),
           new_request_after_expiry=refused_curl, a_lines=key, b_lines=keyb, edge_lines=edge_lines(t_issue),
           keeper_back_then_service_back_s=None if back is None else round(back, 1), samples=samples[::3])
else:
    base(lease_secs=3600, grant_secs=G, keeper=True)
    t0 = now(); ok_t = []; fail_runs = []; cur = None
    DUR = int(sys.argv[3]) if len(sys.argv) > 3 else 400
    while now() - t0 < DUR:
        t = now(); r = subprocess.run(["docker", "exec", f"{P}-a", "curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/"], capture_output=True, text=True).stdout
        good = r.strip() == "200"
        if not good and cur is None: cur = t
        if good and cur is not None: fail_runs.append((round(cur - t0, 1), round(t - cur, 1))); cur = None
        time.sleep(0.3)
    if cur is not None: fail_runs.append((round(cur - t0, 1), round(now() - cur, 1)))
    for n in ("a", "b"):
        open(f"/tmp/topo-e2e-s04-{n}.log", "w").write("\n".join(f"{t} {x}" for t, x in stamped(n, t0)))
    open("/tmp/topo-e2e-s04-edge.log", "w").write("\n".join(open(f"{RUN}/logs/edge.log", errors="replace").read().splitlines()[-400:]))
    record(f"s04_renewal_{G}", result="INFO", grant_secs=G, run_s=DUR, interruptions=len(fail_runs), total_down_s=round(sum(d for _, d in fail_runs), 1), cuts_start_s_and_duration_s=fail_runs, longest_cut_s=max([d for _, d in fail_runs], default=0),
           a_events=[x for x in stamped("a", t0) if re.search(r"grant|exit|SIGTERM|running|ended|77", x[1])][:14])
