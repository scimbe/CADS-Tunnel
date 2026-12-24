#!/usr/bin/env python3
"""Scenario 3: remove c. How long until c's session ends, and WHY (every end has to be attributed to a log line).
  s03.py normal   the provider is honest
  s03.py withheld the provider withholds everything from the nodes AND the edge (old answers only; nothing new reaches them)
  s03.py slice    the provider serves the new revision and the fresh proof but withholds only c's slice (503), and the edge's membership
                  answers are stale: only the node itself can still see that c was removed (a defect if c stays alive)
  s03.py lost     like normal, but the owner says `--lost c`: c's keys are revoked for good (lease 120 s). PASS when c's own session has ended by the end of its old proof (+15 s); s11 checks that the others drop c
  s03.py leak     the old 'freeze' proxy that lets unseen requests through: explains the cut at ~21 s seen in round one"""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
mode = sys.argv[1]
LEASE = 120
base(lease_secs=None if mode == "normal" else LEASE); add_c()
N = 40 * 1024 * 1024
slots = slice_paths()
longget("c", 18080, N, rate="100k")
time.sleep(5)
assert longget_state("c", N)[0] == "running"
def modes(node, edge, rules=()):
    json.dump({"mode": node, "rules": list(rules)}, open(f"{RUN}/proxy/mode.json", "w")); json.dump({"mode": edge}, open(f"{RUN}/proxy/edge-mode.json", "w"))
if mode == "withheld": modes("withhold", "withhold")
elif mode == "lost": pass
elif mode == "leak": modes("freeze", "freeze")
elif mode == "slice":      # only c sees the new revision and a fresh proof, without its own slice; b and the edge are kept stale so that nobody else can end c's session
    modes("pass", "withhold", [{"client": IP["b"], "path_re": ".", "stale": True}, {"client": IP["c"], "path_re": re.escape(slots["c"]) + "$", "status": 503}])
time.sleep(3)
t0 = now(); n_plog = len(plog())
rc, out = plan_approve(TOPO_FILE, name="demo3.json", removed=("c", "lost" if mode == "lost" else "gone"))
t_appr = now()
w = wait_for(lambda: longget_state("c", N)[0] != "running", 200, 0.5)
t_end = None if w is None else now() - t_appr
t_abs = t_appr + (t_end or 0)
# the cause: what c, b, the edge and the proxy said in the three seconds before c's download ended
win = (t_abs - 4, t_abs + 1) if t_end else (t_appr, now())
cause = {"c_node": node_events("c", t_appr, pat=r"session|grant|lease|proof|removed|refus|closed|ended|exit|SIGTERM|waiting|running|topology|keys|owner|connection")[:8],
         "edge": edge_log(t_appr, pat=r"membership|revoked|not-member|REFUSED|reaped|closed|splice|authorize")[:6],
         "b_node": node_events("b", t_appr, pat=r"session|grant|SIGTERM|running|ended")[:4],
         "proxy_non_pass": [(round(t - t_appr, 1), IPN.get(cl, cl), m, p[-24:], st, tag) for t, cl, m, p, st, tag in plog()[n_plog:]
                            if tag not in ("pass", "snapshot") and t_appr - 1 <= t][:8]}
if mode in ("lost", "normal"): time.sleep(60)          # c has had time to read the new revision
PC = [(round(t - t_appr, 1), m, p[-40:], st, tag) for t, cl, m, p, st, tag in plog()[n_plog:] if cl == IP["c"]]
res_c_all = [l[:160] for _, l in node_events("c", t_appr) if "status uptime" not in l and "forward_" not in l and "attempt" not in l and "direct rung" not in l and "dialing" not in l][:30]
c_last = [l for _, l in node_events("c", t_appr) if "status uptime" not in l][-3:]
res = {"approve_rc": rc, "plan": out.strip().replace("\n", " | ")[:160], "download_ends_after_approve_s": None if t_end is None else round(t_end, 1),
       "lease_s": None if mode == "normal" else LEASE, "cause": cause, "c_last_lines": c_last, "c_node_all": res_c_all, "proxy_c_requests_after_approve": PC[:30], "a_still_reaches_web": curl_via("a", "http://127.0.0.1:18080/")}
end_ev = [t for t, l in node_events("c", t_appr, pat=r"SIGTERM|nothing proves|removed|exiting with status")]
res["c_session_end_s"] = end_ev[0] if end_ev else None            # when c's own node stopped serving (the download state lags behind it)
res["plan_full"] = out.strip().replace("\n", " | ")[:700]; res["plan_mentions_keys"] = bool(re.search(r"keys?\b", out, re.I))
said = any(re.search(r"remov|lease|proof|fresh|no longer|not (a )?member", l, re.I) for _, l in cause["c_node"])
if mode == "withheld":
    e = res["c_session_end_s"]
    res["result"] = "PASS" if (e is not None and e <= LEASE + 15 and said) else ("CHECK" if e is not None and e <= LEASE + 15 else "FAIL")
elif mode == "slice":     # promise: the session ends no later than the OLD head's proof (+ one tick); RED if it runs on to the end of the grant
    e = res["c_session_end_s"]
    res["result"] = "PASS" if (e is not None and e <= LEASE + 15 and said) else "FAIL"
elif mode == "lost":     # c gets the uniform 404 from the control plane, so its own process may run on until its last proof ends; the others drop it (see s11)
    e = res["c_session_end_s"]
    res["result"] = "PASS" if (e is not None and e <= LEASE + 15) else "FAIL"
else:
    res["result"] = "INFO"
res["c_says_why"] = said
res["c_says_no_connection"] = any(re.search(r"no connection|no longer (has|serves)|nothing to serve", l, re.I) for _, l in node_events("c", t_appr))
record("s03_" + mode, **res)
