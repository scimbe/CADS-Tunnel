#!/usr/bin/env python3
"""Scenario 3: remove c. How long until c's session ends (a) normally, (b) when the control plane withholds the new
revision (the proxy in front of it serves old answers to the nodes). usage: s03.py normal|withheld"""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
mode = sys.argv[1]
base(lease_secs=120 if mode == 'withheld' else None); t_c, _ = add_c()
N = 40 * 1024 * 1024
longget("c", 18080, N, rate="100k")       # a long connection through c's session
time.sleep(5)
assert longget_state("c", N)[0] == "running"
if mode == "withheld":
    for f in ("mode.json", "edge-mode.json"): json.dump({"mode": "freeze"}, open(f"{RUN}/proxy/{f}", "w"))
    time.sleep(3)
t_appr0 = now()
rc, out = plan_approve(TOPO_FILE, name="demo3.json")
t_appr = now()
def ended(): return longget_state("c", N)[0] != "running"
w = wait_for(ended, 500 if mode == "withheld" else 150, 0.5)
t_end = None if w is None else now() - t_appr
def after(n, pat):
    out = []
    for l in node_log(n).splitlines():
        ts, _, rest = l.partition(" ")
        try: t = float(ts)
        except ValueError: continue
        if t >= t_appr0 and re.search(pat, rest): out.append((round(t - t_appr, 1), rest[:110]))
    return out[:6]
ev = after("c", "forward session ended|closed by peer|session failed|channel_session.*state=close|refused the channel join|grant end")
res = {"approve_rc": rc, "c_session_ends_after_approve_s": ev[0][0] if ev else None, "plan": out.strip().replace("\n", " | ")[:200],
       "approve_to_c_download_ends_s": None if t_end is None else round(t_end, 1),
       "c_children_after": children("c"),
       "b_events_after_approve": after("b", "running|SIGTERM|enrolled"), "c_events_after_approve": after("c", "running|SIGTERM|refused|removed|taken out|session ended|lease|fresh|stop"),
       "a_still_reaches_web": curl_via("a", "http://127.0.0.1:18080/")}
res["result"] = "INFO"
record("s03_" + mode, **res)
