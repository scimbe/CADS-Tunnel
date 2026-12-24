#!/usr/bin/env python3
"""Scenario 1: from nothing to a working connection. Login, create, invite, join, approve, a reaches the
service on b. Counts the commands a user types."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *

t0 = now()
open(f"{RUN}/edge/edge-cert.hex", "w").write(open(f"{RUN}/edge/edge-cert.der", "rb").read().hex())
tid, code = create()
t_created = now()
sec_a, o_a = invite_join("a")
sec_b, o_b = invite_join("b")
FIXED = [fix_relay("a"), fix_relay("b")]
node_start("b")
node_start("a", "--forward", "web=18080")
t_started = now()
ok_after = wait_for(lambda: curl_via("a", "http://127.0.0.1:18080/").startswith("200"), 120, 2)
body = curl_via("a", "http://127.0.0.1:18080/blob/1048576")
t_first = ok_after
cmds = COUNT["n"] + 2  # + the two `node run` lines, which were started by node.sh outside run()
record("s01", result="PASS" if (ok_after is not None and not MISMATCH) else "FAIL", user_commands=cmds,
       seconds_nodes_started_to_first_200=None if ok_after is None else round(ok_after, 1),
       seconds_total=round(now() - t0, 1), invite_join_a_s=round(sec_a, 1), invite_join_b_s=round(sec_b, 1), blob_1MiB=body, relay_workaround_needed=FIXED)
