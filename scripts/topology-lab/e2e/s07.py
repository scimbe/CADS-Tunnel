#!/usr/bin/env python3
"""Scenario 7: a hostile provider. The proxy sits between the machines and the control plane and CHANGES the answers; every lie is
checked for delivery in the proxy's own log (tag lie:*), then for what the machine did:
  - no session with a wrong peer (every session a opens afterwards is with a peer it already had before the lie),
  - the node says what it saw (a log line about the answer, not silence),
  - the lie is real: delivered > 0.
Lies: another node's slice; an older revision (replay after the node saw a newer one); another topology's head/lease/chain; one changed
byte in slice, chain and lease; claims changed on the way to the owner; a tampered invitation; a swapped invitation.
The edge address is not provider data in this implementation (it is the machine's own setting): nothing to change."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
res = {}
base()
tid = TOPO["id"]
SL = slice_paths()
res["slices_seen_for"] = sorted(SL)
bump = {"n": 0}
def doc_n():
    bump["n"] += 1
    return {**TOPO_FILE, "nodes": {**TOPO_FILE["nodes"], "b": {"kind": "single", "services": {"web": "203.0.116.30:8080", f"w{bump['n']}": "203.0.116.30:8080"}}}}
def set_rules(rules, mode="pass", who="mode"): json.dump({"mode": mode, "rules": rules}, open(f"{RUN}/proxy/{who}.json", "w"))
def peers(n, since=0.0, until=1e18):
    return set(re.findall(r"peer=([0-9a-f]{16,})", " ".join(l for _, l in node_events(n, since, until, r"state=open"))))
UNREAD = {"epoch", "number", "head", "hint_until"}   # fields of the answers that the node never reads (node/source_http.rs header comment)
def case(name, rules, restart=False, wait=30, pre=None, flip=False):
    """approve a new revision (or restart a) while the provider lies to a"""
    known = peers("a", 0)
    n0 = len(plog()); t0 = now()
    set_rules(rules)
    if restart:
        node_ctl("stop", "a"); time.sleep(1); node_start("a", "--forward", "web=18080")
    rc, out = plan_approve(doc_n(), name=f"s07-{bump['n']}.json")
    time.sleep(wait)
    lies = [x for x in plog()[n0:] if x[5].startswith("lie:")]
    said = [l for _, l in node_events("a", t0, pat=r"refus|reject|older|another|wrong|does not|not for|mismatch|invalid|verif|fail|ignor|stale|rollback|downgrad|signature|tamper|unusable|not accepted|cannot|could not|unexpected")
            if "status uptime" not in l and "forward_open" not in l and "ParkExpired" not in l][:5]
    window = [l[:120] for _, l in node_events("a", t0) if "status uptime" not in l and "forward_open" not in l and "forward_close" not in l][:6]
    new_peers = peers("a", t0) - known
    set_rules([])
    ok = bool(lies) and not new_peers and bool(said)
    field = None
    if flip:    # which field did the changed byte fall in? (the proxy says so in its log)
        infos = [l for l in subprocess.run(["docker", "logs", f"{P}-proxy"], capture_output=True, text=True).stderr.splitlines() if "FLIPINFO" in l and float(l.split()[0]) >= t0]
        m = re.search(r"field=(\S+)", infos[-1]) if infos else None; field = m.group(1) if m else None
        # a flip in a field the node never reads is accepted (no wrong peer, nothing to say); in signed bytes or broken JSON the answer must be refused AND said
        if lies and not new_peers and field in UNREAD: ok = True
    res[name] = {"result": "PASS" if ok else ("NOT-DELIVERED" if not lies else ("FAIL" if (new_peers or flip) else "SILENT")), "flip_field": field, "flip_field_unread_by_node": (field in UNREAD) if flip else None, "a_log_window": window, "approve_rc": rc, "lies_delivered": len(lies),
                 "lie_tags": sorted({x[5] for x in lies}), "lie_paths": sorted({x[3][-40:] for x in lies})[:4], "wrong_peer_sessions": len(new_peers),
                 "node_said": said, "lie_lines": [(round(x[0] - t0, 1),) + tuple(x[1:]) for x in lies][:6], "a_log_full": [l[:200] for _, l in node_events("a", t0) if "status uptime" not in l and "forward_" not in l][:40], "flip_info": [l[:200] for l in subprocess.run(["docker", "logs", f"{P}-proxy"], capture_output=True, text=True).stderr.splitlines() if "FLIPINFO" in l][-3:], "proxy_a_requests": [(round(x[0] - t0, 1), x[2], x[3][-48:], x[4], x[5]) for x in plog()[n0:] if x[1] == IP["a"]][:40], "a_still_reaches_web": curl_via("a", "http://127.0.0.1:18080/", 5)}
    time.sleep(8)
def a_rule(extra): return {"client": IP["a"], **extra}
T = f"/topology/v2/{tid}"
# single case on a freshly started node: s07.py flip <slice|chain|lease> [position, default the last byte]; the node prints each unusable answer once
# per five minutes, so a case that follows others can look silent for that reason alone
if len(sys.argv) > 2 and sys.argv[1] == "flip":
    what = sys.argv[2]; pos = int(sys.argv[3]) if len(sys.argv) > 3 else 10**6
    case(f"flip_{what}_at{pos if pos < 10**6 else 'end'}", [a_rule({"path_re": (re.escape(SL["a"]) + "$") if what == "slice" else rf"{T}/{what}", "flip_byte": pos})], flip=True)
    record("s07_flip_" + what, **res); sys.exit(0)
# 1. another node's slice instead of a's own
case("1_other_nodes_slice", [a_rule({"path_re": re.escape(SL["a"]) + "$", "swap_from": SL["b"]})])
# 3. another topology: a second topology of the same owner answers head, lease, chain (and revisions) for the first
rc, o = ct("owner", "topology", "init", "--url", "http://127.0.0.1:8081", "--scope", "other", "--file", write_topology("other.json", {**TOPO_FILE, "name": "other"}), env=owner_env())
m = re.search(r"topology ([0-9a-f]{64}) created", o); t2 = m.group(1) if m else None
res["second_topology"] = bool(t2)
if t2:
    case("3_other_topology", [a_rule({"path_re": rf"{T}/(head|lease|chain|revisions|checkpoint)", "upstream_sub": [tid, t2]})])
# 4. one changed byte, in the slice, the chain, the lease. Expected: a byte in a field the node never reads is accepted; a byte in signed data or broken JSON is refused and said (a silent accept there is a FAIL)
for what in ("slice", "chain", "lease"):
    path_re = (re.escape(SL["a"]) + "$") if what == "slice" else rf"{T}/{what}"
    for pos in (40, 300, 10**6):         # near the start, in the middle (if long enough), the very last byte
        case(f"4_changed_byte_{what}" + ("" if pos == 40 else f"_at{pos if pos < 10**6 else 'end'}"), [a_rule({"path_re": path_re, "flip_byte": pos})], flip=True)
# 2. an older revision: snapshot now, let a adopt a newer one, then replay the snapshot (head, slice, lease, chain) to a restarted a
subprocess.run(["docker", "exec", f"{P}-k", "curl", "-s", f"http://{PROXY}:8081/__proxy/snapshot"], capture_output=True)
rc, out = plan_approve(doc_n(), name="s07-new.json"); time.sleep(20)
res["a_adopted_newer"] = [l for _, l in node_events("a", 0, pat=r"running 1 connection\(s\) of revision")][-1:]
case("2_older_revision", [a_rule({"path_re": rf"{T}/(head|slices|lease|chain|revisions|checkpoint)", "replay": True})], restart=True, wait=25)
# 5. claims changed on the way to the owner, from the very first read (the owner reads them through the proxy's own mode file)
code, ofp = issue("c")
machines = lambda: re.search(r"machines (\d+)", ct("owner", "topology", "keeper", "status")[1]).group(1)
before = machines()
json.dump({"mode": "pass", "rules": [{"path_re": r"/claims", "method": "GET", "flip_byte": 40}]}, open(f"{RUN}/proxy/owner-mode.json", "w"))
n0 = len(plog())
rc, oj = raw_join("c", code, ofp)
fp = (re.search(r"Fingerprint of this machine: (\S+)", oj) or [None, ""])[1]
rc_l, o_l = ct("owner", "topology", "codes", "list")
shown = re.search(r"claim (\d+):", o_l)
rc_x, o_x = ct("owner", "topology", "codes", "confirm", "3", fp)
lies = [x for x in plog()[n0:] if x[5].startswith("lie:")]; after = machines()
json.dump({"mode": "pass"}, open(f"{RUN}/proxy/owner-mode.json", "w"))
rc_l2, o_l2 = ct("owner", "topology", "codes", "list"); mm = re.search(r"claim (\d+):", o_l2)
rc_ok, o_ok = ct("owner", "topology", "codes", "confirm", mm.group(1) if mm else "3", fp); final = machines()
burnt = rc_ok != 0     # the claim was refused for good: a hostile provider can make the owner burn an honest claim (availability, not safety)
res["5_claims_changed"] = {"result": "PASS" if (lies and not shown and after == before and rc_x != 0) else ("NOT-DELIVERED" if not lies else "FAIL"), "claim_burnt_by_the_lie": burnt,
    "lies_delivered": len(lies), "list_under_lie": [rc_l, o_l.strip()[:160]], "claim_shown_under_lie": bool(shown), "confirm_under_lie_rc": rc_x, "confirm_said": o_x.strip()[:140],
    "machines_before_after_lie_after_honest": [before, after, final], "honest_confirm_rc": rc_ok}
# 6. tampered and swapped invitations
code, ofp = issue("k")
bad = code[:60] + ("a" if code[60] != "a" else "b") + code[61:]
rc_t, o_t = raw_join("k", bad, ofp, scope="tamper")
res["6_tampered_invitation"] = {"result": "PASS" if rc_t != 0 and o_t.strip() else "FAIL", "rc": rc_t, "said": o_t.strip().splitlines()[-1][:150] if o_t.strip() else ""}
rc_i, o_i = raw_join("c", code, ofp, scope="swap", label="intruder")
fp_i = (re.search(r"Fingerprint of this machine: (\S+)", o_i) or [None, ""])[1]
rc_l, lst = ct("owner", "topology", "codes", "list", "--scope", "default")
mm = re.search(r"claim (\d+): .*intruder", lst)
rc_s, o_s = ct("owner", "topology", "codes", "confirm", mm.group(1) if mm else "0", "0000-wrong-fingerprint")
res["7_swapped_invitation"] = {"result": "PASS" if rc_s != 0 else "FAIL", "claim_listed": bool(mm), "confirm_with_the_wrong_fingerprint_rc": rc_s, "said": o_s.strip().splitlines()[-1][:150] if o_s.strip() else ""}
res["edge_address"] = "not provider data here (the machine's own setting): not applicable"
verdicts = [v["result"] for v in res.values() if isinstance(v, dict) and "result" in v]
res["result"] = "PASS" if verdicts and all(v == "PASS" for v in verdicts) else ("CHECK" if set(verdicts) <= {"PASS", "NOT-DELIVERED", "SILENT"} else "FAIL")
record("s07", **res)
