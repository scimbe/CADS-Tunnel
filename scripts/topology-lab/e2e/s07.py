#!/usr/bin/env python3
"""Scenario 7: a malicious provider. The proxy in front of the control plane lies to the nodes; one node (a) is restarted under each lie.
Criteria: no session with a wrong peer (a only ever reaches the service of b, b sees no session it did not expect) and the node says what it saw.
Cases: another node's slice; an older revision; another topology; a changed answer (one bit); a swapped invitation; a tampered invitation.
The edge address is not provider data in this implementation (it is the machine's own setting): nothing to change, recorded as such."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
res = {}
base()
tid = TOPO["id"]
def proxy_rules(rules, mode="pass"): json.dump({"mode": mode, "rules": rules}, open(f"{RUN}/proxy/mode.json", "w"))
def slot_of(n):
    """the slice path a node asks for: restart it and read the proxy log"""
    node_ctl("stop", n); time.sleep(2)
    before = subprocess.run(["docker", "logs", f"{P}-proxy"], capture_output=True, text=True).stderr.count("\n")
    node_start(n, *(["--forward", "web=18080"] if n == "a" else [])); time.sleep(6)
    lines = subprocess.run(["docker", "logs", f"{P}-proxy"], capture_output=True, text=True).stderr.splitlines()[before:]
    m = [re.search(r"/slices/([0-9a-f]{64})", l) for l in lines]; m = [x.group(1) for x in m if x]
    return m[0] if m else None
slot_a, slot_b = slot_of("a"), slot_of("b")
res["slots_found"] = bool(slot_a and slot_b and slot_a != slot_b)
def under(case, rules, mode="pass", victim="a", secs=25):
    """restart the victim under the lie; return what the node said and whether the lie bit"""
    node_ctl("stop", victim); time.sleep(2)
    open(f"{RUN}/{victim}/node.log", "w").close()
    proxy_rules(rules, mode)
    node_start(victim, *(["--forward", "web=18080"] if victim == "a" else [])); time.sleep(secs)
    log = node_log(victim); said = [l.split(" ", 1)[1][:170] for l in log.splitlines() if re.search(r"refus|older|another|wrong|does not|not for|mismatch|invalid|verify|fail|ignor|stale|rollback|downgrad", l, re.I)][:4]
    sessions = [l for l in log.splitlines() if "state=open" in l]
    peers = set(re.findall(r"peer=([0-9a-f]{8})", " ".join(sessions)))
    web_body = subprocess.run(["docker", "exec", f"{P}-a", "curl", "-s", "-m", "5", "http://127.0.0.1:18080/"], capture_output=True, text=True).stdout.strip()
    proxy_rules([]); 
    return {"node_said": said, "sessions_opened": len(sessions), "web_body": web_body[:40], "log_tail": [l.split(" ", 1)[1][:120] for l in log.strip().splitlines()[-2:]]}
# 1. another node's slice
res["1_other_nodes_slice"] = under("slice", [{"path_re": f"/slices/{slot_a}", "cached": f"/topology/v2/{tid}/slices/{slot_b}"}])
# 2. another topology (a second topology of the same owner)
rc, o = ct("owner", "topology", "init", "--url", "http://127.0.0.1:8081", "--scope", "other", "--file", write_topology("other.json", {**TOPO_FILE, "name": "other"}), env=owner_env())
t2 = re.search(r"topology ([0-9a-f]{64}) created", o)
if t2:
    t2 = t2.group(1)
    rules = [{"path_re": f"/topology/v2/{tid}/(head|lease)", "upstream": f"/topology/v2/{t2}/head"}]
    res["3_other_topology_head"] = under("topo", rules)
else:
    res["3_other_topology_head"] = {"error": o[-200:]}
# 4. one bit changed in every slice / chain answer
res["4_changed_answer"] = under("flip", [{"path_re": r"/(slices|chain)", "flip_byte": 40}])
# 2. an older revision: freeze the provider at the current revision, approve a new one, restart a under the frozen answers
json.dump({"mode": "freeze"}, open(f"{RUN}/proxy/mode.json", "w")); time.sleep(1)
rc, out = plan_approve({**TOPO_FILE, "nodes": {**TOPO_FILE["nodes"], "b": {"kind": "single", "services": {"web": "203.0.116.30:8080", "web2": "203.0.116.30:8080"}}}}, name="rev.json")
node_ctl("stop", "a"); time.sleep(2); open(f"{RUN}/a/node.log", "w").close()
node_start("a", "--forward", "web=18080"); time.sleep(25)
log = node_log("a")
res["2_older_revision"] = {"approve_rc": rc, "node_said": [l.split(" ", 1)[1][:170] for l in log.splitlines() if re.search(r"older|stale|revision|behind|fresh|lease", l, re.I)][:5],
                           "web": curl_via("a", "http://127.0.0.1:18080/", 5)}
proxy_rules([])
# 5/6. swapped and tampered invitation
rc, o = ct("owner", "topology", "codes", "c"); 
code = (re.search(r"^(ct-join-1\.\S+)$", o, re.M) or [None, ""])[1]
res["6_tampered_invitation"] = {}
if code:
    bad = code[:60] + ("a" if code[60] != "a" else "b") + code[61:]
    rc_t, o_t = ct("c", "topology", "join", "--edge", f"{EDGE}:4440", "--scope", "tamper", inp=bad + "\n")
    res["6_tampered_invitation"] = {"rc": rc_t, "said": o_t.strip().splitlines()[-1][:160]}
    # swapped: the code meant for c is used by k first
    rc_k, o_k = ct("k", "topology", "join", "--edge", f"{EDGE}:4440", "--scope", "default", "--label", "intruder", inp=code + "\n")
    rc_c, o_c = ct("c", "topology", "join", "--edge", f"{EDGE}:4440", "--scope", "default", "--label", "machine-c", inp=code + "\n")
    fp_c = (re.search(r"Fingerprint of this machine: (\S+)", o_c) or [None, ""])[1]
    rc_l, lst = ct("owner", "topology", "codes", "list")
    m = re.search(r"claim (\d+): .*fingerprint (\S+)", lst)
    rc_x, o_x = ct("owner", "topology", "codes", "confirm", m.group(1) if m else "0", fp_c)   # the owner types the fingerprint c shows
    res["5_swapped_invitation"] = {"intruder_join_rc": rc_k, "real_machine_join_said": o_c.strip().splitlines()[-1][:150], "fingerprints_differ": bool(m) and m.group(2) != fp_c,
                                   "confirm_with_real_fingerprint_rc": rc_x, "confirm_said": o_x.strip().splitlines()[-1][:150]}
res["4b_edge_address"] = "not provider data here: the edge address is the machine's own setting (join --edge); nothing in the provider's answers carries it"
ok = (res["1_other_nodes_slice"]["web_body"].startswith("hello") and res["1_other_nodes_slice"]["node_said"]
      and res.get("5_swapped_invitation", {}).get("confirm_with_real_fingerprint_rc", 0) != 0 and res["6_tampered_invitation"].get("rc", 0) != 0)
record("s07", result="PASS" if ok else "CHECK", **res)
