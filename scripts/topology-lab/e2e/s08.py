#!/usr/bin/env python3
"""Scenario 8: a stolen portal session (the owner's login token, without the keeper's keys). Everything it can do is tried,
from a machine (`k`) that has no keeper state, with curl against the control plane."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
base()
tid = TOPO["id"]; U = f"http://{CP}:8081"
tok = open(f"{RUN}/cp/owner.jwt").read().strip()
def call(method, path, data=None, hdr=()):
    cmd = ["docker", "exec", "-i", f"{P}-k", "curl", "-s", "-m", "15", "-o", "/tmp/r", "-w", "%{http_code}", "-X", method, "-H", f"authorization: Bearer {tok}", *sum([["-H", h] for h in hdr], [])]
    if data is not None: cmd += ["--data-binary", data]
    r = subprocess.run(cmd + [U + path], capture_output=True, text=True)
    body = subprocess.run(["docker", "exec", f"{P}-k", "sh", "-c", "head -c 160 /tmp/r"], capture_output=True, text=True).stdout.replace("\n", " ")
    return r.stdout.strip(), body
tries = {
 "register another topology (POST /me/topology/v2)": call("POST", "/me/topology/v2", "{}"),
 "put a revision": call("PUT", f"/topology/v2/{tid}/revisions", "x"),
 "put a checkpoint": call("PUT", f"/topology/v2/{tid}/checkpoint", "x"),
 "put a lease proof": call("PUT", f"/topology/v2/{tid}/lease", "x"),
 "put staged slice": call("PUT", f"/topology/v2/{tid}/staged/aa", "x"),
 "post invites (make codes)": call("POST", f"/topology/v2/{tid}/invites", "{}"),
 "read claims": call("GET", f"/topology/v2/{tid}/claims"),
 "ack/delete claims": call("DELETE", f"/topology/v2/{tid}/claims"),
 "read the draft": call("GET", f"/topology/v2/{tid}/draft"),
 "put a draft": call("PUT", f"/topology/v2/{tid}/draft", "x"),
 "read reports": call("GET", f"/topology/v2/{tid}/reports"),
 "enrol a machine": call("POST", f"/topology/v2/{tid}/enroll", "{}"),
 "withdraw a member": call("POST", f"/topology/v2/{tid}/withdraw", "{}"),
 "read a slice": call("GET", f"/topology/v2/{tid}/slices/aa"),
}
not_refused = [k for k, (c, b) in tries.items() if c.startswith("2")]
# what the login alone can do: schedule the deletion, and it is seen and called off
code, body = call("DELETE", f"/me/topology/v2/{tid}")
rc, alert = keeper_once("owner")
head_before = call("GET", f"/topology/v2/{tid}/head")[0]
rc2, kept = ct("owner", "topology", "keeper", "keep")
still_there = curl_via("a", "http://127.0.0.1:18080/")
record("s08", result="PASS" if (not not_refused and code == "202" and "ALERT" in alert and still_there.startswith("200")) else "FAIL",
       refused_without_signature={k: v[0] for k, v in tries.items()}, accepted_with_login_only=not_refused,
       delete_with_login=f"{code} {body}", keeper_alert=[l for l in alert.splitlines() if "ALERT" in l][:1], head_while_deletion_waits=head_before,
       keep_command=kept.strip()[:80], service_still_reachable=still_there)
