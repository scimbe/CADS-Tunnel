"""Helpers for the scenario scripts. They run on the lab host and drive the lab containers with
docker exec, the way a user would type the commands. Every command a *user* would have to type is
recorded in the transcript (RUN/transcript.log) and counted; helper work of the lab itself is not."""
import json, os, re, subprocess, time

P = "topo-e2e"
RUN = os.environ.get("RUN", os.path.expanduser("~/scratch/topo/e2e/run"))
EDGE, CP, PROXY = "203.0.115.11", "203.0.115.10", "203.0.115.12"
IP = {"owner": "203.0.115.20", "a": "203.0.115.21", "b": "203.0.115.22", "c": "203.0.115.23", "k": "203.0.115.24"}
AGENT = "/bin-topo/ct-agent"
HERE = os.path.dirname(os.path.abspath(__file__))
TOPO = {"id": None}
COUNT = {"n": 0}
RESULTS = os.path.join(RUN, "results.json")


def now(): return time.time()


def run(c, *cmd, env=None, inp=None, timeout=300, user=True, check=False):
    """docker exec in machine c. HOME and the state dir are the machine's own."""
    e = {"HOME": f"/run/lab/{c}/home", "CT_AGENT_STATE_DIR": f"/run/lab/{c}/state"}
    e.update(env or {})
    args = ["docker", "exec", "-i"] + [x for k, v in e.items() for x in ("-e", f"{k}={v}")] + [f"{P}-{c}", *cmd]
    t0 = now()
    try:
        r = subprocess.run(args, capture_output=True, text=True, input=inp, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or ""); rc = r.returncode
    except subprocess.TimeoutExpired:
        out, rc = "timeout", 124
    if user:
        COUNT["n"] += 1
        with open(os.path.join(RUN, "transcript.log"), "a") as f:
            shown = " ".join(x if not re.fullmatch(r"[0-9a-f]{40,}", x) else x[:12] + ".." for x in cmd)
            f.write(f"[{time.strftime('%H:%M:%S')}] {c}$ {shown}  -> rc={rc} ({now()-t0:.1f}s)\n")
    if check and rc: raise RuntimeError(f"{c}: {cmd[:4]} rc={rc}: {out[-300:]}")
    return rc, out


def owner_env(who="owner"): return {"CT_OIDC_TOKEN_FILE": f"/run/lab/cp/{who}.jwt"}


def ct(c, *a, env=None, inp=None, **kw): return run(c, AGENT, *a, env=env, inp=inp, **kw)


def keeper_once(c="owner"): return ct(c, "topology", "keeper", "--once")


def node_start(n, *extra):
    subprocess.run([os.path.join(HERE, "node.sh"), "start", n, *extra], check=True)


def node_ctl(act, n): return subprocess.run([os.path.join(HERE, "node.sh"), act, n], capture_output=True, text=True)


def node_log(n): return open(f"{RUN}/{n}/node.log", errors="replace").read() if os.path.exists(f"{RUN}/{n}/node.log") else ""


def machine_settings(n, *extra):
    """The lab's stand-in for 'tell the node where the edge is' (see README, defect)."""
    subprocess.run(["python3", os.path.join(HERE, "machine.py"), RUN, n, IP[n], *extra], check=True)


def proc_count(c, pat):
    r = subprocess.run(["docker", "exec", f"{P}-{c}", "sh", "-c", f"ps -eo args | grep -F '{pat}' | grep -v grep | wc -l"], capture_output=True, text=True)
    return int(r.stdout.strip() or 0)


def curl_via(c, url, secs=20):
    r = subprocess.run(["docker", "exec", f"{P}-{c}", "curl", "-sS", "-m", str(secs), "-o", "/dev/null", "-w", "%{http_code} %{time_total}", url], capture_output=True, text=True)
    return (r.stdout.strip() or r.stderr.strip())


def record(name, **kv):
    d = json.load(open(RESULTS)) if os.path.exists(RESULTS) else {}
    d[name] = kv
    json.dump(d, open(RESULTS, "w"), indent=1)
    print(name, json.dumps(kv))


def wait_for(fn, secs, step=1.0):
    t0 = now()
    while now() - t0 < secs:
        v = fn()
        if v: return now() - t0
        time.sleep(step)
    return None
