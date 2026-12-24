"""Helpers for the scenario scripts. They run on the lab host and drive the lab containers with
docker exec, the way a user would type the commands. Every command a *user* would have to type is
recorded in the transcript (RUN/transcript.log) and counted; helper work of the lab itself is not."""
import json, os, re, subprocess, time

P = "topo-e2e"
RUN = os.environ.get("RUN", os.path.expanduser("~/scratch/topo/e2e/run"))
IPN = {}
EDGE, CP, PROXY = "203.0.115.11", "203.0.115.10", "203.0.115.12"
IP = {"owner": "203.0.115.20", "a": "203.0.115.21", "b": "203.0.115.22", "c": "203.0.115.23", "k": "203.0.115.24"}
AGENT = "/bin-topo/ct-agent"
IPN.update({v: k for k, v in IP.items()})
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
    # the service machine must be told it may dial the service's (non-loopback) address: `--allow-target` (a place a user gets stuck)
    if n == "b" and os.environ.get("E2E_JOIN", "v2") == "v2" and "--allow-target" not in extra: extra = (*extra, "--allow-target", "203.0.116.30")
    subprocess.run([os.path.join(HERE, "node.sh"), "start", n, *extra], check=True)


def node_ctl(act, n): return subprocess.run([os.path.join(HERE, "node.sh"), act, n], capture_output=True, text=True)


def node_log(n): return open(f"{RUN}/{n}/node.log", errors="replace").read() if os.path.exists(f"{RUN}/{n}/node.log") else ""


def machine_settings(n, *extra):
    """The lab's stand-in for 'tell the node where the edge is' (see README, defect)."""
    subprocess.run(["python3", os.path.join(HERE, "machine.py"), RUN, n, IP[n], *extra], check=True)


def proc_count(c, pat):
    r = subprocess.run(["docker", "exec", f"{P}-{c}", "sh", "-c", f"ps -eo args | grep -c '{pat}'"], capture_output=True, text=True)
    return int(r.stdout.strip() or 0)


def curl_via(c, url, secs=20):
    r = subprocess.run(["docker", "exec", f"{P}-{c}", "curl", "-sS", "-m", str(secs), "-o", "/dev/null", "-w", "%{http_code} %{time_total}", url], capture_output=True, text=True)
    return (r.stdout.strip() or r.stderr.strip())


def record(name, **kv):
    d = json.load(open(RESULTS)) if os.path.exists(RESULTS) else {}
    try:
        import flow as _f; kv.setdefault("owner_fingerprint_refused_by_join", len(_f.MISMATCH))
    except Exception: pass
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


def blob_sha(n):
    """SHA-256 of the n bytes web.py serves at /blob/<n> (the same generator, so a transfer can be checked)."""
    import hashlib
    block = hashlib.sha256(b"topo-e2e").digest() * 2048
    h = hashlib.sha256(); out = 0
    while out < n:
        c = block[: min(len(block), n - out)]; h.update(c); out += len(c)
    return h.hexdigest()


def longget(machine, port, nbytes, rate="200k", name="lg"):
    """Start a slow download of /blob/<nbytes> in the machine (one TCP connection, a whole-run checksum)."""
    f = f"/run/lab/{machine}/{name}.out"; st = f"/run/lab/{machine}/{name}.rc"
    subprocess.run(["docker", "exec", "-d", f"{P}-{machine}", "sh", "-c",
                    f"rm -f {f} {st}; curl -sS --limit-rate {rate} -m 3000 -o {f} http://127.0.0.1:{port}/blob/{nbytes}; echo $? > {st}"], check=True)


def longget_state(machine, nbytes, name="lg"):
    """('running'|'ok'|'broken', bytes so far)"""
    f = f"{RUN}/{machine}/{name}.out"; st = f"{RUN}/{machine}/{name}.rc"
    size = os.path.getsize(f) if os.path.exists(f) else 0
    if not os.path.exists(st): return "running", size
    rc = open(st).read().strip()
    if rc == "0":
        import hashlib
        h = hashlib.sha256(open(f, "rb").read()).hexdigest()
        return ("ok" if h == blob_sha(nbytes) else "corrupt"), size
    return "broken", size


def children(n):
    """Number of channel child processes of the node on machine n."""
    return proc_count(n, "[n]ode run --channel-child")


def fix_relay(n):
    """Workaround for defect D6 (join --edge stores the broker port as the relay port): while the join
    command has no relay option, set the relay port the edge really uses. A no-op once the agent does it."""
    p = f"{RUN}/{n}/state/topology/default/node/node.json"
    j = json.load(open(p)); s = dict((k, v) for k, v in j["channel_settings"])
    if s.get("CT_CHANNEL_RELAY") == s.get("CT_CHANNEL_BROKER"):
        j["channel_settings"] = [[k, v.rsplit(":", 1)[0] + ":4441" if k == "CT_CHANNEL_RELAY" else v] for k, v in j["channel_settings"]]
        json.dump(j, open(p, "w"), indent=2)
        return True
    return False


def keeper_start(machine="owner", scope="default", who="owner"):
    """The resident keeper (renews the freshness proof and the grants), as a service would run it; a pid file and a log."""
    R = f"/run/lab/{machine}"
    subprocess.run(["docker", "exec", "-d", f"{P}-{machine}", "bash", "-c",
        f"echo $$ > {R}/keeper.pid; HOME={R}/home CT_AGENT_STATE_DIR={R}/state CT_OIDC_TOKEN_FILE=/run/lab/cp/{who}.jwt "
        f"exec {AGENT} topology keeper --scope {scope} > >(python3 /repo/scripts/topology-lab/e2e/stamp.py >> {R}/keeper.log) 2>&1"], check=True)


def keeper_stop(machine="owner", kill="TERM"):
    R = f"/run/lab/{machine}"
    return subprocess.run(["docker", "exec", f"{P}-{machine}", "sh", "-c", f"kill -{kill} $(cat {R}/keeper.pid)"], capture_output=True, text=True)


def plog():
    """the proxy's log as tuples (time, client, method, path, status, tag)"""
    r = subprocess.run(["docker", "logs", f"{P}-proxy"], capture_output=True, text=True)
    out = []
    for l in (r.stdout + r.stderr).splitlines():
        p = l.split(" ", 5)
        if len(p) >= 6:
            try: out.append((float(p[0]), p[1], p[2], p[3], p[4], p[5]))
            except ValueError: pass
    return out


def slice_paths():
    """{machine: slice path} read from what each machine asked the proxy for"""
    got = {}
    for t, cl, m, path, st, tag in plog():
        if m == "GET" and "/slices/" in path and st == "200":
            for n, ip in IP.items():
                if cl == ip: got.setdefault(n, path)
    return got


def stamped_log(path, since=0.0, until=1e18, pat=None):
    """lines of a stamped log file (unix time first) between two times, optionally filtered by regex"""
    out = []
    if not os.path.exists(path): return out
    for l in open(path, errors="replace"):
        ts, _, rest = l.partition(" ")
        try: t = float(ts)
        except ValueError: continue
        if since <= t <= until and (pat is None or re.search(pat, rest)): out.append((round(t - since, 1), rest.rstrip()[:200]))
    return out


def edge_log(since=0.0, until=1e18, pat=None): return stamped_log(f"{RUN}/logs/edge.log", since, until, pat)


def node_events(n, since=0.0, until=1e18, pat=None): return stamped_log(f"{RUN}/{n}/node.log", since, until, pat)
