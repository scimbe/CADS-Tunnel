#!/usr/bin/env python3
"""The existing features in parallel (scenario 10): a classic tunnel and a classic channel on the
same edge and control plane as the signed topology.

  classic.py start     make a tunnel (agent on `owner`, client on `k`) and a classic pipe channel (accept on
                       `owner`, initiate on `k`, plane-brokered through the edge, grant v1), start the channel
                       traffic in the background (seeded stream, echo, byte-for-byte comparison)
  classic.py probe     one tunnel round trip now; prints a JSON line {"tunnel": true|false, ...}
  classic.py finish    wait for the channel run to end, print its summary
Everything is run with docker exec on the lab containers, as a user would run the commands.
Environment: RUN (host run dir, default ~/scratch/topo/e2e/run), CHAN_SECS (channel run length)."""
import json, os, re, subprocess, sys, time

P = "topo-e2e"; EDGE = "203.0.115.11"; CP = "203.0.115.10"
RUN = os.environ.get("RUN", os.path.expanduser("~/scratch/topo/e2e/run"))
A = "/bin-topo/ct-agent"; NODE = "/repo/scripts/topology-lab/measure/node.py"
PROV = "/repo/scripts/channel-ops/provision-link-channel.sh"
D = os.path.join(RUN, "classic")


def dx(c, *cmd, env=None, check=True, inp=None):
    e = [x for k, v in (env or {}).items() for x in ("-e", f"{k}={v}")]
    r = subprocess.run(["docker", "exec", "-i", *e, f"{P}-{c}", *cmd], capture_output=True, text=True, input=inp)
    if check and r.returncode:
        raise SystemExit(f"{c}: {cmd[:3]} failed: {r.stderr[-400:]}")
    return r


def exports(t):
    return {l[7:].split("=", 1)[0]: l.split("=", 1)[1].strip("'\"") for l in t.splitlines() if l.startswith("export ")}


def envfile(path, env):
    old = os.umask(0o077)
    with open(path, "w") as f:
        for k, v in env.items(): f.write(f"{k}={v}\n")
    os.umask(old)


def start():
    os.makedirs(D, exist_ok=True); os.chmod(D, 0o700)
    admin = open(f"{RUN}/cp/admin").read().strip()
    jwt = open(f"{RUN}/cp/owner.jwt").read().strip()
    cert = open(f"{RUN}/edge/edge-cert.der", "rb").read().hex()
    # --- tunnel: an echo origin behind an enrolled agent on `owner`, a client on `k`
    open(f"{D}/echo.py", "w").write(
        "import socket, threading\ns = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 8443)); s.listen(64)\n"
        "def h(c):\n    try:\n        while True:\n            d = c.recv(65536)\n            if not d: break\n            c.sendall(d)\n    except OSError: pass\n    c.close()\n"
        "while True:\n    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()\n")
    subprocess.run(["docker", "exec", "-d", f"{P}-owner", "python3", "/run/lab/classic/echo.py"], check=True)
    tok = json.loads(dx("owner", "curl", "-sS", "-X", "POST", f"http://{CP}:8081/enroll/issue", "-H", "content-type: application/json",
                        "-H", f"x-ct-admin-token: {admin}", "-d", '{"tenant":"t1"}').stdout)["token"]
    subprocess.run(["docker", "exec", "-d", f"{P}-owner", "sh", "-c",
        f"export CT_AGENT_CP_URL=http://127.0.0.1:8081 CT_AGENT_JOIN_TOKEN={tok} CT_AGENT_ID=e2e-classic CT_AGENT_EDGE={EDGE}:4433 CT_AGENT_ORIGIN=127.0.0.1:8443 "
        f"CT_AGENT_EDGE_CERT=/run/lab/edge/edge-cert.der CT_AGENT_CAPABILITY_OUT=/run/lab/classic/cap.bin CT_AGENT_STATE_DIR=/tmp/classic-agent HOME=/tmp; "
        f"echo $$ > /run/lab/classic/agent.pid; exec {A} onboard > /run/lab/classic/agent.log 2>&1"], check=True)
    for _ in range(60):
        if os.path.exists(f"{D}/cap.bin") and os.path.getsize(f"{D}/cap.bin"): break
        time.sleep(0.5)
    else:
        raise SystemExit("classic tunnel: the agent did not write a capability")
    # --- channel: keys, operator, registration and grants as `channel-ops/provision-link-channel.sh` does it
    keys = {n: exports(dx(n, A, "channel", "init").stdout) for n in ("owner", "k")}
    op = dx("owner", A, "channel", "operator-init").stdout
    op_key = re.search(r"^export CT_CHANNEL_OPERATOR_KEY=(\S+)", op, re.M).group(1)
    op_pub = re.search(r"operator_pubkey = (\S+)", op).group(1)
    prov = f"{D}/provision.env"
    envfile(prov, {"CT_AGENT": A, "CT_AGENT_CP_URL": f"http://{CP}:8081", "OIDC_TOKEN": jwt, "OPERATOR_KEY": op_key, "OPERATOR_PUBKEY": op_pub,
        "SIDE_A_NAME": "ini", "SIDE_A_HOLDER_KEY": keys["k"]["CT_CHANNEL_HOLDER_KEY"], "SIDE_A_NOISE_KEY": keys["k"]["CT_CHANNEL_NOISE_KEY"], "SIDE_A_NOISE_PUBKEY": keys["k"]["CT_CHANNEL_NOISE_PUBKEY"],
        "SIDE_B_NAME": "acc", "SIDE_B_HOLDER_KEY": keys["owner"]["CT_CHANNEL_HOLDER_KEY"], "SIDE_B_NOISE_KEY": keys["owner"]["CT_CHANNEL_NOISE_KEY"], "SIDE_B_NOISE_PUBKEY": keys["owner"]["CT_CHANNEL_NOISE_PUBKEY"],
        "GRANT_TTL_SECS": "86400"})
    out = subprocess.run(["docker", "exec", "-i", f"{P}-owner", "sh", "-c", f"set -a; . /run/lab/classic/provision.env; set +a; bash {PROV}"], capture_output=True, text=True)
    os.remove(prov)
    if out.returncode: raise SystemExit("provision failed: " + out.stderr[-400:])
    grant = {"k": re.search(r"^ini_GRANT=(\S+)", out.stdout, re.M).group(1), "owner": re.search(r"^acc_GRANT=(\S+)", out.stdout, re.M).group(1)}
    peer = {"owner": "k", "k": "owner"}
    secs = int(os.environ.get("CHAN_SECS", "120"))
    for n in ("owner", "k"):
        p = peer[n]
        envfile(f"{D}/{n}.env", {"CT_CHANNEL_BROKER": f"{EDGE}:4440", "CT_CHANNEL_RELAY": f"{EDGE}:4441", "CT_AGENT_CP_URL": "http://127.0.0.1:8081",
            "CT_CHANNEL_ROLE": "accept" if n == "owner" else "initiate", "CT_CHANNEL_HOLDER_KEY": keys[n]["CT_CHANNEL_HOLDER_KEY"], "CT_CHANNEL_NOISE_KEY": keys[n]["CT_CHANNEL_NOISE_KEY"],
            "CT_CHANNEL_GRANT": grant[n], "CT_CHANNEL_REQUIRE_PEER_GRANT": "1", "CT_CHANNEL_OPERATOR_PUBKEY": op_pub,
            "CT_CHANNEL_PEER_PIN": f"holder:{keys[p]['CT_CHANNEL_HOLDER_PUBKEY']},noise:{keys[p]['CT_CHANNEL_NOISE_PUBKEY']}",
            "CT_CHANNEL_RELAY_ONLY": "1", "CT_CHANNEL_FRONT_DOOR_CERT": cert})
    common = ["--agent", A, "--env-file", None, "--state-dir", None, "--log", None]
    def go(n, sub, extra):
        a = [NODE, sub, "--agent", A, "--env-file", f"/run/lab/classic/{n}.env", "--state-dir", f"/tmp/classic-{n}", "--log", f"/run/lab/classic/{n}.jsonl", *extra]
        subprocess.run(["docker", "exec", "-d", f"{P}-{n}", "python3", *a], check=True)
    go("owner", "pipe-accept", ["--duration", str(secs + 20)])
    time.sleep(1)
    go("k", "pipe-drive", ["--duration", str(secs), "--rate", "65536", "--open-timeout", "60"])
    print(json.dumps({"started": True, "channel_secs": secs}))


def probe():
    r = dx("k", "sh", "-c", f"CT_CLIENT_CAPABILITY=/run/lab/classic/cap.bin CT_CLIENT_EDGE_CERT=/run/lab/edge/edge-cert.der CT_CLIENT_PAYLOAD=hello-e2e "
           "CT_CLIENT_ITERATIONS=1 timeout 30 /bin-topo/ct-client 2>&1 | tail -n 3", check=False)
    print(json.dumps({"tunnel": "round-trip OK" in r.stdout, "t": time.time(), "tail": r.stdout.strip()[-120:]}))


def finish():
    time.sleep(1)
    rows = [json.loads(l) for l in open(f"{D}/k.jsonl") if l.strip()] if os.path.exists(f"{D}/k.jsonl") else []
    s = [r for r in rows if r.get("kind") == "summary"]
    print(json.dumps({"channel": s[-1] if s else rows[-1:] }))


{"start": start, "probe": probe, "finish": finish}[sys.argv[1]]()
