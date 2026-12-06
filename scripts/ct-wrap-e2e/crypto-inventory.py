#!/usr/bin/env python3
"""Crypto inventory of the hosts: which paths rest on classic cryptography alone.

    crypto-inventory.py --host NAME=SSH_TARGET [...] [--hosts-file FILE] [--json FILE] [--timeout SECS]

For every host (SSH_TARGET is what `ssh` is given; FILE holds one NAME=SSH_TARGET per line and
stays outside the repository, as do the targets) it reads, and changes nothing:

  ssh        the key exchange and host key the SSH connection negotiates, and what the server
             offers (`ssh -vv`, no command but `true`);
  tls        every listening TCP port: does it answer a TLS 1.3 ClientHello, and which key
             exchange group does it choose when X25519MLKEM768 is offered next to X25519 and
             P-256; the key type of its certificate;
  udp        listening UDP ports are listed (QUIC is not probed);
  ct-agent   running ct-agent processes: version (the binary of the process is asked with
             `--version`, the one thing this script starts on a host), and the mesh-pq settings
             (CT_MESH_E2E, CT_TUNNEL_E2E, CT_CLIENT_E2E and their end dates) -- these names
             only, nothing else of an environment is read out.

On the host it runs one Python script through `ssh HOST python3 -I -` (standard library,
nothing written, no sudo). Deterministic: no model, no network beyond the hosts; rows sorted.

Verdict per row, under the model "RSA and ECC are broken, ML-KEM-768 and ML-DSA-65 hold":
  classic    key agreement AND authentication are classic: nothing holds
  kex-pq     the key agreement is hybrid, the authentication (host key, certificate) classic:
             a recording stays closed, an active attacker who forges the key gets in
  n/a        no cryptography of its own on this port (not TLS), or not determined
Exit 0: no row is `classic`. Exit 1: at least one is. Exit 3: a host could not be read.
"""
import json
import subprocess
import sys

PQ_KEX = ("sntrup761", "mlkem", "kyber", "frodo")

# Runs on the host. Prints one JSON document.
REMOTE = r'''
import json, os, re, socket, ssl, subprocess, sys
GROUPS = {0x11ec: "X25519MLKEM768", 0x11eb: "SecP256r1MLKEM768", 0x001d: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1"}
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
OIDS = [("2a864886f70d010101", "RSA"), ("2a8648ce3d0201", "ECDSA"), ("2b6570", "Ed25519"), ("2b6571", "Ed448"),
        ("608648016503040311", "ML-DSA-44"), ("608648016503040312", "ML-DSA-65"), ("608648016503040313", "ML-DSA-87")]
MODE_KEYS = ("CT_MESH_E2E", "CT_MESH_E2E_UNTIL", "CT_TUNNEL_E2E", "CT_TUNNEL_E2E_UNTIL", "CT_CLIENT_E2E", "CT_CLIENT_E2E_UNTIL")

def run(args):
    try:
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout.decode("utf-8", "replace")
    except Exception:
        return ""

def ext(kind, body):
    return kind.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body

def client_hello():
    groups = b"".join(g.to_bytes(2, "big") for g in (0x11ec, 0x001d, 0x0017))
    sigs = b"".join(s.to_bytes(2, "big") for s in (0x0403, 0x0804, 0x0401, 0x0807, 0x0805, 0x0806, 0x0503, 0x0501, 0x0601))
    share = (0x001d).to_bytes(2, "big") + (32).to_bytes(2, "big") + os.urandom(32)
    exts = (ext(0x002b, b"\x02\x03\x04") + ext(0x000a, len(groups).to_bytes(2, "big") + groups)
            + ext(0x000d, len(sigs).to_bytes(2, "big") + sigs) + ext(0x0033, len(share).to_bytes(2, "big") + share))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs

def tls_group(addr, port):
    """(what, group): what is 'tls1.3', 'tls1.2', 'tls-alert N', 'not-tls' or 'no-answer'."""
    try:
        s = socket.create_connection((addr, port), timeout=3)
    except Exception:
        return ("no-answer", "")
    try:
        s.settimeout(3)
        s.sendall(client_hello())
        data = b""
        while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception:
        data = b"" if "data" not in dir() else data
    finally:
        s.close()
    if len(data) < 7:
        return ("no-answer", "")
    if data[0] == 0x15 and data[1] == 3:
        return ("tls-alert %d" % data[6], "")
    if data[0] != 0x16 or data[1] != 3 or data[5] != 2:
        return ("not-tls", "")
    try:
        p = 5 + 4 + 2
        random = data[p:p + 32]; p += 32
        p += 1 + data[p]
        p += 2 + 1
        end = p + 2 + int.from_bytes(data[p:p + 2], "big"); p += 2
        tls13, group = False, ""
        while p + 4 <= end and p + 4 <= len(data):
            kind = int.from_bytes(data[p:p + 2], "big"); n = int.from_bytes(data[p + 2:p + 4], "big"); body = data[p + 4:p + 4 + n]; p += 4 + n
            if kind == 0x002b and body == b"\x03\x04":
                tls13 = True
            if kind == 0x0033 and len(body) >= 2:
                g = int.from_bytes(body[:2], "big")
                group = GROUPS.get(g, "0x%04x" % g)
        if not tls13:
            return ("tls1.2", "")
        return ("tls1.3", group)
    except Exception:
        return ("not-tls", "")

def cert_key(addr, port):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((addr, port), timeout=3) as raw:
            with ctx.wrap_socket(raw) as tls:
                der = tls.getpeercert(True).hex()
        found = [(der.find(oid), name) for oid, name in OIDS if oid in der]
        # The subject's key comes after the signature algorithm of the issuer in the TBS part;
        # the key algorithm identifier is the one that is not a signature OID: first match of these.
        return min(found)[1] if found else "unknown"
    except Exception:
        return "not-read"

out = {"tcp": [], "udp": [], "agents": [], "openssl": run(["openssl", "version"]).strip()}
seen = set()
listening = [l.split()[3] for l in run(["ss", "-H", "-tln"]).splitlines() if len(l.split()) >= 4]
if not listening:
    # No iproute2 (macOS): netstat names a listener as address.port.
    for l in run(["netstat", "-an", "-p", "tcp"]).splitlines():
        f = l.split()
        if len(f) >= 6 and f[0].startswith("tcp") and f[-1] == "LISTEN":
            a, _, prt = f[3].rpartition(".")
            listening.append(a + ":" + prt)
for entry in listening:
    addr, _, port = entry.rpartition(":")
    if not port.isdigit() or int(port) == 22:
        continue
    addr = addr.strip("[]").split("%")[0]
    wild = addr in ("0.0.0.0", "*", "::", "")
    loop = addr.startswith("127.") or addr == "::1"
    scope = "all" if wild else ("loopback" if loop else addr)
    if (scope, int(port)) in seen:
        continue
    seen.add((scope, int(port)))
    out["tcp"].append({"port": int(port), "scope": scope, "connect": "127.0.0.1" if wild else addr})
out["tcp"].sort(key=lambda r: (r["port"], r["scope"]))
out["tcp_total"] = len(out["tcp"])
for row in out["tcp"][:80]:
    what, group = tls_group(row["connect"], row["port"])
    row["tls"], row["group"] = what, group
    row["cert"] = cert_key(row["connect"], row["port"]) if what.startswith("tls1") else ""
    del row["connect"]
for line in run(["ss", "-H", "-uln"]).splitlines():
    f = line.split()
    if len(f) >= 4 and f[3].rpartition(":")[2].isdigit():
        out["udp"].append(int(f[3].rpartition(":")[2]))
out["udp"] = sorted(set(out["udp"]))
if not os.path.isdir("/proc/1"):
    # No procfs (macOS): the processes by name; version from the path, the settings are not readable.
    for l in run(["ps", "-axo", "pid=,comm="]).splitlines():
        f = l.split(None, 1)
        if len(f) == 2 and os.path.basename(f[1]).startswith(("ct-agent", "ct-client")):
            out["agents"].append({"pid": int(f[0]), "name": os.path.basename(f[1]), "role": "",
                                  "version": (run([f[1], "--version"]).strip().split("\n")[0][:40] if os.path.isabs(f[1]) else "") or "not-read", "modes": "not-read"})
for pid in sorted((p for p in os.listdir("/proc") if p.isdigit()) if os.path.isdir("/proc/1") else [], key=int):
    try:
        args = open("/proc/%s/cmdline" % pid, "rb").read().split(b"\0")
        name = os.path.basename(args[0].decode("utf-8", "replace"))
        if not name.startswith("ct-agent") and not name.startswith("ct-client"):
            continue
        row = {"pid": int(pid), "name": name, "role": args[1].decode("utf-8", "replace")[:24] if len(args) > 1 and re.match(rb"^[a-z-]+$", args[1] or b"-") else "", "version": "not-read", "modes": "not-read"}
        try:
            exe = os.readlink("/proc/%s/exe" % pid)
            row["version"] = run([exe, "--version"]).strip().split("\n")[0][:40] or "not-read"
        except Exception:
            pass
        try:
            env = dict(e.split(b"=", 1) for e in open("/proc/%s/environ" % pid, "rb").read().split(b"\0") if b"=" in e)
            modes = ["%s=%s" % (k, env[k.encode()].decode("ascii", "replace")[:24]) for k in MODE_KEYS if k.encode() in env]
            row["modes"] = " ".join(modes) if modes else "unset"
        except Exception:
            pass
        out["agents"].append(row)
    except Exception:
        continue
containers = run(["docker", "ps", "--format", "{{.Names}} {{.Image}}"])
out["containers"] = sorted(l[:120] for l in containers.splitlines() if "ct-agent" in l or "ct-edge" in l or "ct-client" in l)
print(json.dumps(out, sort_keys=True))
'''


def ssh_probe(target, timeout):
    """The negotiated KEX and host key, and whether the server offers a hybrid KEX."""
    try:
        p = subprocess.run(["ssh", "-vv", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout, target, "true"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        return None
    log = p.stderr.decode("utf-8", "replace")
    if p.returncode != 0:
        return None
    kex = hostkey = ""
    offered, peer = [], False
    for line in log.splitlines():
        if "kex: algorithm:" in line:
            kex = line.rsplit(":", 1)[1].strip()
        elif "kex: host key algorithm:" in line:
            hostkey = line.rsplit(":", 1)[1].strip()
        elif "peer server KEXINIT proposal" in line:
            peer = True
        elif peer and "KEX algorithms:" in line:
            offered = [a for a in line.split("KEX algorithms:", 1)[1].strip().split(",") if a]
            peer = False
    return {"kex": kex, "hostkey": hostkey, "offers_pq": sorted(a for a in offered if any(q in a for q in PQ_KEX))}


def remote(target, timeout):
    try:
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout, target, "python3 -I -"],
                           input=REMOTE.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 420)
        return json.loads(p.stdout.decode("utf-8", "replace"))
    except Exception:
        return None


def is_pq(name):
    return any(q in name.lower() for q in PQ_KEX)


def inventory(hosts, timeout):
    rows, unread, raw = [], [], {}
    for name, target in hosts:
        s = ssh_probe(target, timeout)
        if s is None:
            unread.append(name)
            rows.append((name, "ssh", "22", "not reachable", "", "n/a"))
            continue
        offer = "offers " + ",".join(s["offers_pq"]) if s["offers_pq"] else "offers no hybrid kex"
        rows.append((name, "ssh", "22", "kex " + s["kex"] + " (" + offer + ")", "host key " + s["hostkey"],
                     "kex-pq" if is_pq(s["kex"]) else "classic"))
        r = remote(target, timeout)
        raw[name] = {"ssh": s, "host": r}
        if r is None:
            unread.append(name)
            rows.append((name, "host", "-", "python3 on the host gave no answer", "", "n/a"))
            continue
        for t in r["tcp"]:
            if "tls" not in t:
                continue
            port = "%d/%s" % (t["port"], t["scope"])
            if t["tls"] == "tls1.3":
                verdict = "kex-pq" if is_pq(t["group"]) else "classic"
                rows.append((name, "tls", port, "TLS 1.3 group " + (t["group"] or "?"), "certificate " + t["cert"], verdict))
            elif t["tls"] == "tls1.2":
                rows.append((name, "tls", port, "TLS 1.2 at most (classic key exchange)", "certificate " + t["cert"], "classic"))
            elif t["tls"].startswith("tls-alert"):
                rows.append((name, "tls", port, "TLS, refused this ClientHello (" + t["tls"] + ")", "", "n/a"))
            else:
                rows.append((name, "tcp", port, t["tls"], "", "n/a"))
        if r["tcp_total"] > 80:
            rows.append((name, "tcp", "-", "%d more listening ports not probed" % (r["tcp_total"] - 80), "", "n/a"))
        if r["udp"]:
            rows.append((name, "udp", ",".join(str(p) for p in r["udp"][:24]), "listening, QUIC not probed", "", "n/a"))
        for a in r["agents"]:
            modes = a["modes"]
            if a["name"].startswith("ct-agent") and modes == "unset":
                verdict = "classic"
            elif modes == "not-read":
                verdict = "n/a"
            else:
                values = [m.split("=", 1)[1] for m in modes.split() if "_UNTIL=" not in m]
                verdict = "kex-pq" if values and all(v == "pq-required" for v in values) else "classic"
            rows.append((name, a["name"], "pid %d" % a["pid"], (a["role"] + " " + a["version"]).strip(), "mesh-pq " + modes, verdict))
        if not r["agents"]:
            rows.append((name, "ct-agent", "-", "no process visible to this user", "", "n/a"))
        for c in r.get("containers", []):
            rows.append((name, "container", "-", c, "settings inside the container not read", "n/a"))
    return rows, unread, raw


def main(argv):
    hosts, out_json, timeout = [], None, 15
    i = 1
    while i < len(argv):
        if argv[i] == "--host" and i + 1 < len(argv) and "=" in argv[i + 1]:
            hosts.append(tuple(argv[i + 1].split("=", 1))); i += 2
        elif argv[i] == "--hosts-file" and i + 1 < len(argv):
            with open(argv[i + 1]) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        hosts.append(tuple(line.split("=", 1)))
            i += 2
        elif argv[i] == "--json" and i + 1 < len(argv):
            out_json = argv[i + 1]; i += 2
        elif argv[i] == "--timeout" and i + 1 < len(argv) and argv[i + 1].isdigit():
            timeout = int(argv[i + 1]); i += 2
        else:
            sys.stderr.write(__doc__)
            return 64
    if not hosts:
        sys.stderr.write(__doc__)
        return 64
    rows, unread, raw = inventory(hosts, timeout)
    head = ("host", "what", "port", "key agreement / finding", "authentication / setting", "verdict")
    widths = [max(len(str(r[c])) for r in rows + [head]) for c in range(6)]
    for r in [head] + rows:
        print(" | ".join(str(r[c]).ljust(widths[c]) for c in range(6)).rstrip())
    classic = [r for r in rows if r[5] == "classic"]
    print()
    print("rows: %d, classic: %d, kex-pq: %d, hosts not read: %s" % (len(rows), len(classic), sum(1 for r in rows if r[5] == "kex-pq"), ",".join(unread) or "none"))
    if out_json:
        with open(out_json, "w") as f:
            json.dump({"rows": rows, "unread": unread, "raw": raw}, f, indent=1, sort_keys=True)
    if classic:
        return 1
    return 3 if unread else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
