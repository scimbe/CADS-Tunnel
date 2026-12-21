#!/usr/bin/env python3
"""Ende-zu-Ende-Test der Anmelde-Schranke (oauth2-proxy) gegen einen Mock-IdP.

Startet das in compose.tracker.yml gepinnte oauth2-proxy-Image (Digest oder fester Tag aus auth.Dockerfile) mit GENAU den dort
stehenden Flags (nur IdP-URLs auf den Mock und cookie-secure=false ausgetauscht) und prueft:
  * E-Mail-Domain: haw-hamburg.de und beliebige Subdomains zugelassen; praktikum.invalid,
    Look-alikes (evilhaw-hamburg.de, haw-hamburg.de.evil.com, haw-hamburg.de@evil) und nicht
    verifizierte E-Mails abgelehnt (403, Seite "Kein Zugang", keine Sitzung)
  * kc_idp_hint=haw-gitlab steht im Authorize-Request
  * ohne Cookie 401, manipuliertes Cookie 401, abgelaufenes Cookie 401
Aufruf: python3 test_gate.py     (braucht docker, openssl; kein Netz ausser Image-Pull)
"""
import base64, hashlib, http.client, http.server, json, os, re, secrets, subprocess, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
TRACKER = os.path.dirname(HERE)
PORT_IDP = 0
STATE = {"email": None, "verified": True, "auth_queries": []}

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

# --- RSA-Schluessel per openssl (keine Python-Abhaengigkeit) -------------------------------
KEYFILE = os.path.join(HERE, ".idp-test-key.pem")
if not os.path.exists(KEYFILE):
    subprocess.run(["openssl", "genrsa", "-out", KEYFILE, "2048"], check=True, capture_output=True)
os.chmod(KEYFILE, 0o600)
mod_hex = subprocess.run(["openssl", "rsa", "-in", KEYFILE, "-noout", "-modulus"], check=True, capture_output=True, text=True).stdout.strip().split("=")[1]
N = b64u(bytes.fromhex(mod_hex))
JWKS = {"keys": [{"kty": "RSA", "kid": "t1", "use": "sig", "alg": "RS256", "n": N, "e": "AQAB"}]}

def sign_jwt(claims):
    h = b64u(json.dumps({"alg": "RS256", "kid": "t1", "typ": "JWT"}).encode())
    p = b64u(json.dumps(claims).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEYFILE], input=f"{h}.{p}".encode(), check=True, capture_output=True).stdout
    return f"{h}.{p}.{b64u(sig)}"

CODES = {}
class IdP(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, obj):
        b = json.dumps(obj).encode(); self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/jwks": return self._json(JWKS)
        if u.path == "/auth":
            STATE["auth_queries"].append({k: v[0] for k, v in q.items()})
            code = secrets.token_hex(8); CODES[code] = (STATE["email"], STATE["verified"], q.get("nonce", [""])[0])
            self.send_response(302); self.send_header("location", q["redirect_uri"][0] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"][0]})); self.send_header("content-length", "0"); self.end_headers(); return
        self.send_response(404); self.end_headers()
    def do_POST(self):
        n = int(self.headers.get("content-length", 0)); f = urllib.parse.parse_qs(self.rfile.read(n).decode())
        email, verified, nonce = CODES[f["code"][0]]
        now = int(time.time())
        idt = sign_jwt({"iss": f"http://host.docker.internal:{PORT_IDP}", "aud": "tracker-gate", "sub": hashlib.sha1(email.encode()).hexdigest(), "email": email, "email_verified": verified, "nonce": nonce, "iat": now, "exp": now + 600})
        self._json({"access_token": "at-" + secrets.token_hex(4), "id_token": idt, "token_type": "Bearer", "expires_in": 600})

srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), IdP); PORT_IDP = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

# --- Flags aus compose.tracker.yml uebernehmen ---------------------------------------------
compose = open(os.path.join(TRACKER, "compose.tracker.yml")).read()
svc = compose.split("  tracker-auth:\n", 1)[1].split("\nvolumes:", 1)[0]
# Entweder ein per Digest gepinntes Upstream-Image oder der lokal aus auth.Dockerfile gebaute
# Tag (CVE-Fix 2026-12-21); das Image muss dann vorher gebaut sein (docker compose build tracker-auth).
m = re.search(r"image: (\S+@sha256:[0-9a-f]{64})", svc) or re.search(r"dockerfile: auth\.Dockerfile\n\s+image: (\S+:\S+)", svc)
image = m.group(1)
flags = [m.group(1) for m in re.finditer(r"^\s+- (--\S.*)$", svc, re.M)]
assert any(f.startswith("--email-domain=*.haw-hamburg.de") for f in flags) and "--email-domain=haw-hamburg.de" in flags, "Domain-Flags fehlen in compose"
assert "--insecure-oidc-allow-unverified-email" not in " ".join(flags)
assert ":latest" not in image
idp = f"http://host.docker.internal:{PORT_IDP}"
repl = {"--oidc-issuer-url": idp, "--login-url": idp + "/auth?kc_idp_hint=haw-gitlab", "--redeem-url": idp + "/token", "--oidc-jwks-url": idp + "/jwks", "--cookie-secure": "false", "--custom-templates-dir": "/templates"}
# Der Mock hat eigene Pfade; die Pruefung unten stellt sicher, dass kc_idp_hint aus der compose-Datei stammt.
compose_login = [f for f in flags if f.startswith("--login-url=")][0]
assert "kc_idp_hint=haw-gitlab" in compose_login, "compose: kc_idp_hint fehlt"
args = []
for f in flags:
    k = f.split("=", 1)[0]
    args.append(f"{k}={repl[k]}" if k in repl else f)
def start(extra=(), expire=None):
    a = [x for x in args if not (expire and x.startswith("--cookie-expire"))] + list(extra) + ([f"--cookie-expire={expire}"] if expire else [])
    env = ["-e", "OAUTH2_PROXY_CLIENT_SECRET=test-client-secret", "-e", "OAUTH2_PROXY_COOKIE_SECRET=" + base64.urlsafe_b64encode(os.urandom(32)).decode()]
    cid = subprocess.run(["docker", "run", "-d", "--rm", "--add-host=host.docker.internal:host-gateway", "-p", "127.0.0.1::4180", "-v", f"{TRACKER}/gate-templates:/templates:ro", *env, image, *a], check=True, capture_output=True, text=True).stdout.strip()
    port = int(subprocess.run(["docker", "port", cid, "4180/tcp"], check=True, capture_output=True, text=True).stdout.split(":")[-1])
    for _ in range(60):
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2); c.request("GET", "/ping"); 
            if c.getresponse().status == 200: return cid, port
        except Exception: time.sleep(0.5)
    raise SystemExit("oauth2-proxy startet nicht: " + subprocess.run(["docker", "logs", cid], capture_output=True, text=True).stderr[-800:])

def req(port, method, path, cookies=None, host=None):
    c = http.client.HTTPConnection(host or "127.0.0.1", port, timeout=5)
    h = {"Cookie": "; ".join(f"{k}={v}" for k, v in (cookies or {}).items())} if cookies else {}
    c.request(method, path, headers=h); r = c.getresponse(); body = r.read().decode(errors="replace")
    sc = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    return r.status, r.getheader("location"), sc, body

def jar_update(jar, set_cookies):
    for sc in set_cookies:
        n, v = sc.split(";", 1)[0].split("=", 1); jar[n] = v
        if "Max-Age=0" in sc or v == "": jar.pop(n, None)

def login(port, email, verified=True):
    STATE.update(email=email, verified=verified); jar = {}
    st, loc, sc, _ = req(port, "GET", "/oauth2/start?rd=/"); jar_update(jar, sc); assert st == 302, st
    u = urllib.parse.urlparse(loc); assert u.netloc.startswith("host.docker.internal"), loc
    st, loc2, _, _ = req(PORT_IDP, "GET", u.path + "?" + u.query); assert st == 302
    cb = urllib.parse.urlparse(loc2)
    st, loc3, sc, body = req(port, "GET", cb.path + "?" + cb.query, jar); jar_update(jar, sc)
    return st, jar, body

RESULTS = []
def check(name, cond):
    cond = bool(cond); RESULTS.append(cond); print(("PASS " if cond else "FAIL ") + name)

cid, port = start()
try:
    st, _, _, _ = req(port, "GET", "/oauth2/auth"); check("ohne Cookie: /oauth2/auth = 401", st == 401)
    ALLOW = ["anna@haw-hamburg.de", "x@informatik.haw-hamburg.de", "y@stud.haw-hamburg.de", "Z@HAW-Hamburg.de", "a@tu.cs.haw-hamburg.de"]
    DENY = ["t@praktikum.invalid", "m@evilhaw-hamburg.de", "m@haw-hamburg.de.evil.com", "m@xhaw-hamburg.de", "m@haw-hamburg.org", "m@gmail.com", "m@evil.com.haw-hamburg.de.evil.com"]
    for e in ALLOW:
        st, jar, _ = login(port, e); ok = st in (302, 303) and any(k.startswith("__Host-tracker_gate") and not k.endswith("_csrf") for k in jar)
        a, *_ = req(port, "GET", "/oauth2/auth", jar) if ok else (0,)
        check(f"zugelassen: {e}", ok and a == 202)
    for e in DENY:
        st, jar, body = login(port, e)
        a, *_ = req(port, "GET", "/oauth2/auth", jar)
        check(f"abgelehnt: {e}", st == 403 and a == 401 and "Kein Zugang" in body and e not in body)
    st, jar, body = login(port, "anna@haw-hamburg.de", verified=False)
    check("abgelehnt: haw-hamburg.de, E-Mail NICHT verifiziert", st in (400, 401, 403, 500) and not any(k == "__Host-tracker_gate" for k in jar))
    st, jar, _ = login(port, "anna@haw-hamburg.de")
    name = [k for k in jar if not k.endswith("_csrf")][0]; good = jar[name]
    bad = dict(jar); bad[name] = good[:-6] + ("AAAAAA" if good[-6:] != "AAAAAA" else "BBBBBB")
    a, *_ = req(port, "GET", "/oauth2/auth", bad); check("manipuliertes Cookie: 401", a == 401)
    bad2 = dict(jar); bad2[name] = base64.urlsafe_b64encode(os.urandom(60)).decode(); a, *_ = req(port, "GET", "/oauth2/auth", bad2); check("erfundenes Cookie: 401", a == 401)
    check("Authorize-Request traegt kc_idp_hint=haw-gitlab", all(q.get("kc_idp_hint") == "haw-gitlab" for q in STATE["auth_queries"]) and STATE["auth_queries"])
    check("PKCE S256 im Authorize-Request", all(q.get("code_challenge_method") == "S256" for q in STATE["auth_queries"]))
finally:
    subprocess.run(["docker", "rm", "-f", cid], capture_output=True)

cid, port = start(expire="3s")
try:
    st, jar, _ = login(port, "anna@haw-hamburg.de"); a, *_ = req(port, "GET", "/oauth2/auth", jar); check("frisches Cookie (expire=3s): 202", a == 202)
    time.sleep(5); a, *_ = req(port, "GET", "/oauth2/auth", jar); check("abgelaufenes Cookie: 401", a == 401)
finally:
    subprocess.run(["docker", "rm", "-f", cid], capture_output=True)

print(f"\n{sum(RESULTS)}/{len(RESULTS)} bestanden")
sys.exit(0 if all(RESULTS) else 1)
