#!/usr/bin/env python3
"""A proxy in front of the control plane. One instance per listener; its mode comes from a JSON file that is read on every request.
  {"mode": "pass"}      forward, and remember the answers (by path, and by path+body for POST)
  {"mode": "freeze"}    answer from what was remembered for the same path+body; anything not remembered goes UPSTREAM (leaky, kept to show why)
  {"mode": "withhold"}  never forward: answer with the last answer remembered for the same method+path (any body), else 503
  {"mode": "down"}      close the connection
  "rules": [ {path_re, [method], [client]} + one action ]  (checked in order; every lie is logged with a tag "lie:<kind>")
     status [+ body_file]   answer with that status (and file)            -> lie:status
     swap_from "/path"      answer with the remembered answer of another path -> lie:swap
     stale true             answer with the last remembered answer of the same method+path (this client only gets old news) -> lie:stale
     replay true            answer from the snapshot (taken by GET /__proxy/snapshot) -> lie:replay
     upstream "/path"       answer with the real answer of another path   -> lie:other-path
     upstream_sub [x, y]    the same, the other path being this path with x replaced by y (another topology)
     flip_byte N            real answer with byte N changed               -> lie:flip
     hold_s S               wait S seconds before forwarding (logs HELD)  -> an injected pause
Every request is one stderr line:  <unix time> <client> <method> <path> <status> <tag>.  Standard library only."""
import argparse, hashlib, json, re, sys, threading, time, http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser(); ap.add_argument("--listen"); ap.add_argument("--upstream"); ap.add_argument("--control")
A = ap.parse_args()
UH, UP = A.upstream.split(":"); LH, LP = A.listen.split(":")
CACHE = {}; LATEST = {}; SNAP = {}; LOCK = threading.Lock()

def conf():
    try: return json.load(open(A.control))
    except Exception: return {"mode": "pass"}

def field_at(data, j):
    """name of the top-level JSON field whose key or value holds byte j; '<structure>' for braces, quotes, colons, commas; '<not json>' if it does not parse"""
    try: obj = __import__("json").loads(data)
    except Exception: return "<not json>"
    if not isinstance(obj, dict): return "<not an object>"
    depth, i, n, key, start = 0, 0, len(data), None, {}
    instr = False; esc = False; cur = ""
    # scan: record the byte span of every top-level key (key text through the end of its value)
    spans = []; kstart = None
    while i < n:
        c = data[i:i + 1]
        if instr:
            if esc: esc = False
            elif c == b"\\": esc = True
            elif c == b'"':
                instr = False
                if depth == 1 and kstart is not None and cur_is_key[0]: spans.append([data[kstart + 1:i].decode("utf-8", "replace"), kstart, None]); cur_is_key[0] = False
        else:
            if c == b'"':
                instr = True
                nxt = data[:i].rstrip()[-1:]
                cur_is_key[0] = depth == 1 and nxt in (b"{", b",")
                if cur_is_key[0]: kstart = i
            elif c in (b"{", b"["): depth += 1
            elif c in (b"}", b"]"):
                depth -= 1
                if depth == 0 and spans: spans[-1][2] = i
            elif c == b"," and depth == 1 and spans: spans[-1][2] = i
        i += 1
    for name, a, b in spans:
        if b is not None and a <= j < b: return name
    return "<structure>"
cur_is_key = [False]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def handle_any(self):
        if self.path == "/__proxy/snapshot":
            with LOCK: SNAP.clear(); SNAP.update(LATEST)
            return self.reply(200, b"ok", {}, "snapshot")
        c = conf(); mode = c.get("mode", "pass")
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n) if n else b""
        if mode == "down":
            self.close_connection = True; self.connection.close(); return
        path = self.path; me = (self.command, path)
        key = me if self.command == "GET" else (self.command, path, hashlib.sha256(body).hexdigest())
        flips = []
        for r in c.get("rules", []):
            if not re.search(r["path_re"], path): continue
            if "method" in r and r["method"] != self.command: continue
            if "client" in r and r["client"] != self.client_address[0]: continue
            if "hold_s" in r:
                sys.stderr.write(f"{time.time():.3f} {self.client_address[0]} {self.command} {path} - HELD {r['hold_s']}s\n"); sys.stderr.flush()
                end = time.time() + r["hold_s"]; dropped = False
                while time.time() < end:                        # an injected pause: it ends when the rule is removed, or the client has gone
                    time.sleep(0.2)
                    if not any(x.get("path_re") == r["path_re"] and "hold_s" in x for x in conf().get("rules", [])): break
                    try:
                        if self.connection.recv(1, __import__("socket").MSG_PEEK | __import__("socket").MSG_DONTWAIT) == b"": dropped = True; break
                    except BlockingIOError: pass
                    except OSError: dropped = True; break
                if dropped:
                    sys.stderr.write(f"{time.time():.3f} {self.client_address[0]} {self.command} {path} - DROPPED (client gone while held)\n"); sys.stderr.flush()
                    self.close_connection = True; return
            elif r.get("stale"):                          # this client only gets old answers (nothing new reaches it)
                hit = LATEST.get(me)
                time.sleep(1)
                if hit: return self.reply(hit[0], hit[2], hit[1], "lie:stale")
            elif "swap_from" in r:
                hit = LATEST.get(("GET", r["swap_from"]))
                if hit: return self.reply(hit[0], hit[2], hit[1], "lie:swap")
            elif r.get("replay"):
                hit = SNAP.get(me)
                if hit: return self.reply(hit[0], hit[2], hit[1], "lie:replay")
            elif "upstream" in r or "upstream_sub" in r:
                up = r["upstream"] if "upstream" in r else path.replace(*r["upstream_sub"])
                h = http.client.HTTPConnection(UH, int(UP), timeout=30); h.request("GET", up); x = h.getresponse(); d = x.read()
                return self.reply(x.status, d, {"Content-Type": x.getheader("content-type") or "application/octet-stream"}, "lie:other-path")
            elif "flip_byte" in r: flips.append(r["flip_byte"])
            elif "status" in r:
                data = open(r["body_file"], "rb").read() if "body_file" in r else b""
                return self.reply(r["status"], data, {}, "lie:status")
        if mode == "withhold":
            hit = LATEST.get(me)
            if hit: return self.reply(hit[0], hit[2], hit[1], "withheld")
            return self.reply(503, b"withheld", {}, "withheld-unseen")
        if mode == "freeze" and key in CACHE:
            st, hd, data = CACHE[key]; return self.reply(st, data, hd, "frozen")
        h = http.client.HTTPConnection(UH, int(UP), timeout=60)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
        try:
            h.request(self.command, path, body, hdrs); r = h.getresponse(); data = r.read()
        except Exception as e:
            return self.reply(502, str(e).encode(), {}, "upstream-error")
        hd = {k: v for k, v in r.getheaders() if k.lower() in ("content-type", "x-ct-head", "etag")}
        tag = mode if mode != "freeze" else "freeze-MISS(forwarded)"
        for i in flips:
            if data:
                j = min(i, len(data) - 1); old = data[max(0, j - 6): j + 7]; fld = field_at(data, j)
                data = data[:j] + bytes([data[j] ^ 1]) + data[j + 1:]; tag = "lie:flip"
                sys.stderr.write(f"{time.time():.3f} {self.client_address[0]} FLIPINFO len={len(data)} at={j} field={fld} was={old!r} now={data[max(0, j - 6): j + 7]!r}\n")
        if self.command in ("GET", "POST") and r.status == 200 and mode == "pass" and not flips:
            with LOCK: CACHE[key] = (r.status, hd, data); LATEST[me] = (r.status, hd, data)
        self.reply(r.status, data, hd, tag)
    def reply(self, st, data, hd, tag):
        sys.stderr.write(f"{time.time():.3f} {self.client_address[0]} {self.command} {self.path} {st} {tag}\n"); sys.stderr.flush()
        self.send_response(st)
        for k, v in hd.items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_PUT = do_DELETE = handle_any

ThreadingHTTPServer((LH, int(LP)), H).serve_forever()
