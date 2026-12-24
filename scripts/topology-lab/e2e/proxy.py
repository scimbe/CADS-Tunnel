#!/usr/bin/env python3
"""A proxy in front of the control plane, for the nodes. Mode comes from a JSON file that is read
on every request (change it any time):
  {"mode": "pass"}                       forward, and remember every successful GET answer
  {"mode": "freeze"}                     answer a GET from what was remembered (old answers), else forward
  {"mode": "down"}                       close the connection
  {"mode": "pass", "rules": [...]}       rewrite: {"path_re": "...", "status": 200, "body_file": "..."} serves a file instead of the answer;
                                         {"path_re": "...", "cached": "/other/path"} serves the remembered answer of another path;
                                         {"path_re": "...", "upstream": "/other/path"} fetches another path (unsigned);
                                         {"path_re": "...", "flip_byte": N} passes the real answer with byte N changed
Everything it forwards is logged as one line to stderr (method, path, status, mode). Standard library only."""
import argparse, json, os, re, sys, threading, http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser(); ap.add_argument("--listen"); ap.add_argument("--upstream"); ap.add_argument("--control")
A = ap.parse_args()
UH, UP = A.upstream.split(":"); LH, LP = A.listen.split(":")
CACHE = {}; LATEST = {}; LOCK = threading.Lock()

def conf():
    try: return json.load(open(A.control))
    except Exception: return {"mode": "pass"}

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def handle_any(self):
        c = conf(); mode = c.get("mode", "pass")
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n) if n else b""
        if mode == "down":
            self.close_connection = True; self.connection.close(); return
        path = self.path
        for r in c.get("rules", []):
            if re.search(r["path_re"], path):
                if "body_file" in r:
                    data = open(r["body_file"], "rb").read()
                    return self.reply(r.get("status", 200), data, r.get("headers", {}), "rule")
                if "path_to" in r: path = r["path_to"]
                if "cached" in r:      # serve what was remembered for another path (another node's slice, an older chain ...)
                    hit = CACHE.get(("GET", r["cached"]))
                    if hit: return self.reply(hit[0], hit[2], hit[1], "cached-other")
                if "upstream" in r:    # ask the real control plane for another path, without the node's signature
                    h = http.client.HTTPConnection(UH, int(UP), timeout=30); h.request("GET", r["upstream"]); x = h.getresponse(); d = x.read()
                    return self.reply(x.status, d, {"Content-Type": x.getheader("content-type") or "application/octet-stream"}, "upstream-other")
                # "flip_byte": handled after the upstream answer is read (below)
        import hashlib
        key = (self.command, path) if self.command == "GET" else (self.command, path, hashlib.sha256(body).hexdigest())
        if mode == "freeze" and self.command in ("GET", "POST") and key in CACHE:
            st, hd, data = CACHE[key]; return self.reply(st, data, hd, "frozen")
        if mode == "freeze" and self.command == "POST" and (self.command, path) in LATEST and "/claims" not in path and "/enroll" not in path:
            st, hd, data = LATEST[(self.command, path)]; return self.reply(st, data, hd, "frozen-latest")   # a stale answer for a request it has not seen
        h = http.client.HTTPConnection(UH, int(UP), timeout=30)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
        try:
            h.request(self.command, path, body, hdrs); r = h.getresponse(); data = r.read()
        except Exception as e:
            return self.reply(502, str(e).encode(), {}, "upstream-error")
        hd = {k: v for k, v in r.getheaders() if k.lower() in ("content-type", "x-ct-head", "etag")}
        for rl in c.get("rules", []):
            if "flip_byte" in rl and re.search(rl["path_re"], path) and data:
                i = min(rl["flip_byte"], len(data) - 1); data = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
        if self.command in ("GET", "POST") and r.status == 200 and mode == "pass":
            with LOCK: CACHE[key] = (r.status, hd, data); LATEST[(self.command, path)] = (r.status, hd, data)
        self.reply(r.status, data, hd, mode)
    def reply(self, st, data, hd, tag):
        sys.stderr.write(f"{self.command} {self.path} {st} {tag}\n"); sys.stderr.flush()
        self.send_response(st)
        for k, v in hd.items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_PUT = do_DELETE = handle_any

ThreadingHTTPServer((LH, int(LP)), H).serve_forever()
