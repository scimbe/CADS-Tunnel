#!/usr/bin/env python3
"""A proxy in front of the control plane, for the nodes. Mode comes from a JSON file that is read
on every request (change it any time):
  {"mode": "pass"}                       forward, and remember every successful GET answer
  {"mode": "freeze"}                     answer a GET from what was remembered (old answers), else forward
  {"mode": "down"}                       close the connection
  {"mode": "pass", "rules": [...]}       rewrite: {"path_re": "...", "status": 200, "body_file": "..."} serves a
                                         file instead of the answer; {"path_re": "...", "path_to": "/other"} asks upstream for another path
Everything it forwards is logged as one line to stderr (method, path, status, mode). Standard library only."""
import argparse, json, os, re, sys, threading, http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser(); ap.add_argument("--listen"); ap.add_argument("--upstream"); ap.add_argument("--control")
A = ap.parse_args()
UH, UP = A.upstream.split(":"); LH, LP = A.listen.split(":")
CACHE = {}; LOCK = threading.Lock()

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
        key = (self.command, path)
        if mode == "freeze" and self.command == "GET" and key in CACHE:
            st, hd, data = CACHE[key]; return self.reply(st, data, hd, "frozen")
        h = http.client.HTTPConnection(UH, int(UP), timeout=30)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
        try:
            h.request(self.command, path, body, hdrs); r = h.getresponse(); data = r.read()
        except Exception as e:
            return self.reply(502, str(e).encode(), {}, "upstream-error")
        hd = {k: v for k, v in r.getheaders() if k.lower() in ("content-type", "x-ct-head", "etag")}
        if self.command == "GET" and r.status == 200 and mode == "pass":
            with LOCK: CACHE[key] = (r.status, hd, data)
        self.reply(r.status, data, hd, mode)
    def reply(self, st, data, hd, tag):
        sys.stderr.write(f"{self.command} {self.path} {st} {tag}\n"); sys.stderr.flush()
        self.send_response(st)
        for k, v in hd.items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_PUT = do_DELETE = handle_any

ThreadingHTTPServer((LH, int(LP)), H).serve_forever()
