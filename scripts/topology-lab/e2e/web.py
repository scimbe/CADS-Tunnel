#!/usr/bin/env python3
"""The small web service behind b: GET /blob/<n> returns n deterministic bytes (so a client can
checksum a long transfer), GET / says hello. Standard library only."""
import hashlib, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def blob(n):
    block = hashlib.sha256(b"topo-e2e").digest() * 2048  # 64 KiB
    out = 0
    while out < n:
        chunk = block[: min(len(block), n - out)]
        yield chunk
        out += len(chunk)

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/blob/"):
            n = int(self.path.split("/")[2])
            self.send_response(200); self.send_header("Content-Length", str(n)); self.end_headers()
            for c in blob(n): self.wfile.write(c)
        else:
            b = b"hello from web behind b\n"
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
