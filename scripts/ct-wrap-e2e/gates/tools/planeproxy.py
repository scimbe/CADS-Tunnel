#!/usr/bin/env python3
"""A hostile portal for the ct-wrap gates: an HTTP proxy in front of a channel's byte store.

  planeproxy.py --listen PORT --to URL --control FILE --log FILE [--swap URL]

Every request is appended to --log (method, path, mode, upstream status, body length) and
forwarded to --to. What happens to a GET .../manifest depends on the word in --control:

  pass   the answer is forwarded unchanged
  flip   one bit in the middle of the manifest is inverted
  tail   one bit in the last byte (the signature) is inverted
  swap   the manifest served by --swap (another channel, another operator key) is delivered

The store answers `{"manifest": "<hex>", "serial": n}`; the bit is inverted in the manifest's
bytes and the answer is well-formed JSON again, so what the member refuses is the signature
and not the framing.
"""
import argparse, http.server, json, urllib.request, urllib.error


def tamper(data, at):
    doc = json.loads(data)
    raw = bytearray(bytes.fromhex(doc["manifest"]))
    raw[at(len(raw))] ^= 1
    doc["manifest"] = raw.hex()
    return json.dumps(doc).encode()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", type=int, required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--control", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--swap")
    a = p.parse_args()

    def mode():
        try:
            return open(a.control).read().strip() or "pass"
        except OSError:
            return "pass"

    def fetch(url, method, body, headers):
        req = urllib.request.Request(url, data=body, method=method)
        for k in ("Content-Type", "Authorization", "Accept"):
            if headers.get(k):
                req.add_header(k, headers[k])
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.headers.get("Content-Type", "application/octet-stream"), r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", "text/plain"), e.read()

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else None
            m = mode()
            manifest = self.command == "GET" and self.path.rstrip("/").endswith("/manifest")
            if manifest and m == "swap":
                status, ctype, data = fetch(a.swap, "GET", None, self.headers)
            else:
                status, ctype, data = fetch(a.to.rstrip("/") + self.path, self.command, body, self.headers)
            if manifest and status == 200 and data:
                if m == "flip":
                    data = tamper(data, lambda n: n // 2)
                elif m == "tail":
                    data = tamper(data, lambda n: n - 1)
            with open(a.log, "a") as f:
                f.write(f"{self.command} {self.path} mode={m if manifest else '-'} status={status} bytes={len(data)}\n")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = handle_any

        def log_message(self, *args):
            pass

    http.server.ThreadingHTTPServer(("127.0.0.1", a.listen), H).serve_forever()


main()
