#!/usr/bin/env python3
"""Invitation source of the public ct-wrap demo page.

Runs next to the `ct-agent expose --web` of the demo channel, on loopback (or a private\ncontainer network) only. Every GET /
runs `ct-agent expose invite <name>` once and answers with the code (text/plain). The control
plane's `GET /ct-wrap/live` (crates/control-plane/src/wrap_demo.rs) asks here and redirects
the visitor to `https://<demo host>/#<code>`; the ct-wrap shell redeems it in the browser.

The control plane passes the logged-in member as `GET /?name=<member>` (letters, digits and
`._@+-`, at most 128 characters; anything else is answered with 400). The name goes into the
membership's label (`demo-page:<member>`), so one person's access can be found and revoked.
Without `name` the label stays `demo-page`. Neither the name nor the code is ever logged.

Every code is a new member of the demo channel, valid for --grant-valid. A global budget
(--per-minute) bounds how fast members are made; above it the answer is 429.

    einladung.py --agent /usr/local/bin/ct-agent --name ctwrap-demo --listen 127.0.0.1:8099

The agent's state is the one of the running `expose` (same user, same CT_AGENT_STATE_DIR).
"""
import argparse
import ipaddress
import re
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CODE = re.compile(r"^ctw1-[A-Za-z0-9]+$")
NAME = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")


class Budget:
    """Token bucket: `per_minute` codes per minute, at most that many at once."""

    def __init__(self, per_minute):
        self.rate = per_minute / 60.0
        self.cap = float(per_minute)
        self.tokens = self.cap
        self.at = time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.cap, self.tokens + (now - self.at) * self.rate)
            self.at = now
            if self.tokens < 1:
                return False
            self.tokens -= 1
            return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--agent", required=True, help="path of ct-agent")
    ap.add_argument("--name", required=True, help="name of the expose (ct-agent expose list)")
    ap.add_argument("--listen", default="127.0.0.1:8099", help="loopback address:port")
    ap.add_argument("--valid", default="15m", help="how long a code can be redeemed (default 15m)")
    ap.add_argument("--grant-valid", default="1d", help="how long the membership lasts (default 1d)")
    ap.add_argument("--per-minute", type=int, default=20, help="codes per minute at most (default 20)")
    args = ap.parse_args()

    host, _, port = args.listen.rpartition(":")
    addr = ipaddress.ip_address(host.strip("[]"))
    # Loopback, or a private address for a control plane in a neighbouring container; never
    # a public one: every request makes a member of the channel.
    if not (addr.is_loopback or addr.is_private):
        sys.exit("einladung.py: --listen must be a loopback or private address")
    budget = Budget(max(1, args.per_minute))
    one_at_a_time = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def answer(self, status, text):
            body = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path != "/":
                self.answer(404, "not found\n")
                return
            query = parse_qs(url.query, keep_blank_values=True)
            label = "demo-page"
            if "name" in query:
                names = query["name"]
                if len(names) != 1 or not NAME.match(names[0]):
                    self.answer(400, "bad name\n")
                    return
                label = "demo-page:" + names[0]
            if not budget.take():
                self.answer(429, "too many invitations, try again later\n")
                return
            with one_at_a_time:
                try:
                    out = subprocess.run(
                        [args.agent, "expose", "invite", args.name, "--valid", args.valid,
                         "--grant-valid", args.grant_valid, "--label", label],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                except (OSError, subprocess.TimeoutExpired) as e:
                    print("einladung.py: ct-agent did not run: %s" % e, file=sys.stderr, flush=True)
                    self.answer(503, "no invitation\n")
                    return
            code = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
            if out.returncode != 0 or not CODE.match(code):
                print("einladung.py: ct-agent expose invite: exit %d: %s" % (out.returncode, out.stderr.strip()[-300:]),
                      file=sys.stderr, flush=True)
                self.answer(503, "no invitation\n")
                return
            self.answer(200, code + "\n")

        def log_message(self, fmt, *a):
            # No codes and no addresses in the log: only that one was handed out.
            pass

    server = ThreadingHTTPServer((host.strip("[]"), int(port)), Handler)
    print("einladung.py: invitations for %s on http://%s/ (%d per minute)" % (args.name, args.listen, args.per_minute),
          file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
