#!/usr/bin/env python3
"""TCP echo origin on 127.0.0.1:<port> for the classical tunnel round trip of G18."""
import socketserver, sys


class H(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
