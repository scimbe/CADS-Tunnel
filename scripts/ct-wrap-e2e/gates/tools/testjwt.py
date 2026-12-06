#!/usr/bin/env python3
"""An access token of the testbed's own realm, signed with the testbed's own RSA key.

  testjwt.py KEY.pem ISSUER SUBJECT [SECONDS]

RS256 (the control plane's CT_OIDC_PUBKEY_PATH takes the matching public key). The key is
made per run by the gate and signs nothing but this; the token goes to standard output.
"""
import base64, json, subprocess, sys, time


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


key, issuer, subject = sys.argv[1:4]
ttl = int(sys.argv[4]) if len(sys.argv) > 4 else 3600
now = int(time.time())
head = b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
body = b64(json.dumps({"iss": issuer, "sub": subject, "iat": now, "exp": now + ttl}, separators=(",", ":")).encode())
signed = head + b"." + body
sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=signed, capture_output=True, check=True).stdout
print((signed + b"." + b64(sig)).decode())
