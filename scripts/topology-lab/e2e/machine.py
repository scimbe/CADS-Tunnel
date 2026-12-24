#!/usr/bin/env python3
"""machine.py <run dir> <machine> <own ip> [--relay-only] [extra NAME=VALUE ...]
`ct-agent topology join` leaves the machine's own settings (where the edge is) empty and the node
has no command or option to set them (defect, see the e2e README); until it has one, the lab writes
`channel_settings` into the node's pinned file, which is the field `node run` reads."""
import json, os, sys
run, n, ip = sys.argv[1:4]; rest = sys.argv[4:]
p = f"{run}/{n}/state/topology/default/node/node.json"
j = json.load(open(p)); edge = os.environ.get("EDGE", "203.0.115.11")
s = [["CT_CHANNEL_BROKER", f"{edge}:4440"], ["CT_CHANNEL_RELAY", f"{edge}:4441"],
     ["CT_CHANNEL_FRONT_DOOR", f"{edge}:443"], ["CT_CHANNEL_FRONT_DOOR_CERT", open(f"{run}/edge/edge-cert.der", "rb").read().hex()]]
if "--relay-only" in rest: s.append(["CT_CHANNEL_RELAY_ONLY", "1"])
else: s += [["CT_CHANNEL_LISTEN", "0.0.0.0:7001"], ["CT_CHANNEL_ADVERTISE", f"{ip}:7001"]]
for kv in rest:
    if "=" in kv: k, v = kv.split("=", 1); s.append([k, v])
j["channel_settings"] = s
json.dump(j, open(p, "w"), indent=2)
