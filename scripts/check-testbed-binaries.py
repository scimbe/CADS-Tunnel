#!/usr/bin/env python3
"""Guard: every binary a testbed compose service starts exists in the testbed image.

Why: docker/docker-compose.yml started `ct-agent` from the `ct-testbed` image after the agent
had moved to its own repo and the Dockerfile stopped copying it. Nothing noticed: the stack
built, the agent's `exec` failed at start, and the client timed out waiting for a capability
(#929). The rule is mechanical -- a command's program must be COPY'd to /usr/local/bin in
docker/Dockerfile (or be a shell/system tool the runtime stage installs) -- so it fails CI.

Scans docker/docker-compose*.yml. Considered: `command:` lists/strings of services that use
`image: ct-testbed`, plus image-less overlay services whose command starts with a plain program
name (overlays inherit the image of the base service); `sh -c "a && b"` is split into its
programs. Arguments of other images (e.g. socat's `TCP-LISTEN:...`) are not programs we ship
and are skipped by shape.
Usage: check-testbed-binaries.py [ROOT]   (default: repo root)
Exit: 0 clean, 1 a program is missing from the image, 2 the scanner found nothing to check.
"""
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
dockerfile = (root / "docker" / "Dockerfile").read_text()
# Programs the Dockerfile puts on the PATH: `COPY ... /usr/local/bin/<name>`.
shipped = set(re.findall(r"^COPY\s+(?:--from=\S+\s+)?\S+\s+/usr/local/bin/([^\s/]+)\s*$", dockerfile, re.M))
# Provided by the base image / apt packages of the testbed stage.
system = {"sh", "bash", "tc", "iptables", "ip", "sleep", "echo", "true", "curl", "tini", "exec", "env"}
SKIP_SHAPE = re.compile(r"[:=/]")  # `TCP-LISTEN:8080`, `FOO=bar`, absolute paths (entrypoints)

def programs(cmd):
    """Programs started by a command given as a JSON list or a plain string."""
    words = cmd
    if isinstance(cmd, str):
        words = cmd.split()
    if not words:
        return []
    if words[0] in ("sh", "/bin/sh", "bash") and "-c" in words:
        script = " ".join(words[words.index("-c") + 1:]).strip("\"'")
        out = []
        for part in re.split(r"&&|\|\||;|\|", script):
            toks = part.split()
            # skip leading VAR=value assignments
            while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
                toks = toks[1:]
            if toks:
                out.append(toks[0])
        return out
    return [words[0]]

def command_of(lines, i):
    """Value of `command:` at lines[i]: inline JSON list / string, or a block list below it."""
    m = re.match(r"^(\s*)command:\s*(.*)$", lines[i])
    indent, rest = len(m.group(1)), m.group(2).strip()
    if rest.startswith("["):
        try:
            return json.loads(rest)
        except ValueError:
            return None
    if rest and not rest.startswith(("|", ">")):
        return rest.strip("\"'")
    items = []
    for line in lines[i + 1:]:
        b = re.match(r"^(\s*)-\s*(.*)$", line)
        if not b or len(b.group(1)) < indent:
            break
        items.append(b.group(2).strip("\"'"))
    return items or None

bad, checked = [], 0
for f in sorted((root / "docker").glob("docker-compose*.yml")):
    lines = f.read_text().splitlines()
    service, image, cmds = None, {}, []
    for i, line in enumerate(lines):
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            service = m.group(1)
            continue
        m = re.match(r"^    image:\s*[\"']?([^\s\"'#]+)", line)
        if m and service:
            image[service] = m.group(1)
        if re.match(r"^    command:", line) and service:
            c = command_of(lines, i)
            if c:
                cmds.append((service, i + 1, c))
    for service, lineno, cmd in cmds:
        img = image.get(service)
        if img is not None and not img.startswith("ct-testbed"):
            continue
        for prog in programs(cmd):
            if SKIP_SHAPE.search(prog):
                continue
            checked += 1
            if prog not in shipped and prog not in system:
                bad.append(f"{f.relative_to(root)}:{lineno} service {service} starts `{prog}`, which docker/Dockerfile does not ship to /usr/local/bin")

if checked == 0:
    print("check-testbed-binaries: found no testbed commands to check -- the scanner is not reaching them", file=sys.stderr)
    sys.exit(2)
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print(f"check-testbed-binaries: {checked} testbed programs, all shipped by docker/Dockerfile")
