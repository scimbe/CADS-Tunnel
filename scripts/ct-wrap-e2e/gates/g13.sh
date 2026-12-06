#!/usr/bin/env bash
# G13 effort per side, measured: the commands a provider and a user type until the first
# useful byte, the hand-set variables (target 0) and the time. Targets: provider one install
# command and one `expose`; user one install command and one `wrap`.
# Provider: `ct-agent expose <service> --listen .. --advertise ..` (creates the channel,
# serves it, prints the invite code). User: `ct-agent wrap <code>` (joins and runs).
#
# Measured on this Linux node with an empty HOME per side and an environment of HOME and PATH
# only, and again in fresh userlands (containers of stock images that hold nothing but the
# binary). Not measured: a VM of its own, macOS, Windows, the install command itself (no
# release carries ct-wrap yet; the binary under test is copied into place).
# Also: mutations of an invite code never crash `wrap join`, and labels with shell
# metacharacters are stored and shown verbatim and execute nothing (regression to #620).
GATE=G13; . "$(dirname "$0")/lib.sh"
need_agent
N=13; SVC=$(port $N 0); LISTEN=$(port $N 1); LOCAL=$(port $N 4)
stub svc "$OUT/svc" "$SVC"
mkdir -p "$OUT/home-p/bin" "$OUT/home-u/bin"
cp "$CT_AGENT_BIN" "$OUT/home-p/bin/ct-agent"; cp "$CT_AGENT_BIN" "$OUT/home-u/bin/ct-agent"
as_p() { env -i HOME="$OUT/home-p" PATH="$OUT/home-p/bin:/usr/bin:/bin" "$@"; }
as_u() { env -i HOME="$OUT/home-u" PATH="$OUT/home-u/bin:/usr/bin:/bin" "$@"; }

T0=$(date +%s.%N)
PROVIDER_CMDS=("ct-agent expose 127.0.0.1:$SVC --name shop --listen 127.0.0.1:$LISTEN --advertise 127.0.0.1:$LISTEN")
# shellcheck disable=SC2086
spawn expose env -i HOME="$OUT/home-p" PATH="$OUT/home-p/bin:/usr/bin:/bin" ${PROVIDER_CMDS[0]}
CODE=$(invite_code "$OUT/expose.log")
T1=$(date +%s.%N)
# --map is here because both sides share this host and the service's own port is taken; on
# a host of its own the member types `ct-agent wrap <code>` and gets the provider's port.
USER_CMDS=("ct-agent wrap <code> --map shop=$LOCAL")
spawn wrap env -i HOME="$OUT/home-u" PATH="$OUT/home-u/bin:/usr/bin:/bin" ct-agent wrap "$CODE" --map "shop=$LOCAL"
REPLY=""
for _ in $(seq 1 100); do
  REPLY=$(printf 'canary first\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$LOCAL" 2>/dev/null || true)
  [ "$REPLY" = "ack first" ] && break; sleep 0.1
done
T2=$(date +%s.%N)
check "first useful byte through the channel ($REPLY)" [ "$REPLY" = "ack first" ]
note "provider: ${#PROVIDER_CMDS[@]} commands, $(python3 -c "print(f'{$T1-$T0:.1f}')") s: ${PROVIDER_CMDS[*]/#/| }"
note "user: ${#USER_CMDS[@]} commands, $(python3 -c "print(f'{$T2-$T1:.1f}')") s from the invite code to the first byte: ${USER_CMDS[*]/#/| }"
ok "hand-set variables: 0 (environment of both sides: HOME and PATH)"
check "provider: at most 1 command after the installation (measured ${#PROVIDER_CMDS[@]})" [ "${#PROVIDER_CMDS[@]}" -le 1 ]
check "user: at most 1 command after the installation (measured ${#USER_CMDS[@]})" [ "${#USER_CMDS[@]}" -le 1 ]
for _ in $(seq 1 40); do   # the running process writes its status every two seconds
  as_u ct-agent wrap status --json >"$OUT/status.json" 2>/dev/null || true
  grep -q '"connected"' "$OUT/status.json" && break; sleep 0.2
done
check "the member's one command left one joined channel that \`wrap status\` shows connected ($(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d), "channel(s),", (d[0]["running"] or {}).get("link", {}).get("path"))' "$OUT/status.json" 2>/dev/null))" python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if len(d)==1 and d[0]["joined"] and d[0]["running"]["link"]["state"]=="connected" else 1)' "$OUT/status.json"
note "through a control plane and its edge relay the provider's command is \`ct-agent expose <service> --control-plane URL --edge HOST:PORT --edge-ca FILE\` after one \`ct-agent login\` (measured in G18 with a token file in place of the login)"
# --help is help on every subcommand, never "unknown option" (the round-1 finding).
HELP_BAD=""
for sub in "expose" "expose init" "expose run" "expose invite" "expose revoke" "wrap" "wrap join" "wrap run" "wrap status" "wrap doctor" "wrap install"; do
  for flag in --help -h; do
    # shellcheck disable=SC2086
    if ! as_u ct-agent $sub $flag >"$OUT/help.txt" 2>&1 || ! grep -q '^USAGE:' "$OUT/help.txt" || grep -q -i 'unknown option' "$OUT/help.txt"; then HELP_BAD="$HELP_BAD [$sub $flag]"; fi
  done
done
check "--help and -h print the usage and exit 0 on 11 subcommands of expose and wrap${HELP_BAD:+ -- not on:$HELP_BAD}" [ -z "$HELP_BAD" ]
set +e; as_u ct-agent expose "127.0.0.1:$SVC" --name nowhere >"$OUT/nowhere.log" 2>&1; rc=$?; set -e
check "a bare \`expose <service>\` with no place to be found says what to add and exits 64 (rc=$rc): $(head -1 "$OUT/nowhere.log" | cut -c1-90)" bash -c "[ $rc = 64 ] && grep -q -- '--control-plane URL --edge HOST:PORT --edge-ca FILE' '$OUT/nowhere.log'"
# The same two commands in fresh userlands: one container per side from a stock image, in it
# nothing of this node but the binary (read-only) and an empty HOME. Same kernel and same
# loopback as this node (--network host), so this is not a VM. Only images that are on this
# node already are used; nothing is pulled.
FRESH=""
if command -v docker >/dev/null && timeout 20 docker info >/dev/null 2>&1; then
  k=10
  for image in ${GATES_FRESH_IMAGES:-ubuntu:24.04 debian:trixie}; do
    if ! docker image inspect "$image" >/dev/null 2>&1; then note "fresh userland $image: the image is not on this node, not measured"; continue; fi
    tag=$(printf '%s' "$image" | tr -c 'a-zA-Z0-9' '-'); FL=$(port $N $k); FM=$(port $N $((k + 1))); k=$((k + 2))
    fresh() { # side command...
      local side=$1; shift
      CLEANUP_HOOKS+=("docker rm -f ctw-g13-$tag-$side >/dev/null 2>&1")
      spawn "fresh-$tag-$side" docker run --rm --name "ctw-g13-$tag-$side" --network host --read-only \
        --user "$(id -u):$(id -g)" --tmpfs "/home/u:rw,uid=$(id -u),gid=$(id -g)" -e HOME=/home/u -e PATH=/opt/bin:/usr/bin:/bin \
        -v "$CT_AGENT_BIN:/opt/bin/ct-agent:ro" "$image" "$@"
    }
    F0=$(date +%s.%N)
    fresh p ct-agent expose "127.0.0.1:$SVC" --name shop --listen "127.0.0.1:$FL" --advertise "127.0.0.1:$FL"
    FCODE=$(invite_code "$OUT/fresh-$tag-p.log" || true)
    REPLY=""
    if [ -n "$FCODE" ]; then
      fresh u ct-agent wrap "$FCODE" --map "shop=$FM"
      for _ in $(seq 1 100); do
        REPLY=$(printf 'canary fresh\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$FM" 2>/dev/null || true)
        [ "$REPLY" = "ack fresh" ] && break; sleep 0.1
      done
    fi
    F1=$(date +%s.%N)
    FSECS=$(python3 -c 'import sys; print(f"{float(sys.argv[2])-float(sys.argv[1]):.1f}")' "$F0" "$F1")
    FWHY=""; [ -n "$FCODE" ] || FWHY=" -- no invite code: $(tail -1 "$OUT/fresh-$tag-p.log" | cut -c1-160)"
    check "fresh userland $image (containers: the image, the binary, an empty HOME): one command per side, first useful byte after $FSECS s ($REPLY)$FWHY" [ "$REPLY" = "ack fresh" ]
    [ "$REPLY" = "ack fresh" ] && FRESH="$FRESH $image"
    docker rm -f "ctw-g13-$tag-p" "ctw-g13-$tag-u" >/dev/null 2>&1 || true
  done
else
  note "fresh userlands: no docker on this node, not measured"
fi
bad "platforms: measured on Linux only: this node${FRESH:+ and fresh userlands of$FRESH (containers on the kernel of this node)}; not on a VM of its own; macOS and Windows not measured (no builds of this branch for them)"
bad "installation command: not measured -- no release carries ct-wrap, scripts/setup.sh installs v0.8.1"

# Invite parser: mutations of a valid code. A wrong --fingerprint stops `join` after parsing
# and before any network access, so a mutated store address is never contacted.
CODE2=$(as_p ct-agent expose invite shop 2>/dev/null | grep -E '^ctw1-' | tail -1)
python3 - "$OUT/home-u/bin/ct-agent" "$CODE2" "$OUT/fuzz-home" >"$OUT/fuzz.log" 2>&1 <<'PY' || true
import os, random, subprocess, sys
agent, code, home = sys.argv[1:4]
os.makedirs(home, exist_ok=True)
rnd = random.Random(13)
alphabet = "abcdefghijklmnopqrstuvwxyz234567-ABC019=/+ \t%$;`'\"\\\n\x00é"
codes, crashes = [], []
cases = ["", "ctw1-", "ctw1", "ctw2-" + code[5:], code[:-1], code + "a", code.upper(), " " + code, code * 2, "ctw1-" + "a" * 5000, "-" * 100, "ctw1-" + "=" * 40]
for _ in range(1500):
    c = list(code)
    for _ in range(rnd.randint(1, 4)):
        op, i = rnd.choice("rdi"), rnd.randrange(len(c))
        if op == "r": c[i] = rnd.choice(alphabet)
        elif op == "d": del c[i]
        else: c.insert(i, rnd.choice(alphabet))
    cases.append("".join(c))
for c in cases:
    if "\x00" in c:
        c = c.replace("\x00", "?")
    p = subprocess.run([agent, "wrap", "join", c, "--name", "fz", "--fingerprint", "aaaaa-aaaaa-aaaaa-aaaaa"], env={"HOME": home, "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=20)
    codes.append(p.returncode)
    if p.returncode not in (64, 65) :
        crashes.append((p.returncode, c[:60], p.stderr[-200:]))
print("cases", len(cases), "exit codes", {k: codes.count(k) for k in sorted(set(codes))})
for c in crashes[:5]:
    print("UNEXPECTED", c)
print("state", os.path.isdir(os.path.join(home, ".config")) and sorted(os.listdir(home)))
sys.exit(1 if crashes else 0)
PY
cat "$OUT/fuzz.log" | sed 's/^/     /'
check "invite parser: 1512 mutated codes, every one ends with exit 64 or 65 (no crash, no join)" bash -c "grep -q '^cases 1512' '$OUT/fuzz.log' && ! grep -q UNEXPECTED '$OUT/fuzz.log'"

# Quoting: a label made of shell metacharacters.
META='"; touch pw1; $(touch pw2) `touch pw3` '"'"'|&<>\*~'
(cd "$OUT" && as_p ct-agent expose invite shop --label "$META" >"$OUT/label.log" 2>&1) || true
(cd "$OUT" && as_p ct-agent expose members shop >"$OUT/members.txt" 2>&1) || true
(cd "$OUT" && as_p ct-agent expose members shop --json >"$OUT/members.json" 2>&1) || true
check "a label of shell metacharacters executes nothing" bash -c "! ls '$OUT'/pw[123] >/dev/null 2>&1"
note "invite with that label: $(tail -1 "$OUT/label.log" | cut -c1-120)"
check "the label comes back verbatim in members --json" python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); labels=[m.get("label") for m in (d if isinstance(d,list) else d.get("members",[]))]; sys.exit(0 if sys.argv[2] in labels else 1)' "$OUT/members.json" "$META"
set +e; as_p ct-agent expose init 'a;b' --listen 127.0.0.1:1 --advertise 127.0.0.1:1 --service 'x=127.0.0.1:1' >"$OUT/badname.log" 2>&1; rc=$?; set -e
check "a channel name with a metacharacter is refused (exit $rc)" [ "$rc" = 64 ]
finish
