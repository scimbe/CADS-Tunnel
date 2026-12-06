#!/usr/bin/env bash
# G13 effort per side, measured: the commands a provider and a user type until the first
# useful byte, the hand-set variables (target 0) and the time. Targets: provider one install
# command and one `expose`; user one install command and one `wrap`.
#
# Measured on this Linux node with an empty HOME per side and an environment of HOME and PATH
# only. Not measured: a fresh VM, macOS, Windows, the install command itself (no release
# carries ct-wrap yet; the binary under test is copied into place).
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
PROVIDER_CMDS=("ct-agent expose init shop --listen 127.0.0.1:$LISTEN --advertise 127.0.0.1:$LISTEN --service legacy=127.0.0.1:$SVC@$LOCAL"
               "ct-agent expose run shop"
               "ct-agent expose invite shop")
as_p ct-agent expose init shop --listen "127.0.0.1:$LISTEN" --advertise "127.0.0.1:$LISTEN" --service "legacy=127.0.0.1:$SVC@$LOCAL" >"$OUT/p1.log" 2>&1
spawn expose env -i HOME="$OUT/home-p" PATH="$OUT/home-p/bin:/usr/bin:/bin" ct-agent expose run shop
wait_log "$OUT/expose.log" 'session listener'
CODE=$(as_p ct-agent expose invite shop 2>/dev/null | grep -E '^ctw1-' | tail -1)
T1=$(date +%s.%N)
as_u ct-agent wrap join "$CODE" >"$OUT/u1.log" 2>&1
# The user types what `join` printed: "start with: ct-agent wrap run <name>".
START=$(sed -n 's/^start with: //p' "$OUT/u1.log")
USER_CMDS=("ct-agent wrap join <code>" "$START")
# shellcheck disable=SC2086
spawn wrap env -i HOME="$OUT/home-u" PATH="$OUT/home-u/bin:/usr/bin:/bin" $START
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
check "provider: at most 1 command after the installation (measured ${#PROVIDER_CMDS[@]}: init, run, invite)" [ "${#PROVIDER_CMDS[@]}" -le 1 ]
check "user: at most 1 command after the installation (measured ${#USER_CMDS[@]}: join, run)" [ "${#USER_CMDS[@]}" -le 1 ]
bad "platforms: measured on Linux only, not on a fresh VM; macOS and Windows not measured (no builds of this branch for them)"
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
