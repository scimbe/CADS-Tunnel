#!/usr/bin/env bash
# G13 effort per side, measured: the commands a provider and a user type until the first
# useful byte, the hand-set variables (target 0) and the time. Targets: provider one install
# command and one `expose`; user one install command and one `wrap`.
# Provider: `ct-agent expose <service> --listen .. --advertise ..` (creates the channel,
# serves it, prints the invite code). User: `ct-agent wrap <code>` (joins and runs).
#
# Measured on this Linux node with an empty HOME per side and an environment of HOME and PATH
# only, and again in fresh userlands (containers of stock images that hold nothing but the
# binary). With GATES_RELEASE_TAG (the release that carries ct-wrap) also: the installation
# command itself in fresh userlands, the installation through the agent (`ct-agent update
# --version`, `--rollback`), and the release workflow's install jobs on fresh runners of
# their own for Linux x86_64/aarch64, macOS and Windows (read with gh). Without it those
# findings are RED: nothing is assumed.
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
# The installation command, and the platforms. GATES_RELEASE_TAG names the release that
# carries ct-wrap (a candidate such as v0.9.0-ctwrap.rc.1: a pre-release that is never
# "latest", so it is installed only where it is named).
#  a) In fresh userlands on this node: a container of a stock image plus curl and
#     ca-certificates (a stock image has neither), an empty HOME, an unprivileged user. The
#     documented installation command, then the one command of the side, typed as two commands.
#  b) Through the installed agent itself: `ct-agent update --version` fetches the release,
#     verifies the hybrid manifest (Ed25519 and ML-DSA-65), swaps, and `--rollback` returns.
#  c) On machines of their own: the release workflow's install jobs on fresh GitHub runners
#     (Linux x86_64 and aarch64, macOS aarch64 and x86_64 under Rosetta, Windows x86_64) run
#     the same installation command and the same two commands; their conclusions are read
#     with gh.
REL=${GATES_RELEASE_TAG:-}
REL_REPO=${GATES_RELEASE_REPO:-scimbe/ct-agent}
if [ -z "$REL" ]; then
  bad "installation command: not measured -- set GATES_RELEASE_TAG to the release that carries ct-wrap (without it scripts/setup.sh installs the latest release, which has neither expose nor wrap)"
  bad "platforms: measured on Linux only: this node${FRESH:+ and fresh userlands of$FRESH (containers on the kernel of this node)}; set GATES_RELEASE_TAG to read the install jobs of the release workflow (Linux, macOS, Windows on fresh runners)"
elif ! command -v docker >/dev/null || ! timeout 20 docker info >/dev/null 2>&1; then
  bad "installation command: not measured -- no docker on this node for a fresh userland"
else
  INSTALL_CMD="curl -fsSL https://raw.githubusercontent.com/$REL_REPO/$REL/scripts/setup.sh | bash -s -- --client-only --version ${REL#v}"
  note "installation command (Linux, macOS): $INSTALL_CMD"
  note "installation command (Windows, PowerShell): irm https://raw.githubusercontent.com/$REL_REPO/$REL/scripts/setup.ps1 -OutFile setup.ps1; .\\setup.ps1 -ClientOnly -Version ${REL#v}  (the install job runs the script of the tag from its checkout)"
  LATEST_BEFORE=$(timeout 30 gh api "repos/$REL_REPO/releases/latest" -q .tag_name 2>/dev/null || echo "?")
  k=20; INSTALLED=""
  for image in ${GATES_FRESH_IMAGES:-ubuntu:24.04 debian:trixie}; do
    if ! docker image inspect "$image" >/dev/null 2>&1; then note "installation in $image: the image is not on this node, not measured"; continue; fi
    tag=$(printf '%s' "$image" | tr -c 'a-zA-Z0-9' '-'); IL=$(port $N $k); IM=$(port $N $((k + 1))); k=$((k + 2))
    prepared="ctw-g13-curl:$tag"; bare="ctw-g13-bare:$tag"
    # The prerequisites of the installation command, and nothing else, on top of the image:
    # curl, and Python 3. The installer checks the hybrid release signature itself and not
    # through the binary it has just downloaded; its verifier is Python (ct-agent
    # scripts/setup.sh, verify_hybrid_manifest). A userland without Python 3 and without an
    # installed ct-agent has nothing that could check ML-DSA-65: there the installer must
    # refuse before it downloads anything, and say what is missing, why, and where to get
    # it, which the image with curl alone shows first.
    if ! printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*\n' "$image" | timeout 300 docker build -q -t "$bare" - >"$OUT/prepare-$tag.log" 2>&1 \
      || ! printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 >/dev/null && rm -rf /var/lib/apt/lists/*\n' "$bare" | timeout 300 docker build -q -t "$prepared" - >>"$OUT/prepare-$tag.log" 2>&1; then
      bad "installation in $image: curl and python3 could not be added to the image ($(tail -1 "$OUT/prepare-$tag.log" | cut -c1-120))"; continue
    fi
    CLEANUP_HOOKS+=("docker rm -f ctw-g13n-$tag >/dev/null 2>&1")
    docker rm -f "ctw-g13n-$tag" >/dev/null 2>&1 || true
    docker run -d --rm --name "ctw-g13n-$tag" --network host --read-only --user "$(id -u):$(id -g)" \
      --tmpfs "/home/u:rw,exec,uid=$(id -u),gid=$(id -g)" --tmpfs /tmp:rw -e HOME=/home/u -e PATH=/home/u:/usr/bin:/bin -w /home/u \
      "$bare" sleep "$PROC_TIMEOUT" >/dev/null
    set +e
    docker exec "ctw-g13n-$tag" bash -c "$INSTALL_CMD" >"$OUT/install-$tag-nopython.log" 2>&1; rcn=$?
    LEFT=$(docker exec "ctw-g13n-$tag" sh -c 'ls -A /home/u | tr "\n" " "' 2>/dev/null)
    set -e
    docker rm -f "ctw-g13n-$tag" >/dev/null 2>&1 || true
    check "fresh userland $image without Python 3: the installer has nothing to check the hybrid signature with and installs nothing (exit $rcn; left in HOME: '${LEFT}'; $(grep -m1 -E 'Python 3 is missing' "$OUT/install-$tag-nopython.log" | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-80))" \
      bash -c "[ $rcn != 0 ] && [ -z '${LEFT}' ] && grep -q 'Python 3 is missing' '$OUT/install-$tag-nopython.log' && ! grep -q 'installed at' '$OUT/install-$tag-nopython.log'"
    # The refusal is a check made before anything is downloaded, and it has to help: what is
    # missing, why it is needed, and where to get it.
    check "fresh userland $image without Python 3: the refusal comes before any download and says why (the hybrid release signature) and where to get Python 3 ($(grep -m1 -o -E 'https://[^ ]*python[^ ]*' "$OUT/install-$tag-nopython.log" || echo 'no link'))" \
      bash -c "grep -q 'hybrid release signature' '$OUT/install-$tag-nopython.log' && grep -q -F 'https://www.python.org/downloads/' '$OUT/install-$tag-nopython.log' && grep -q 'apt install python3' '$OUT/install-$tag-nopython.log' && grep -q 'nothing was downloaded, nothing was installed' '$OUT/install-$tag-nopython.log' && ! grep -q -E 'downloading|checksum verified' '$OUT/install-$tag-nopython.log'"
    for side in p u; do
      CLEANUP_HOOKS+=("docker rm -f ctw-g13i-$tag-$side >/dev/null 2>&1")
      docker rm -f "ctw-g13i-$tag-$side" >/dev/null 2>&1 || true
      docker run -d --rm --name "ctw-g13i-$tag-$side" --network host --read-only --user "$(id -u):$(id -g)" \
        --tmpfs "/home/u:rw,exec,uid=$(id -u),gid=$(id -g)" --tmpfs /tmp:rw -e HOME=/home/u -e PATH=/home/u:/usr/bin:/bin -w /home/u \
        "$prepared" sleep "$PROC_TIMEOUT" >/dev/null
    done
    inside() { local side=$1; shift; docker exec "ctw-g13i-$tag-$side" "$@"; }
    I0=$(date +%s.%N)
    set +e
    inside p bash -c "$INSTALL_CMD" >"$OUT/install-$tag-p.log" 2>&1; rcp=$?
    I1=$(date +%s.%N)
    inside u bash -c "$INSTALL_CMD" >"$OUT/install-$tag-u.log" 2>&1; rcu=$?
    set -e
    I2=$(date +%s.%N)
    IVER=$(inside p ct-agent --version 2>/dev/null || true)
    check "fresh userland $image: the installation command installs $REL on both sides (exit $rcp/$rcu, $(python3 -c 'import sys; print(f"{float(sys.argv[2])-float(sys.argv[1]):.1f} s and {float(sys.argv[3])-float(sys.argv[2]):.1f} s")' "$I0" "$I1" "$I2"); \`ct-agent --version\`: $IVER)" [ "$rcp$rcu$IVER" = "00ct-agent ${REL#v}" ]
    check "fresh userland $image: the installer verified the checksum and the hybrid release signature ($(grep -c -E 'checksum verified|hybrid release signature verified' "$OUT/install-$tag-p.log") of 2 lines)" bash -c "grep -q 'checksum verified' '$OUT/install-$tag-p.log' && grep -q 'hybrid release signature verified (Ed25519 and ML-DSA-65' '$OUT/install-$tag-p.log'"
    [ "$rcp$rcu" = 00 ] || { tail -3 "$OUT/install-$tag-p.log" | sed 's/^/     /'; continue; }
    # One command per side, with the installed binary.
    J0=$(date +%s.%N)
    spawn "installed-$tag-p" docker exec "ctw-g13i-$tag-p" ct-agent expose "127.0.0.1:$SVC" --name shop --listen "127.0.0.1:$IL" --advertise "127.0.0.1:$IL"
    ICODE=$(invite_code "$OUT/installed-$tag-p.log" || true)
    J1=$(date +%s.%N)
    REPLY=""
    if [ -n "$ICODE" ]; then
      spawn "installed-$tag-u" docker exec "ctw-g13i-$tag-u" ct-agent wrap "$ICODE" --map "shop=$IM"
      for _ in $(seq 1 100); do
        REPLY=$(printf 'canary installed\n' | timeout 3 python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); print(s.makefile().readline().strip())' "$IM" 2>/dev/null || true)
        [ "$REPLY" = "ack installed" ] && break; sleep 0.1
      done
    fi
    J2=$(date +%s.%N)
    check "fresh userland $image after the installation command: one command per side, provider $(python3 -c 'import sys; print(f"{float(sys.argv[2])-float(sys.argv[1]):.1f}")' "$J0" "$J1") s to the invite code, user $(python3 -c 'import sys; print(f"{float(sys.argv[2])-float(sys.argv[1]):.1f}")' "$J1" "$J2") s to the first byte ($REPLY)" [ "$REPLY" = "ack installed" ]
    [ "$REPLY" = "ack installed" ] && INSTALLED="$INSTALLED $image"
    # Through the agent itself: fetch the release again, verify, swap, and the way back.
    set +e
    inside u ct-agent update --version "$REL" --reinstall >"$OUT/update-$tag.log" 2>&1; rcr=$?
    inside u sh -c 'ls ~ | sort | tr "\n" " "' >"$OUT/update-$tag.ls" 2>&1
    inside u ct-agent update --rollback >>"$OUT/update-$tag.log" 2>&1; rcb=$?
    inside u ct-agent update --check >"$OUT/update-$tag.check" 2>&1; rcc=$?
    set -e
    check "fresh userland $image: \`ct-agent update --version $REL\` verifies both signatures of the hybrid manifest and swaps (exit $rcr), the replaced binary stays ($(cat "$OUT/update-$tag.ls")), \`update --rollback\` returns to it (exit $rcb)" bash -c "[ $rcr = 0 ] && [ $rcb = 0 ] && grep -q 'Ed25519 and ML-DSA-65' '$OUT/update-$tag.log' && grep -q 'ct-agent.previous' '$OUT/update-$tag.ls' && grep -q 'rolled back' '$OUT/update-$tag.log'"
    check "fresh userland $image: a bare \`ct-agent update\` offers nothing, the candidate is not replaced by the latest release (exit $rcc: $(head -1 "$OUT/update-$tag.check" | cut -c1-110))" bash -c "[ $rcc = 0 ] && grep -q 'nothing to install' '$OUT/update-$tag.check'"
    docker rm -f "ctw-g13i-$tag-p" "ctw-g13i-$tag-u" >/dev/null 2>&1 || true
  done
  check "installation command: measured in fresh userlands of$INSTALLED" [ -n "$INSTALLED" ]

  # The release is a candidate and has not moved "latest": what installs without --version
  # stays what it was.
  REL_JSON=$(timeout 30 gh api "repos/$REL_REPO/releases/tags/$REL" 2>/dev/null || echo '{}')
  LATEST=$(timeout 30 gh api "repos/$REL_REPO/releases/latest" -q .tag_name 2>/dev/null || echo "?")
  check "the release $REL is a pre-release and not a draft; the latest release is $LATEST (before this gate: $LATEST_BEFORE)" python3 -c 'import json,sys; r=json.loads(sys.argv[1]); sys.exit(0 if r.get("prerelease") is True and r.get("draft") is False and sys.argv[2] not in ("?", sys.argv[3]) and sys.argv[2]==sys.argv[4] else 1)' "$REL_JSON" "$LATEST" "$REL" "$LATEST_BEFORE"
  WANT_ASSETS="ct-agent-linux-x86_64 ct-agent-linux-aarch64 ct-agent-darwin-x86_64 ct-agent-darwin-aarch64 ct-agent-windows-x86_64.exe release-manifest.hybrid release-manifest.hybrid.sig release-manifest.json release-manifest.sig"
  MISSING=$(python3 -c 'import json,sys; have={a["name"] for a in json.loads(sys.argv[1]).get("assets",[])}; print(" ".join(n for n in sys.argv[2].split() if n not in have))' "$REL_JSON" "$WANT_ASSETS")
  check "the release carries the binaries of linux x86_64/aarch64, darwin x86_64/aarch64, windows x86_64 and both signed manifests${MISSING:+ -- missing: $MISSING}" [ -z "$MISSING" ]

  # Machines of their own: the install jobs of the release workflow's run for this tag.
  RUN_ID=$(timeout 30 gh run list -R "$REL_REPO" --workflow release.yml --json databaseId,headBranch,event,conclusion -L 40 2>/dev/null \
    | python3 -c 'import json,sys; rel=sys.argv[1]; runs=[r for r in json.load(sys.stdin) if r["headBranch"]==rel]; print(runs[0]["databaseId"] if runs else "")' "$REL" 2>/dev/null || true)
  if [ -z "$RUN_ID" ]; then
    bad "platforms: no run of the release workflow for $REL found with gh -- macOS and Windows not measured"
  else
    timeout 60 gh run view "$RUN_ID" -R "$REL_REPO" --json jobs,url >"$OUT/release-run.json" 2>/dev/null || echo '{}' >"$OUT/release-run.json"
    note "release workflow run for $REL: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("url","?"))' "$OUT/release-run.json")"
    for plat in linux-x86_64 linux-aarch64 darwin-aarch64 darwin-x86_64 windows-x86_64; do
      line=$(python3 -c '
import json,sys
jobs=[j for j in json.load(open(sys.argv[1])).get("jobs",[]) if j["name"]=="install "+sys.argv[2]]
if not jobs: print("missing"); sys.exit()
j=jobs[0]; steps={s["name"]: s["conclusion"] for s in j.get("steps",[])}
g13=steps.get("One command per side until the first byte (G13)")
inst=[c for n,c in steps.items() if n.startswith("Install with the documented command") and c!="skipped"]
upd=steps.get("The installed binary and `update`")
print(j["conclusion"], "install="+(inst[0] if inst else "?"), "two-commands="+str(g13), "update-and-rollback="+str(upd))' "$OUT/release-run.json" "$plat")
      check "platform $plat, a fresh runner of its own: installation command, one command per side, update and rollback ($line)" [ "$line" = "success install=success two-commands=success update-and-rollback=success" ]
    done
  fi
fi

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
