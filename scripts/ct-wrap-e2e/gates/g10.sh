#!/usr/bin/env bash
# G10 provider lock: one TLS provider (aws-lc-rs with X25519MLKEM768), nothing that slips in
# ring or a config built past the provider.
#  (1) Static, both repos (g10-static.sh, the script each repo's CI runs): no new TLS config
#      past the provider, no ring, no dropped provider installation, no libp2p path in the
#      ct-wrap code, every QUIC endpoint of the profile from the hybrid-only constructors,
#      and the check wired into each CI.
#  (2) Runtime: the listener of a running `expose` negotiates X25519MLKEM768 with a client
#      that offers nothing else -- a group only the aws-lc-rs provider has in this build.
GATE=G10; . "$(dirname "$0")/lib.sh"
need_agent
N=10; SVC=$(port $N 0); LISTEN=$(port $N 1)

# The static part is its own script, so each repo's CI runs it without a binary and without
# the other repository. Here it runs for both; its lines become this gate's findings.
for repo in "$REPO" "$CT_AGENT_REPO"; do
  findings=0
  while IFS= read -r line; do
    case "$line" in
      "ok   "*) ok "${line#ok   }"; findings=$((findings + 1)) ;;
      "RED  "*) bad "${line#RED  }"; findings=$((findings + 1)) ;;
    esac
  done < <(bash "$GATES_DIR/g10-static.sh" "$repo" 2>&1 || true)
  # A script that could not judge (exit 2) prints no finding: that is not a pass.
  [ "$findings" -ge 6 ] || bad "g10-static.sh judged only $findings points for $repo: $(bash "$GATES_DIR/g10-static.sh" "$repo" 2>&1 | tail -1)"
done

stub svc "$OUT/svc" "$SVC"
channel_up g10 "$LISTEN" "legacy=127.0.0.1:$SVC"
check "runtime: expose completes a handshake with a client that offers only X25519MLKEM768 (aws-lc-rs)" quic_peer "127.0.0.1:$LISTEN" --kx hybrid
finish
