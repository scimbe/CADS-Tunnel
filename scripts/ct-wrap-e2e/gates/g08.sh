#!/usr/bin/env bash
# G8 legacy TLS with host-name redirection: curl with TLS 1.2 and full certificate
# verification against the ORIGINAL name of the legacy server, through `wrap run --hostname`;
# the certificate the client sees is the legacy server's.
#
# The hosts file is a copy (CT_WRAP_HOSTS_FILE): this account cannot write /etc/hosts. curl
# is therefore pointed at the address the hosts file names by --resolve, built from that
# file's content -- a name the file does not carry cannot be resolved this way.
GATE=G8; . "$(dirname "$0")/lib.sh"; . "$GATES_DIR/legacy.sh"
need_agent
N=8; LISTEN=$(port $N 1); SRV=$(port $N 10); LOC=$(port $N 20)
legacy_start nginx "$SRV"
DIRECT=$(legacy_tls_fingerprint "$SRV")
channel_up g8 "$LISTEN" "web=127.0.0.1:$SRV@$LOC"
printf '127.0.0.1 localhost\n# kept line\n10.9.8.7 some-nas\n' >"$OUT/hosts"
cp "$OUT/hosts" "$OUT/hosts.before"
# The original name is the member's to give: it is the one in the legacy client's
# configuration, and the manifest of this profile does not carry host names.
WRAP_ENV="CT_WRAP_HOSTS_FILE=$OUT/hosts" wrap_up g8 --hostname --alias "$LEGACY_HOST=web"
sed 's/^/     hosts: /' "$OUT/hosts"

resolve_from_hosts() { awk -v n="$1" '$2==n {print $1; exit}' "$OUT/hosts"; }
curl_as() { # name -> "code verify size" or the error
  local ip; ip=$(resolve_from_hosts "$1")
  [ -n "$ip" ] || { echo "the hosts file has no entry for $1"; return 1; }
  docker run --rm --network host -v "$OUT/pki/ca.crt:/ca.crt:ro" "$(legacy_image curl)" -sS --tlsv1.2 --tls-max 1.2 --cacert /ca.crt \
    --resolve "$1:$LOC:$ip" -o /dev/null -w '%{http_code} %{ssl_verify_result} %{size_download}\n' "https://$1:$LOC/" 2>&1
}
if R=$(curl_as "$LEGACY_HOST"); then
  check "curl --tlsv1.2 with full verification against the original name $LEGACY_HOST: $R" bash -c "echo '$R' | grep -q '^200 0 '"
else
  bad "the original name is not redirected: $R"
fi
INTERNAL=web.g8.wrap.internal
R2=$(curl_as "$INTERNAL" || true)
if echo "$R2" | grep -q '^200 0 '; then
  ok "$INTERNAL verifies: $R2"
else
  note "the name wrap --hostname does write, $INTERNAL, cannot pass certificate verification of an unchanged legacy server: $(echo "$R2" | tail -1 | cut -c1-160)"
fi
WRAPPED=$(legacy_tls_fingerprint "$LOC")
check "the certificate at the wrap port is the legacy server's ($WRAPPED)" [ -n "$DIRECT" -a "$DIRECT" = "$WRAPPED" ]
# The TLS session itself passes through untouched once the name does resolve (control):
R3=$(docker run --rm --network host -v "$OUT/pki/ca.crt:/ca.crt:ro" "$(legacy_image curl)" -sS --tlsv1.2 --tls-max 1.2 --cacert /ca.crt \
  --resolve "$LEGACY_HOST:$LOC:127.0.0.1" -o /dev/null -w '%{http_code} %{ssl_verify_result} %{size_download}\n' "https://$LEGACY_HOST:$LOC/" 2>&1 || true)
check "control: with the original name pointed at 127.0.0.1 by hand, TLS 1.2 verifies through the channel ($R3)" bash -c "echo '$R3' | grep -q '^200 0 '"
stop wrap-g8
sleep 2
check "the hosts file is byte-identical after wrap stopped" cmp -s "$OUT/hosts" "$OUT/hosts.before"
finish
