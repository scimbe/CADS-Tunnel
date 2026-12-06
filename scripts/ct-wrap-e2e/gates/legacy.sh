#!/usr/bin/env bash
# The legacy applications of the ct-wrap gates: unchanged upstream images, pinned by digest,
# each server with a read-only root file system and published on one loopback port. Sourced
# after lib.sh. Clients are the same images (or the host's ssh), run with --network host.
#
#   legacy_start <app> <port>      apps: postgres mariadb redis nginx ssh rdp
#   legacy_client <app> <port>     run the app's functional test against 127.0.0.1:<port>,
#                                  print its result (identical for the direct and the wrapped way)
#   rdp_session <port> <tag> <s>   one RDP session of <s> seconds on a virtual display (gates/rdp)
#   legacy_fingerprint <app>       image id, container config and "docker diff" of the server
IMG_postgres=postgres@sha256:1d04b9ba1d4996401f2552b51beda8187f175c0645c091e4781134fc9c9a3eef   # 16.6-alpine
IMG_mariadb=mariadb@sha256:41d89394db8e777d96058d4cf5cf4daf1ed87f76192154f3d89572676f1e2327     # 10.11.10
IMG_redis=redis@sha256:c1e88455c85225310bbea54816e9c3f4b5295815e6dbf80c34d40afc6df28275         # 7.4.1-alpine
IMG_nginx=nginx@sha256:814a8e88df978ade80e584cc5b333144b9372a8e3c98872d07137dbf3b44d0e4         # 1.27.3-alpine
IMG_ssh=linuxserver/openssh-server@sha256:a40b2dc8d0bc72e49355fbdf695ccf0ad18f268e7543c53f7f5ac83ee2fcc10b  # 9.7_p1-r4-ls172
IMG_rdp=linuxserver/rdesktop@sha256:cbf4ee807472acdea1c8d8483c7801c2a0e9a6ad155d1c103fa6c39b5768fb7b       # ubuntu-xfce (xrdp), ls190
IMG_curl=curlimages/curl@sha256:83a505ba2ba62f208ed6e410c268b7b9aa48f0f7b403c8108b9773b44199dbba  # 8.11.0
LEGACY_PW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
LEGACY_HOST=legacy-web.ct-wrap-gates.test
LEGACY_TAG=ctwg-$$

legacy_name() { echo "$LEGACY_TAG-$1"; }
legacy_image() { local v=IMG_${1%-open}; echo "${!v}"; }

legacy_pki() { # RSA CA and an RSA server certificate for $LEGACY_HOST, once per gate
  [ -s "$OUT/pki/server.crt" ] && return 0
  mkdir -p "$OUT/pki" "$OUT/www"
  net sh -c "cd /out/pki && openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=ct-wrap gates legacy CA' -keyout ca.key -out ca.crt 2>/dev/null \
    && openssl req -newkey rsa:2048 -nodes -subj '/CN=$LEGACY_HOST' -keyout server.key -out server.csr 2>/dev/null \
    && printf 'subjectAltName=DNS:$LEGACY_HOST\n' > san.cnf \
    && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile san.cnf -out server.crt 2>/dev/null \
    && chmod 644 server.key && chown -R $(id -u):$(id -g) /out/pki"
  head -c 300000 /dev/urandom | base64 >"$OUT/www/index.html"
  cat >"$OUT/pki/nginx.conf" <<CONF
events {}
pid /tmp/nginx.pid;
http {
  access_log off;
  client_body_temp_path /tmp/a; proxy_temp_path /tmp/b; fastcgi_temp_path /tmp/c; uwsgi_temp_path /tmp/d; scgi_temp_path /tmp/e;
  server {
    listen 443 ssl;
    server_name $LEGACY_HOST;
    ssl_certificate /pki/server.crt;
    ssl_certificate_key /pki/server.key;
    ssl_protocols TLSv1.2;
    ssl_ciphers AES256-GCM-SHA384;
    root /www;
  }
}
CONF
}

legacy_start() {
  local app=$1 port=$2 name image
  name=$(legacy_name "$app"); image=$(legacy_image "$app")
  CLEANUP_HOOKS+=("docker rm -f $name >/dev/null 2>&1")
  case $app in
    postgres)
      docker run -d --name "$name" --read-only --tmpfs /var/lib/postgresql/data --tmpfs /var/run/postgresql --tmpfs /tmp \
        -e POSTGRES_PASSWORD="$LEGACY_PW" -p "127.0.0.1:$port:5432" "$image" -c max_connections=300 >/dev/null ;;
    mariadb)
      docker run -d --name "$name" --read-only --tmpfs /var/lib/mysql --tmpfs /run/mysqld --tmpfs /tmp \
        -e MARIADB_ROOT_PASSWORD="$LEGACY_PW" -p "127.0.0.1:$port:3306" "$image" >/dev/null ;;
    redis)
      docker run -d --name "$name" --read-only --tmpfs /data -p "127.0.0.1:$port:6379" "$image" \
        redis-server --save "" --requirepass "$LEGACY_PW" >/dev/null ;;
    redis-open)
      docker run -d --name "$name" --read-only --tmpfs /data -p "127.0.0.1:$port:6379" "$image" \
        redis-server --save "" --protected-mode no >/dev/null ;;
    nginx)
      legacy_pki
      docker run -d --name "$name" --read-only --tmpfs /tmp --tmpfs /var/cache/nginx -v "$OUT/pki:/pki:ro" -v "$OUT/www:/www:ro" \
        -p "127.0.0.1:$port:443" "$image" nginx -c /pki/nginx.conf -g 'daemon off;' >/dev/null ;;
    ssh)
      mkdir -p "$OUT/ssh"
      [ -s "$OUT/ssh/id" ] || ssh-keygen -q -t ed25519 -N '' -f "$OUT/ssh/id"
      # This image keeps its host keys and sshd_config under /config and writes them at the
      # first start, so /config is a tmpfs instead of a read-only root.
      docker run -d --name "$name" --tmpfs /config:exec -e PUBLIC_KEY="$(cat "$OUT/ssh/id.pub")" -e USER_NAME=legacy \
        -p "127.0.0.1:$port:2222" "$image" >/dev/null ;;
    rdp)
      # A whole desktop (xrdp, sesman, xfce): it writes its home and run directories, so no
      # read-only root. User and password are the image's own defaults (abc/abc).
      docker run -d --name "$name" --shm-size 1g -p "127.0.0.1:$port:3389" "$image" >/dev/null
      local i
      for i in $(seq 1 120); do
        if docker logs "$name" 2>&1 | grep -q -F '[ls.io-init] done.' && (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then return 0; fi
        sleep 1
      done
      echo "legacy rdp on port $port did not come up" >&2; docker logs "$name" 2>&1 | tail -15 >&2; return 1 ;;
    *) echo "legacy_start: $app" >&2; return 2 ;;
  esac
  legacy_wait "$app" "$port"
}

GATES_RDP_IMAGE=${GATES_RDP_IMAGE:-ct-wrap-gates-rdp:1}
# rdp_session <port> <tag> <seconds>: FreeRDP against 127.0.0.1:<port> on a virtual display,
# held for <seconds>. Prints "connected=<0|1> held=<0|1> colors=<n> size=<WxH>"; the picture
# of the session and the client's log go to $OUT/rdp-<tag>.png / .log.
rdp_session() {
  docker image inspect "$GATES_RDP_IMAGE" >/dev/null 2>&1 || bash "$GATES_DIR/rdp/build.sh" >/dev/null
  docker run --rm --network host -v "$OUT:/out" "$GATES_RDP_IMAGE" rdp-session 127.0.0.1 "$1" abc abc "$3" "$2"
}
# rdp_desktops: the desktop sessions running in the server (xfce4-session processes of abc).
rdp_desktops() { docker exec "$(legacy_name rdp)" sh -c 'pgrep -c -u abc -x xfce4-session || true'; }

legacy_wait() {
  local i
  for i in $(seq 1 90); do
    if legacy_client "$1" "$2" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "legacy $1 on port $2 did not come up" >&2
  docker logs "$(legacy_name "$1")" 2>&1 | tail -15 >&2
  return 1
}

legacy_client() {
  local app=$1 port=$2
  case $app in
    postgres)
      docker run --rm --network host -e PGPASSWORD="$LEGACY_PW" -e PGSSLMODE=disable "$(legacy_image postgres)" \
        psql -h 127.0.0.1 -p "$port" -U postgres -Atc "select 'legacy-psql', md5(string_agg(i::text, ',')), count(*) from generate_series(1, 200000) i" ;;
    mariadb)
      docker run --rm --network host "$(legacy_image mariadb)" \
        mariadb --protocol=tcp --skip-ssl -h 127.0.0.1 -P "$port" -uroot -p"$LEGACY_PW" -Ne "select 'legacy-mariadb', sha2(repeat('ct-wrap', 100000), 256)" ;;
    redis|redis-open)
      docker run --rm --network host "$(legacy_image redis)" sh -c \
        "redis-cli -h 127.0.0.1 -p $port ${LEGACY_REDIS_AUTH--a $LEGACY_PW --no-auth-warning} set legacy-key legacy-value-$LEGACY_TAG && redis-cli -h 127.0.0.1 -p $port ${LEGACY_REDIS_AUTH--a $LEGACY_PW --no-auth-warning} get legacy-key" ;;
    nginx)
      docker run --rm --network host -v "$OUT/pki/ca.crt:/ca.crt:ro" "$(legacy_image curl)" \
        -sS --tlsv1.2 --tls-max 1.2 --cacert /ca.crt --resolve "$LEGACY_HOST:$port:127.0.0.1" \
        -o /dev/null -w '%{http_code} %{ssl_verify_result} %{size_download}\n' "https://$LEGACY_HOST:$port/"
      docker run --rm --network host -v "$OUT/pki/ca.crt:/ca.crt:ro" "$(legacy_image curl)" \
        -sS --tlsv1.2 --tls-max 1.2 --cacert /ca.crt --resolve "$LEGACY_HOST:$port:127.0.0.1" "https://$LEGACY_HOST:$port/" | sha256sum ;;
    ssh)
      ssh -p "$port" -i "$OUT/ssh/id" -o IdentitiesOnly=yes -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 -o HostKeyAlgorithms=ssh-ed25519 \
        -o HostKeyAlias=legacy-ssh -o UserKnownHostsFile="$OUT/ssh/known_hosts" -o StrictHostKeyChecking="${LEGACY_SSH_STRICT:-accept-new}" \
        -o GlobalKnownHostsFile=/dev/null -F /dev/null legacy@127.0.0.1 'echo legacy-ssh; cat /etc/os-release | sha256sum' ;;
    *) echo "legacy_client: $app" >&2; return 2 ;;
  esac
}

# The TLS certificate a client is shown on <port>, as a SHA-256 fingerprint.
legacy_tls_fingerprint() {
  net sh -c "openssl s_client -connect 127.0.0.1:$1 -servername $LEGACY_HOST -tls1_2 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256"
}

legacy_fingerprint() {
  local name; name=$(legacy_name "$1")
  {
    docker inspect --format 'image {{.Image}}' "$name"
    docker inspect --format '{{json .Config}} {{json .HostConfig.Binds}} {{.HostConfig.ReadonlyRootfs}}' "$name" | sha256sum | sed 's/^/config /'
    [ "$1" != nginx ] || cat "$OUT"/pki/nginx.conf "$OUT"/pki/server.crt "$OUT"/www/index.html | sha256sum | sed 's/^/files /'
    docker diff "$name" | { grep -v -E '^[AC] /(run|config|tmp)(/|$)' || true; } | sort | sha256sum | sed 's/^/diff /'
  } | tr '\n' ' '
}
