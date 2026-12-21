# Plain Caddy — no custom build, no ACME DNS plugin. The origin's cert is
# issued CORE-side (scripts/deploy-selfhost.sh's cert tooling / scripts/
# lib-acme.sh, deSEC DNS-01) and mounted in as static files; Caddy here only
# ever reads fullchain.pem/privkey.pem (#219) — it never holds the deSEC
# zone-wide token.
#
# 2026-12-21: the official caddy:2.11.9-alpine image lags behind its own fixes
# (Go 1.27.3, golang.org/x/net v0.60.0, klauspost/compress v1.20.1, busybox and
# openssl from the image build date: 21 HIGH with a published fix). Same Caddy
# release, standard modules only (as upstream's own build), rebuilt with the
# builder's Go 1.27.5 and the fixed library versions; Alpine packages upgraded.
# Bump all pins together, deliberately.
FROM caddy:2.11.9-builder-alpine@sha256:9b3b78b3c3217d80a9c3b1ed0bef225f88a08b13b6ab49d2acb9c25236ce2d8b AS build
WORKDIR /src
RUN go mod init caddy-build \
 && printf 'package main\n\nimport (\n\tcaddycmd "github.com/caddyserver/caddy/v2/cmd"\n\t_ "github.com/caddyserver/caddy/v2/modules/standard"\n)\n\nfunc main() { caddycmd.Main() }\n' > main.go \
 && go get github.com/caddyserver/caddy/v2@v2.11.9 golang.org/x/net@v0.64.0 github.com/klauspost/compress@v1.20.2 \
 && go mod tidy \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-w -s" -o /out/caddy . \
 && /out/caddy version

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
RUN apk upgrade --no-cache
COPY --from=build /out/caddy /usr/bin/caddy
