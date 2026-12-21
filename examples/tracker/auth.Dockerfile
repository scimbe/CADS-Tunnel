# Anmelde-Schranke (tracker-auth): oauth2-proxy v7.15.6, aus dem Release-Tag neu gebaut.
# Das offizielle Image (quay.io/oauth2-proxy/oauth2-proxy:v7.15.6, neuestes Release) ist mit
# Go 1.26.10 und golang.org/x/net v0.62.0 gebaut: 5 HIGH mit veroeffentlichtem Fix
# (stdlib -> 1.26.12, x/net -> 0.64.0). Gleicher Quelltext (Tag-Commit geprueft), gleicher
# Build-Befehl wie das Makefile upstream; nur Go-Patchlevel und x/net steigen.
# Laufzeit ist das offizielle Image selbst (per Digest): Nutzer, Entrypoint, CA-Zertifikate
# und Labels bleiben, nur /bin/oauth2-proxy wird ersetzt.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
RUN apk add --no-cache git
RUN git -c http.version=HTTP/1.1 clone --depth 1 --branch v7.15.6 https://github.com/oauth2-proxy/oauth2-proxy.git /src \
 && test "$(git -C /src rev-parse HEAD)" = ea755ac07aa200acc22e02f95d25b91de6c9fe20
WORKDIR /src
RUN go get golang.org/x/net@v0.64.0 \
 && CGO_ENABLED=0 go build -a -installsuffix cgo \
      -ldflags="-X github.com/oauth2-proxy/oauth2-proxy/v7/pkg/version.VERSION=v7.15.6" \
      -o /out/oauth2-proxy github.com/oauth2-proxy/oauth2-proxy/v7 \
 && /out/oauth2-proxy --version
FROM quay.io/oauth2-proxy/oauth2-proxy:v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048
COPY --from=build /out/oauth2-proxy /bin/oauth2-proxy
