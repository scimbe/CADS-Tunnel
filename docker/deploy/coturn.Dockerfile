# TURN relay on core (ct-turn, #520). The official coturn image is the base; its
# Alpine packages trail the published fixes (libxml2, sqlite, krb5, openssl,
# busybox: 25 HIGH on 2026-12-21), so they are upgraded in our own layer.
# Same coturn release, same entrypoint and user. Bump the digest deliberately.
#   docker build -f docker/deploy/coturn.Dockerfile -t ct-coturn:4.19.2-r0-<n> docker/deploy
FROM coturn/coturn:4.19.2-r0-alpine@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01
USER root
RUN apk upgrade --no-cache
USER nobody:nogroup
