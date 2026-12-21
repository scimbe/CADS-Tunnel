# Plain Caddy — same posture as examples/help-site/Caddy.Dockerfile: no custom
# build, no ACME DNS plugin. The origin's cert is issued CORE-side (scripts/
# lib-acme.sh, deSEC DNS-01) and mounted in as static files; Caddy here only
# ever reads fullchain.pem/privkey.pem, never a deSEC token.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
