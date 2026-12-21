# Keycloak's Postgres backend, without gosu.
#
# The official image ships gosu only so its entrypoint can drop from root to the
# postgres user. gosu 1.20 (latest release) is built with Go 1.24.6 and carries
# CVE-2025-68121 (CRITICAL, Go crypto/tls). We start the container as postgres
# (uid 70) directly, so the entrypoint never takes its root branch and gosu is dead
# weight: remove it. The data volume is already owned by uid 70.
#
# Bump deliberately: new tag + digest, rebuild, then the isolated restore test from
# docs/ops/runbook.md before the live switch.
FROM postgres:16.16-alpine3.25@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
# Alpine packages newer than the image build (busybox HIGH fixes, 2026-12-21).
RUN rm -f /usr/local/bin/gosu && apk upgrade --no-cache
USER postgres
