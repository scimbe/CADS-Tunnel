# Helper image for the nightly backup, verify and restore (#1029): sqlite3 and tar,
# installed at BUILD time so that the backup path installs nothing over the network at
# runtime (it runs with --network none).
#
# Same pattern as keycloak-postgres.Dockerfile: an official base by digest, built from
# this repository, explicit tag (ct-backup-helper:<sqlite-ver>-<n>, never latest).
# scripts/lib-backup-image.sh builds it on demand if the tag is missing on a host.
#
# The scripts start it as root (--user 0) on purpose: the volumes they read and write
# belong to other uids (control plane, Keycloak). The default user is the unprivileged
# one so that any other use of the image is not root.
#
# Bump deliberately: new base tag + digest and new package versions (apk only serves the
# current version of a release, so an outdated pin makes the build fail loudly), raise
# the tag in scripts/lib-backup-image.sh, run scripts/backup-image.test.sh.
# tar is busybox's, part of the base image.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# busybox/busybox-binsh/ssl_client come with the base image; pinned here to the fixed
# release because the base digest still ships 1.38.0-r9 (CVE-2026-124747, 3 HIGH).
RUN apk add --no-cache sqlite=3.54.1-r1 sqlite-libs=3.54.1-r1 \
      busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13
USER 65532:65532
