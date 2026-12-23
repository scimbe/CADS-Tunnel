# The image of the measurement lab (lab.sh build): a pinned Ubuntu base with the few tools the
# scripts use inside a container. The binaries under test are not in it, they are mounted.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 iproute2 openssl curl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*
