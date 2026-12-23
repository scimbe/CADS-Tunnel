# The image of the measurement lab (lab.sh build): a pinned Ubuntu base with the few tools the
# scripts use inside a container. The binaries under test are not in it, they are mounted.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 iproute2 openssl curl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*
