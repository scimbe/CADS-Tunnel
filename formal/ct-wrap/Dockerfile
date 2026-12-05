# Tamarin prover for the ct-wrap models. Used by scripts/ct-wrap-e2e/formal.sh when no
# tamarin-prover is on the PATH. Maude 3.4 comes from the distribution, Tamarin from the
# upstream release, pinned by SHA-256.
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TAMARIN_VERSION=1.10.0
ARG TAMARIN_SHA256=538fe055b65f419aac4710015948f0e6a2253d2f61958c136e2d2bd67981028c
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates curl maude \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/tamarin.tar.gz \
      "https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz" \
 && echo "${TAMARIN_SHA256}  /tmp/tamarin.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/tamarin.tar.gz -C /usr/local/bin tamarin-prover \
 && rm /tmp/tamarin.tar.gz \
 && tamarin-prover --version | head -3
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
WORKDIR /models
