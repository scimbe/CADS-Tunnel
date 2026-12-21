# tracker-agent's ct-agent binary, built from the standalone scimbe/ct-agent repo
# (extracted from this monorepo -- see docs/adr for the extraction rationale) rather
# than from workspace source. This is deliberately closer to how a real customer
# installs ct-agent: clone/build (or, once a tagged release exists, just download a
# prebuilt binary) from that repo directly, not from CADS-Tunnel's own build.

FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# Which ct-agent tag/branch/commit to build -- bump deliberately. The default MUST
# match the repo-root `CT_AGENT_RELEASE` file (#512, the one pin source; a portal
# test asserts this file agrees with it), so a release bump updates both together.
ARG CT_AGENT_REF=v0.7.40
# 2026-09-02: -c http.version=HTTP/1.1 works around a real, reproduced failure --
# older git (Debian bookworm's 2.39.5) against github.com's current HTTP/2 responses
# fails "could not read Username for 'https://github.com': No such device or address" /
# "fatal: expected flush after ref listing" on a bare `git clone`, even though the URL
# and tag are fine (confirmed: a newer git, e.g. Alpine's 2.54.0, clones the identical
# URL successfully). Forcing HTTP/1.1 avoids the mishandled response entirely.
RUN git -c http.version=HTTP/1.1 clone https://github.com/scimbe/ct-agent.git /build && cd /build && git checkout "${CT_AGENT_REF}"
WORKDIR /build
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked \
    && cp target/release/ct-agent /tmp/ct-agent \
    && cp target/release/ct-agent-supervisor /tmp/ct-agent-supervisor

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /tmp/ct-agent /usr/local/bin/ct-agent
# `cargo build` already produced this beside ct-agent; until now it was compiled on every
# image build and discarded (#331). Shipping it makes "run the agent under a supervisor that
# reports WHY it exited" a one-word change to the command below, instead of a rebuild.
# The default stays the bare agent: this adds a capability, it does not switch one on.
COPY --from=builder /tmp/ct-agent-supervisor /usr/local/bin/ct-agent-supervisor
CMD ["ct-agent"]
