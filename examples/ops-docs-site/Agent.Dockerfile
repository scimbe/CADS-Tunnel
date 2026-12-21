# ops-agent's ct-agent binary, built from the standalone scimbe/ct-agent repo --
# same pattern as examples/help-site/Agent.Dockerfile (clone/build the real
# customer-facing artifact, not workspace source).

FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# Must match the repo-root CT_AGENT_RELEASE file (#502/#512) -- a repo-wide test
# (every_ct_agent_pin_matches_the_release) scans every Agent.Dockerfile, not just
# help-site's, and fails the gate if any of them disagree. Bump this file only
# together with CT_AGENT_RELEASE and every other pin, never on its own.
ARG CT_AGENT_REF=v0.8.0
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
    && cp target/release/ct-agent /tmp/ct-agent

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /tmp/ct-agent /usr/local/bin/ct-agent
CMD ["ct-agent"]
