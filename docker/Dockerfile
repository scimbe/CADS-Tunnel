# syntax=docker/dockerfile:1
# CADS Tunnel testbed image (M5.4).
#
# Multi-stage: build all node binaries in release, then ship them in a slim
# runtime. docker compose runs this one image with per-node commands
# (ct-edge / ct-client / ct-control-plane). Build context is the repo root:
#   docker build -f docker/Dockerfile -t ct-testbed .
#
# Build caching (#47): the release compile of the whole workspace + its dep tree
# (rustls, quinn, jsonwebtoken, rsa, …) is cached across rebuilds via BuildKit
# cache mounts for the cargo registry and target/ — ~16x faster on the common
# "small change, rebuild to test" case (a one-line change rebuilds in ~20s instead
# of 5-20 min). REQUIRES BuildKit/buildx: `DOCKER_BUILDKIT=1 docker build …`, or a
# docker with the buildx plugin. The LEGACY builder silently IGNORES
# `--mount=type=cache` (you'll see a "legacy builder is deprecated" warning and get
# no caching), so install the `docker-buildx` plugin if rebuilds stay cold. Cache
# mounts are not part of the built image layer, so the binaries are copied out to
# /build/bin for the runtime stage to COPY --from.
#
# The native ct-agent binary itself was extracted to its own repo (scimbe/ct-agent) and is
# NOT built in the workspace stage below -- no self-host compose service ever ran it
# ("customers run their own agents, outbound-only"). Only the testbed target (`runtime`)
# carries it, built in its own `agent-builder` stage from the pinned release (#929). What stayed behind in crates/agent-tools (metrics_probe, udp_echo)
# is still built as part of this workspace, same as before. ct-crew-bridge/
# ct-cookbook-bridge were removed in #232: both demos migrated to their own thin
# Node.js bridges weeks before this image's side of the cleanup landed.
#
# ct-agent-WASM is a narrow exception to the above (see the `wasm-builder` stage below): the
# BROWSER build of scimbe/ct-agent's shared crypto core, embedded into ct-control-plane so the
# portal's self-service channel-claim page can generate a real holder/Noise identity and sign
# its join attestation entirely client-side -- no ct-agent CLI install needed for that one
# step. This does not change the "customers run their own agent" model above; it only moves
# ONE onboarding step (identity generation + attestation signing) into the browser.
#
# #165: the builder is pinned to `-bookworm` explicitly, matching the runtime's
# `debian:bookworm-slim` glibc (2.36). The unsuffixed `rust:1-slim` tag floats to
# whatever Debian release upstream currently ships — it moved to trixie (glibc 2.41)
# partway through this project, silently producing runtime-broken binaries (a fresh
# `GLIBC_2.39' not found crash) for every build until this pin. If the runtime stage
# below is ever bumped to a newer Debian release, bump this tag's `-bookworm` suffix
# to match in the same change — the two stages' glibc must never drift apart again.

# ct-agent-wasm build stage: the compiled `ct-agent-wasm` bundle (in-browser Agent-Fabric
# channel identity generation + attestation signing) the portal's self-service channel-claim
# page (`GET /portal/channels/:channel/claim`, `claim_html` in
# crates/control-plane/src/portal_api.rs) loads client-side and the control plane serves back
# out at `GET /portal/static/ct_agent_wasm{.js,_bg.wasm}` -- built from a pinned
# scimbe/ct-agent commit's own wasm/ workspace member via `wasm-bindgen --target web`. Same
# recipe as scripts/build-ct-agent-wasm.sh (used for a manual/local rebuild outside Docker);
# duplicated here rather than shelled out to, since a nested `docker run` doesn't work inside
# a Docker build -- this way a plain `docker build` produces a fully self-contained image with
# no separate pre-build step required. A SEPARATE stage (not folded into `builder` below) so
# BuildKit can build it in parallel and cache it independently of the much-larger native
# workspace compile. The version comes from CT_AGENT_RELEASE; nothing to bump here.
FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS wasm-builder
# Default comes from the repo-root CT_AGENT_RELEASE file; --build-arg CT_AGENT_REF=... overrides.
ARG CT_AGENT_REF=
# #965: local-experiment-only opt-out for the pin check below, for a CT_AGENT_REF/
# lockfile combination this build genuinely has no recorded commit for (e.g. a ref
# never vendored into this workspace's Cargo.lock at all). Never set this for an
# image that ships.
ARG ALLOW_UNVERIFIED_CT_AGENT_WASM=
COPY CT_AGENT_RELEASE /pin/CT_AGENT_RELEASE
RUN apt-get update -qq && apt-get install -y -qq git && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install wasm-bindgen-cli --version 0.2.126 --locked
# 2026-09-02: -c http.version=HTTP/1.1 works around a real, reproduced failure --
# older git (Debian bookworm's 2.39.5) against github.com's current HTTP/2 responses
# fails "could not read Username for 'https://github.com': No such device or address" /
# "fatal: expected flush after ref listing" on a bare `git clone`, even though the URL
# and tag are fine (confirmed: a newer git, e.g. Alpine's 2.54.0, clones the identical
# URL successfully). Forcing HTTP/1.1 avoids the mishandled response entirely.
RUN ref="${CT_AGENT_REF:-$(tr -d '[:space:]' < /pin/CT_AGENT_RELEASE)}" \
    && git -c http.version=HTTP/1.1 clone https://github.com/scimbe/ct-agent /agent-src \
    && git -C /agent-src checkout "$ref"
WORKDIR /agent-src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/agent-src/target \
    cargo build -p ct-agent-wasm --release --target wasm32-unknown-unknown --locked \
    && mkdir -p /out \
    && wasm-bindgen --target web --out-dir /out target/wasm32-unknown-unknown/release/ct_agent_wasm.wasm
# A git tag can be moved; Cargo.lock records the commit the tag pointed to when the
# workspace was locked. Refuse to ship the browser bundle from any other commit.
# (Copied after the build so a lockfile change doesn't invalidate the wasm build cache.)
COPY Cargo.lock /pin/Cargo.lock
RUN ref="${CT_AGENT_REF:-$(tr -d '[:space:]' < /pin/CT_AGENT_RELEASE)}" \
    && locked="$(grep -o "ct-agent?tag=${ref}#[0-9a-f]*" /pin/Cargo.lock | head -n1 | cut -d'#' -f2)" \
    && actual="$(git -C /agent-src rev-parse HEAD)" \
    && if [ -z "$locked" ]; then \
         if [ -n "$ALLOW_UNVERIFIED_CT_AGENT_WASM" ]; then \
           echo "ct-agent $ref: no matching commit found in Cargo.lock -- shipping $actual UNVERIFIED (ALLOW_UNVERIFIED_CT_AGENT_WASM set)" >&2; \
         else \
           echo "ct-agent $ref: no matching 'ct-agent?tag=$ref#<hash>' entry in Cargo.lock, so the commit this tag currently points to ($actual) cannot be verified against anything -- refusing to ship it unverified. Pass --build-arg ALLOW_UNVERIFIED_CT_AGENT_WASM=1 only for local experiments, never for an image that ships." >&2; exit 1; \
         fi; \
       elif [ "$actual" != "$locked" ]; then \
         echo "ct-agent $ref is $actual, Cargo.lock pins $locked -- tag moved?" >&2; exit 1; \
       fi

# ct-agent build stage (testbed only, #929): docker/docker-compose.yml runs a real `ct-agent`
# service next to edge and client, but the agent lives in scimbe/ct-agent and is not part of
# this workspace's bins -- so the testbed image had no such binary and every
# `docker compose -f docker/docker-compose.yml up` died on the agent's `exec ct-agent`. The
# binary is built from the pinned release (CT_AGENT_RELEASE, the one pin source) and copied
# into the `runtime` (testbed) target ONLY: the `production` image still ships no agent, and
# BuildKit does not build this stage for it.
FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS agent-builder
ARG CT_AGENT_REF=
COPY CT_AGENT_RELEASE /pin/CT_AGENT_RELEASE
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends git ca-certificates pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# -c http.version=HTTP/1.1: same bookworm-git/HTTP2 workaround as the wasm-builder stage above.
RUN ref="${CT_AGENT_REF:-$(tr -d '[:space:]' < /pin/CT_AGENT_RELEASE)}" \
    && git -c http.version=HTTP/1.1 clone https://github.com/scimbe/ct-agent /agent-src \
    && git -C /agent-src checkout "$ref"
WORKDIR /agent-src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/agent-src/target \
    cargo build --release --locked --bin ct-agent \
    && mkdir -p /out && cp target/release/ct-agent /out/ct-agent
# Same tag-moved check as the browser bundle: Cargo.lock records the commit the tag pointed to.
COPY Cargo.lock /pin/Cargo.lock
RUN ref="${CT_AGENT_REF:-$(tr -d '[:space:]' < /pin/CT_AGENT_RELEASE)}" \
    && locked="$(grep -o "ct-agent?tag=${ref}#[0-9a-f]*" /pin/Cargo.lock | head -n1 | cut -d'#' -f2)" \
    && actual="$(git -C /agent-src rev-parse HEAD)" \
    && if [ -z "$locked" ]; then \
         echo "ct-agent $ref: no matching 'ct-agent?tag=$ref#<hash>' entry in Cargo.lock -- refusing to ship an unverified agent ($actual)" >&2; exit 1; \
       elif [ "$actual" != "$locked" ]; then \
         echo "ct-agent $ref is $actual, Cargo.lock pins $locked -- tag moved?" >&2; exit 1; \
       fi

FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder
# CT_FEATURES: the cargo features of the workspace build. Empty (the default) is the build
# every image had before ct-wrap: no libcrux, the dependency graph of main, an edge that
# answers a join v2 with `len-oob`, a control plane without the routes and tables of the
# profile `legacy-forward`. `ct-wrap` is the build that serves the profile. Nothing else is
# accepted, because nothing else is tested: CI runs the whole suite in exactly these two
# configurations (.github/workflows/ci.yml, jobs `gate` and `gate-ct-wrap`), the image
# pipeline builds both (.github/workflows/images.yml, tag suffix `-ctwrap`), and
# scripts/ct-wrap-e2e/gates/image.sh runs the testbed against the binaries of the built
# images. Which of the two goes onto a host is a step of the rollout plan
# (docs/ct-wrap/operations.md, "Which build is rolled out").
ARG CT_FEATURES=
WORKDIR /build
COPY . .
COPY --from=wasm-builder /out/ct_agent_wasm.js crates/control-plane/wasm-pkg/ct_agent_wasm.js
COPY --from=wasm-builder /out/ct_agent_wasm_bg.wasm crates/control-plane/wasm-pkg/ct_agent_wasm_bg.wasm
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    case "$CT_FEATURES" in ""|ct-wrap) ;; *) echo "CT_FEATURES must be empty or ct-wrap, got: $CT_FEATURES" >&2; exit 1 ;; esac \
    && cargo build --release --workspace --bins --locked ${CT_FEATURES:+--features "$CT_FEATURES"} \
    && mkdir -p /build/bin \
    && printf '%s\n' "${CT_FEATURES:-none}" > /build/bin/ct-build-features \
    && cp target/release/ct-edge target/release/ct-client \
          target/release/ct-control-plane target/release/cp_selftest \
          target/release/metrics_probe target/release/udp_echo \
          target/release/quic_echo target/release/direct_bench \
          target/release/masque-proxy /build/bin/

# Shared non-root setup both runtime stages below apply identically -- kept as one
# place so the uid/gid convention (#305) can never drift between them.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-base
RUN groupadd -g 65532 ctuser && useradd -u 65532 -g 65532 -M -s /usr/sbin/nologin ctuser
COPY --from=builder /build/bin/ct-edge /usr/local/bin/ct-edge
COPY --from=builder /build/bin/ct-client /usr/local/bin/ct-client
COPY --from=builder /build/bin/ct-control-plane /usr/local/bin/ct-control-plane
COPY --from=builder /build/bin/cp_selftest /usr/local/bin/cp_selftest
COPY --from=builder /build/bin/metrics_probe /usr/local/bin/metrics_probe
COPY --from=builder /build/bin/udp_echo /usr/local/bin/udp_echo
COPY --from=builder /build/bin/quic_echo /usr/local/bin/quic_echo
COPY --from=builder /build/bin/direct_bench /usr/local/bin/direct_bench
COPY --from=builder /build/bin/masque-proxy /usr/local/bin/masque-proxy
# The cargo features these binaries were built with: `none` or `ct-wrap`. Read by the image
# gate and by whoever rolls out, so the build on a host is a fact and not a memory.
COPY --from=builder /build/bin/ct-build-features /usr/local/share/ct/build-features

# #315: the real production/self-host image -- ca-certificates + curl only, no
# iproute2/iptables. Not the default target (see `runtime` below, which stays the
# default so every existing testbed compose file keeps working unchanged) --
# `docker/deploy/compose.selfhost.yml` opts into this explicitly via `target:
# production`. #305's non-root posture applies equally here.
#
# #376: ct-edge/ct-control-plane run with NO signal handler at all (grep-confirmed
# -- no tokio::signal anywhere in either crate) and, until now, no init process
# either -- as PID 1, an unhandled SIGTERM is a no-op on Linux, so every real
# k8s rollout/compose restart/node-drain ran the process undisturbed until the
# grace period expired and SIGKILL hard-killed it: in-flight tunnels and any
# unflushed writes ended abruptly, and a generous grace period bought nothing
# without something to actually forward/act on the signal. `tini` as a real
# init (PID 1 itself) fixes the *delivery* half: SIGTERM now reaches the real
# process promptly instead of being silently dropped, and `tini` also reaps
# zombies correctly (irrelevant today with one process per container, but the
# textbook reason an init belongs at PID 1 regardless). `STOPSIGNAL SIGTERM`
# is Docker's own default already -- set explicitly so it's not accidental.
# The other real half -- an actual `tokio::signal` handler with a bounded,
# correct graceful-drain path in ct-edge/ct-control-plane's own application
# logic -- is real, separate, larger work on a live production service's
# shutdown behavior, deliberately not attempted in this same change (#376
# tracks it as a distinct, explicitly-scoped follow-up).
FROM runtime-base AS production
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini bash openssl \
    && rm -rf /var/lib/apt/lists/*
# ADR-0025 Decision 4 (multi-domain onboarding, `crates/control-plane/src/
# cert_issuer.rs`): `POST /admin-ui/domains/:zone/hostnames` shells out to this
# SAME script (bash + openssl are installed above for exactly this -- acme.sh's
# own installer/issuance both need them). `bash`, not just `sh`, because
# `lib-acme.sh` uses bash-array syntax (`local server_flag=(...)`) internally.
COPY scripts/lib-acme.sh /app/scripts/lib-acme.sh
# #933: acme.sh is baked in at BUILD time from the release pinned (version + sha256) in
# scripts/acme-sh.pin; the build fails on a checksum mismatch. At runtime lib-acme.sh
# installs from /opt/acme-sh and never downloads anything while the deSEC token exists.
COPY scripts/acme-sh.pin scripts/install-acme-sh.sh /app/scripts/
RUN /app/scripts/install-acme-sh.sh /opt/acme-sh
# `CT_CP_ACME_HOME` (default `/data/acme`, `service.rs`) must be writable by
# this image's non-root uid 65532 for acme.sh to install itself + keep its
# account state there -- `/data` is already the control-plane's own named
# volume (see compose.selfhost.yml's `cpdata:/data`), so this directory
# persists across restarts the same way the rest of its durable state does.
#
# The volume ROOTS (`/data` for cpdata, `/shared` for the edge CA and its sqlite files)
# must belong to 65532 as well: Docker copies the image directory's owner into a NEW
# named volume, and an unowned root-created `/data` made the control plane fail with
# "unable to open database file" on every fresh volume (new host, disaster recovery).
RUN mkdir -p /data/acme /shared && chown 65532:65532 /data /data/acme /shared
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["ct-edge"]

# The default target (must stay LAST in this file -- `docker build`/`docker compose
# build` with no `--target`/`target:` picks whichever stage is textually last).
# Every existing testbed/netem compose file (docker-compose.baseline.yml,
# docker-compose.tcp.yml, docker-compose.yml) builds without specifying a target and
# genuinely needs `tc`/`iptables` for network-emulation tests -- this stage is
# unchanged from before #315 so none of them need to change.
FROM runtime-base AS runtime
# iproute2 for tc/netem inside the node containers; ca-certificates is harmless.
# tini (#376, see the `production` target above for the full reasoning) -- every
# real testbed/netem compose service using this target already overrides
# `entrypoint:` with `netem-entrypoint.sh`, so this only matters if the image is
# ever run directly without that override; kept consistent with `production`
# regardless, matching this Dockerfile's own "shared setup stays one place"
# convention (see `runtime-base`'s own comment).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/*
# #929: the testbed's `agent` service (docker-compose.yml) runs this binary.
COPY --from=agent-builder /out/ct-agent /usr/local/bin/ct-agent
COPY docker/netem-entrypoint.sh /usr/local/bin/netem-entrypoint.sh
RUN chmod +x /usr/local/bin/netem-entrypoint.sh
# #305: run as non-root by default -- matches the k8s base's runAsNonRoot/
# runAsUser 65532 posture (docker/deploy/k8s/*.yaml), which this compose-based
# self-host image previously fell short of despite sharing the same binaries.
# An RCE in ct-edge/ct-control-plane (e.g. via an unauthenticated endpoint, #87)
# no longer lands as root in the container. uid/gid 65532 is the same
# "nobody"-style convention distroless/k8s use; no /etc/passwd entry is needed
# since nothing here does username lookups.
#
# Testbed-only tooling (iproute2/iptables, installed above for tc/netem in
# hermetic multi-node network-emulation tests, #315) still needs root/
# NET_ADMIN to actually configure netfilter -- netem-entrypoint.sh already
# tolerates that gracefully (`tc ... || echo "... failed (need NET_ADMIN)"`)
# for the (test-only) compose overlays that invoke it; production self-host
# never does (it now uses the `production` target above, which never ships these
# binaries at all -- #315). A test topology that genuinely needs netem to apply
# (not just degrade gracefully) can override with `user: root` /
# `cap_add: [NET_ADMIN]` on that specific service -- this default only changes the
# default, not what's possible to opt back into for testing.
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["ct-edge"]
