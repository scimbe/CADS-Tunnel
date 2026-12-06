# ct-wrap

ct-wrap carries an unchanged legacy application through an end-to-end channel
whose handshake is hybrid: X25519 and ML-KEM-768 together (suite `ct-e2e/1`).
The provider runs `ct-agent expose` next to the service, each user runs
`ct-agent wrap` with an invite code. Neither the application nor the server is
rebuilt or reconfigured; their own protocol travels as payload.

| page | for whom |
|---|---|
| [Quickstart for providers](quickstart-provider.md) | whoever runs the legacy service (`expose`) |
| [Quickstart for users](quickstart-user.md) | whoever uses the legacy application (`wrap`) |
| [Operations guide](operations.md) | revocation, rotation, teardown, monitoring |
| [Demo script](demo-drehbuch.md) (German) | scenes, commands, expected output and narration of the demo video; recorded with [`scripts/ct-wrap-e2e/demo-aufnahme.sh`](../../scripts/ct-wrap-e2e/demo-aufnahme.sh) |
| [ADR-0027](../adr/0027-hybrid-e2e-handshake.md) | the handshake |
| [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md) | what is promised, against whom, and what is not |
| [Threat model](../security/threat-model.md#ct-wrap-legacy-forward-profile) | the non-commitments N1 to N17 |
| [Commercial licence](../../LICENSE-COMMERCIAL.md) | who needs one; [working paper on standard terms](../licensing/ct-wrap-commercial-terms.md) (not a licence) |

## What you get, in one paragraph

Someone who records the ciphertext between `wrap` and `expose` today, on the
line, at the edge or at the relay, cannot decrypt it later with a quantum
computer as long as X25519 or ML-KEM-768 holds. A classical handshake is
refused, not downgraded. Against an operator who actively interferes this holds
only if the invite code reached the user outside the portal and outside e-mail.
Everything else is in ADR-0028; read N7 and N8 before exposing a service.

## State of the delivery

| part | where | state on 2026-12-06 |
|---|---|---|
| handshake, hybrid signatures, channel id, grant v2, invitation and redemption, revocation list, formal models | `crates/common/src/ctwrap/`, `formal/ct-wrap/` | built and tested on branch `ct-wrap/integration`, behind the cargo feature `ct-wrap` |
| `expose`, `wrap`, `status`, `doctor`, SOCKS5, hostname redirection, UDP forward, `wrap install` (systemd user unit) | `ct-agent`, branch `ct-wrap/integration` | built and tested on Linux; in the candidate `v0.9.0-ctwrap.rc.3` (a pre-release, not for production, never the latest release) for Linux x86_64/aarch64, macOS x86_64/aarch64 and Windows x86_64 |
| channel store of the control plane (manifest, invitations, redemptions, grants, revocation list), admission of grant v2 at the edge, sessions through the edge's channel relay | control plane, edge | built behind the feature `ct-wrap`; host test with release binaries (gate G18), two nodes (gate G9); rolled out nowhere |
| the two builds of edge and control plane: without the feature (what `docker/Dockerfile` builds by default) and with `ct-wrap` | `docker/Dockerfile` (`CT_FEATURES`), `.github/workflows/images.yml`, `scripts/ct-wrap-e2e/feature-matrix.py`, `scripts/ct-wrap-e2e/gates/image.sh` | the test suite runs in both configurations; both images were built on a test node and their binaries run as the testbed (image gate: classical tunnel, classical channel on grant v1 with the released agent 0.8.1 as one member; without the feature a join v2 is refused and no profile route exists, with it one command per side and gate G18); the pipeline has not built or pushed either image from this branch; rollout order in the [operations guide](operations.md#which-build-is-rolled-out) |
| browser path: wasm SDK, browser shell, and `ct-agent expose --web` as the provider side (delivers the shell, terminates the session in the agent) | `ct-agent` `wasm/`, `native/src/wrap/web.rs` | built and tested on Linux with Chromium against the reference provider and against `ct-agent expose --web` (gate G17); not in a release |
| profile `mesh-pq`: mesh channel sessions and `ct-client` tunnels under `ct-e2e/1`, chosen per mesh or channel (`CT_MESH_E2E`, `CT_TUNNEL_E2E`, `CT_CLIENT_E2E`); off without pinned hybrid keys, `pq-required` with them, `pq-accept`/`pq-prefer` only with an end date | `crates/common/src/ctwrap/mesh.rs`, `crates/client`, `ct-agent` `native/src/mesh_pq.rs` | built and tested (gate G21: golden test of the classic plane, tunnels with the real binaries through an edge); a mesh or tunnel that is not switched stays classical; rolled out nowhere |

The quickstarts were corrected against `ct-agent expose --help` and
`ct-agent wrap --help` of that branch and replayed on Linux by the gates G13
(one command per side) and G18 (through a control plane and an edge relay).
The install command of the quickstarts names the candidate `v0.9.0-ctwrap.rc.3`; it was
replayed in fresh userlands on Linux and, with one command per side, on fresh
runners for Linux x86_64 and aarch64, macOS (Apple silicon, and Intel under
Rosetta) and Windows x86_64 (gate G13, the install jobs of the release
workflow). The release manifest is signed with Ed25519 and ML-DSA-65; the
installed agent verifies both before `ct-agent update` swaps the binary and
keeps the replaced one for `ct-agent update --rollback`. Without `--version`
every installer still installs v0.8.1.
Open before a release: a service installer for `expose`, a run on a Kubernetes
node, and a VM of its own for Linux (measured in containers and on runners).

No productive service runs ct-wrap. Productive agents stay on v0.8.1 until the
CTO rolls out.
