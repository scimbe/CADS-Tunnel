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
| [ADR-0027](../adr/0027-hybrid-e2e-handshake.md) | the handshake |
| [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md) | what is promised, against whom, and what is not |
| [Threat model](../security/threat-model.md#ct-wrap-legacy-forward-profile) | the non-commitments N1 to N17 |
| [Commercial licence, draft](../licensing/ct-wrap-commercial-DRAFT.md) | service providers; **draft, not in force** |

## What you get, in one paragraph

Someone who records the ciphertext between `wrap` and `expose` today, on the
line, at the edge or at the relay, cannot decrypt it later with a quantum
computer as long as X25519 or ML-KEM-768 holds. A classical handshake is
refused, not downgraded. Against an operator who actively interferes this holds
only if the invite code reached the user outside the portal and outside e-mail.
Everything else is in ADR-0028; read N7 and N8 before exposing a service.

## State of the delivery

| part | where | state on 2026-12-05 |
|---|---|---|
| handshake, hybrid signatures, channel id, grant v2, invitation and redemption, formal models | `crates/common/src/ctwrap/`, `formal/ct-wrap/` | built and tested on branch `ct-wrap/kern`, draft pull request #1168, behind the cargo feature `ct-wrap` |
| `expose`, `wrap`, service installation, `status`, `doctor`, SOCKS5, hostname redirection, UDP forward | `ct-agent` | work stream agent, not in a release |
| storing and handing out open redemptions; edge sweep without front door | control plane, edge | work stream edge-cp |
| `expose --web`, wasm SDK, browser shell | `ct-agent` `wasm/` | work stream web |
| mesh plane and `ct-client` tunnels with the hybrid suite | | work stream mesh |

The quickstarts and the operations guide describe the command interface fixed in
the build order. They were written before those commands existed in a build and
have **not** been replayed on a fresh machine. Before this directory is merged,
every command block must be replayed on Linux, macOS and Windows (gate G13) and
corrected against `ct-agent expose --help` and `ct-agent wrap --help`.

No productive service runs ct-wrap. Productive agents stay on v0.8.1 until the
CTO rolls out.
