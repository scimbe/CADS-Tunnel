# ADR-0030: The key origin of a ct-wrap web application host

trace: ct-agent `docs/wrap-key-origin.md` (separate key origin), ADR-0028 N14

## Status

Proposed. Immutable zone for the amendment of N14 in
[ADR-0028](0028-ct-wrap-pq-commitment.md) and `docs/security/threat-model.md`
(both copies changed identically; `docs-check.py` compares them).

## Context

A ct-wrap web application host `A` (`<label>.<zone>`) is served by the provider
agent together with a second hostname, its **key origin** `K`
(`<label>-keys.<zone>`): `K` holds the keys and the engine, and a page of `A`
frames it. The derivation is shared code (`ct_common::keyhost`, test vectors in
`crates/common/testdata/keyhost-vectors.tsv`, identical to the agent's
`keyhost.rs`). Two names mean two things the control plane must keep one:
ownership of the pair, and its lifecycle.

## Decision

1. **One row, one token.** `K` is the nullable column `key_host` of the
   `subject_tunnels` row of `A`. Owner, routing token, lifetime, revoke,
   delete, rename and transfer therefore apply to both names with no extra
   code. It is not a second row (two tokens, two owners) and not a `wrap_*`
   table (the `ct-wrap` feature promises none).
2. **Claim in one step.** A tunnel created with `wrap_web` (admin provision,
   portal form, `/me/signup`) takes `K` in the same insert. Publishing is
   `K` first (DNS, then authorize-host at the edge), then `A`. If any part
   fails, `revoke_tunnel_everywhere` removes the row, both DNS records and
   the edge registration (revoke is by token and ends every name of it); the
   caller gets 502 "nothing was kept".
3. **The pair rule, both ways.** No account may claim `x-keys` while another
   holds `x`, nor `x` while another holds `x-keys`, on every path that creates
   a hostname (ordinary, custom name, share link route, admin provision,
   managed-domain hostnames, registry authorize-host). The same account may
   hold an ordinary pair. The check and the insert run under the single
   writer lock; SQLite triggers and a unique partial index repeat the rule
   for anything that bypasses the Rust path (`ADR-0030: hostname and key host
   collide`).
4. **Refused for web application hosts:** a label ending in `-keys`, a label
   over 58 characters, a single-label name (409, with the reason).
5. **Existing hosts.** `POST /admin/tunnels/:id/key-host` (operator) and
   `POST /portal/tunnels/:id/key-host` (owner) add `K` to a tunnel. Idempotent;
   a repeat re-publishes (repair). If publishing fails, the column is cleared
   again and nothing the call created stays.
6. **Existing tunnels named `…-keys`** keep working unchanged: their row is not
   touched. Their partner name is reserved for their owner, and a boot NOTICE
   lists them.
7. **Login gate.** `K` is never gated: the gate decides per exact hostname and
   `K` has no row of its own. This is intended: `K` serves only the signed
   bundle and the tunnel socket, every operation needs a member's grant, and a
   login redirect inside the frame would break the application. A gate session
   or share link is bound to `A` and does not pass for `K`. N14 says so.
8. **Certificates.** Gelb: the edge terminates with the shared wildcard
   certificate, which covers both. Grün (per-host ACME, passthrough): one
   certificate slot per tunnel, asked under either name; the agent must request
   one certificate naming both `A` and `K`. The tier push, the admission poll
   and the completion cover both names.
9. **Edge restart.** The registry holds one hostname per token, so `K` is not
   recorded there; rehydrate replays `(token, K)` from the tunnel row.

10. **Routing at the edge.** The agent binds only the application host, and the edge routes a
    browser by the hostnames agents bind, so authorizing `K` for the token is not enough: the
    lab showed the key origin's connection closed. `route_host` therefore serves a key origin
    (looked up directly from its application host, `ct_common::keyhost::app_host`) with the agent
    that has bound that application host, if `K` is authorized for the same token. No other
    unbound name follows, and revoke clears both. The alternative is an agent that binds `K`
    itself; this ADR does not need it. The capability and direct paths are keyed by token and
    never see hostnames; a second edge cannot look `K` up in the registry and refuses it as an
    ordinary route miss.
11. **Disable and enable.** Disabling either name revokes the token at the edge, which ends both.
    Enabling re-authorizes both names (a plain tunnel keeps today's behaviour). The edge has no
    un-revoke: the agent is refused until the edge restarts, as it was for the application host
    alone.

## Consequences

- Multi-edge: `mesh_ownership` knows `A` only; a second edge learns `K` from
  rehydrate, not from lookup by host.
- Tunnel deletion releases `K` with the row; account deletion does the same
  through revoke.
- Renaming a tunnel is a display name and does not move `K`.
