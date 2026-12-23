# ADR-0029: Signed topology on Grant v1 and `mesh-pq`

trace: topology editor plan 2026-12-23 (AP-09, AP-10, decisions E1 to E7 of the CTO)

## Status

Accepted by the CTO on 2026-12-23 (decision E1, E2, E3 as recommended in the
plan). This ADR sits in the immutable zone; the pull request that carries it
needs the CTO's review. It decides the shape of the core. Nothing in it says
that the code exists: every statement of the form "the provider cannot ..." is
a **target**, and `docs/security/topology-claims.md` says from which work
package on each sentence may be used.

## Context

A topology today is a drawing. Keys, membership and grants are manual work
beside it. The plan makes it an **owner-signed target state** that agents
establish, check and report themselves: the owner signs, agents enforce, the
provider stores. Three questions had to be answered by measurement before the
plan could rest on `mesh-pq` (profile `pq-required`, suite `ct-e2e/1`): does it
carry every kind of connection on every path through an edge without the
cargo feature `ct-wrap`, what do its session limits do to a long TCP
connection, and what does a process per channel cost.

**Evidence.** AP-09, rig `scripts/topology-lab/measure/` (CADS-Tunnel
`b35328db`), edge `7e802f72` built once without and once with `ct-wrap`,
ct-agent `b7be6ee`. Everything ran on one build host in isolated container
networks with no network latency, one run per cell. Raw data is kept outside
the repository. Grant checking was on in every cell.

| Measured | Result |
|---|---|
| pipe, MCP, forward × direct, QUIC relay, `:443` × edge without / with `ct-wrap` | 18 of 18 positive cells pass, each with a classical control of the same kind, path and edge (18 of 18) |
| negative cells (swapped ML-KEM key of the peer, classical initiator against `pq-required`, wrong pin, grant with wrong operator key) | 8 of 8 refused, each for the expected reason |
| limit 1 GiB | counted over **both directions**: an echo stream ends at about 0.5 GiB each way; the session is re-established in 0.6 to 2.0 s, the stream continues without a differing byte (24 of 24 cells) |
| limit 3600 s | session ended at 3604 s, new session after 4.7 s |
| exit code at the limit | 1, not 75 (`REKEY_EXIT`), on the brokered branch used with an edge |
| process size | about 3 to 4 MiB PSS and 17 MiB peak resident per channel process; `pq-required` 0.2 to 0.7 MiB more than classical; edge about +0.26 MiB per channel at 50 channels |
| quota | 50 channels of a member with a classical and a `pq-required` channel each hit the 100 channels per account limit (HTTP 403) |
| ct-agent#502 part B (slow recovery of forwards) | not reproduced in six cells (outage of 12, 45, 100 s; no grant timeout); not "fixed" |

**Not measured:** a greedy member in a star, MCP at 1 GiB, edge memory with the
feature, more than 50 processes, a real UDP block, wrap tickets (the agent does
not speak them), anything over a real network, repeatability beyond one run
per cell.

## Decision

**D1. The core is Grant v1 for admission, `mesh-pq` in mode `pq-required` for
the payload, and an owner-signed state that supplies the peer keys.** The
abort rule of AP-09 did not trigger: `mesh-pq` carries all three kinds on all
three paths (18 of 18, controls 18 of 18). `ct-wrap` channels do not become
the base; they stay a separate service. *Limit of the evidence:* the edge
feature is compiled in but the agent cannot address it, so the measured
statement is "an edge with the feature carries classical and `mesh-pq`
channels alike", not "channels with wrap tickets".

**D2. Edge without `ct-wrap`; control plane with it.** The edge needs no
feature for these channels (same result both ways). The control plane needs it
because it verifies hybrid signatures (`ctwrap/hybrid_sig.rs`). Delivery order:
edge, control plane with `ct-wrap`, agent, then surface.

**D3. In-session rekeying (AP-17) is a precondition of increment 1.** A
`mesh-pq` session ends at 1 GiB counted over both directions or after one
hour, and a long TCP connection inside it is cut (a new one is possible after
0.6 to 4.7 s). The process also ends with exit code 1, so a supervisor that
waits for 75 does not recognise the end. Until AP-17 is delivered no text may
promise a connection that survives; the supervisor treats exit 1 on the
brokered branch as "limit reached" as well (open item for AP-16).

**D4. In new topologies `mesh-pq` is bound to the channel id.** The agent
binds channel sessions to 32 zero bytes (`native/src/mesh_pq.rs:205`); two
channels between the same two agents are then not told apart by the handshake
and only the grant check separates them. This is a reading of the code, not a
measurement. Both ends switch together; existing channels stay unchanged.

**D5. One child process per channel, with a counter of its own.** 17 MiB peak
per process and 50 processes per side worked, the edge grew by 0.26 MiB per
channel. The numbers hold for pipe over relay with 16 KiB/s per channel; they
do not hold for MCP, forward or more than 50. Channels of new topologies count
against a limit of their own and not against the 100 per account (measured
403 at 50 members with two channels each).

**D6. Two shapes: pair and star.** A star has exactly one accepting member and
N building members; guests live in pairs only, because the pairer takes the
oldest waiting member and a guest could starve others. The starving case was
**not measured** (the rig knows pairs only); the 32 builders per star is a
starting value until AP-30.

**D7. Admission has one source: membership.** For new topologies the
operator key of the topology stays empty. A removed member stays removed, also
where an old topology still draws the edge (CADS-Tunnel `67e032e4`). Pairing
respects the direction of a member's grant (`crates/edge/src/channel_broker.rs`, unified
pairer `7e802f72`, `4c7b2409`), and QUIC and `:443` members find each other (`043f7c08`). Both facts are what
D1 rests on.

**D8. Agents of the 0.8.x line do not join new topologies (E2).** Measured:
a classical initiator against a `pq-required` receiver is refused (`noise:
input error`); a mixed mode would double the test set and weaken every
connection to such a place.

**D9. The freshness proof defaults to 24 hours, settable per topology (E3),
and the grant recheck grace equals it.** This is a policy choice, not a
measurement. What AP-09 supports is only this: with the control plane and edge
down for 12, 45 and 100 s, existing sessions were not rejected by the grant
check, and the agent noticed a dead peer after about 30 s. Claims about how
fast a removal acts are therefore **not** carried by the measurement (see the
claims list).

**D10. The list of allowed statements is closed.** Interface, help and
marketing may contain a sentence about the provider's view only if it is in
`docs/security/topology-claims.md`. A measurement supports a sentence only for
the kind, path, edge, size and run count in which it was taken.

## Consequences

- AP-11 and AP-12 (model, validation, diff, translator, sealing) can start;
  AP-17 is on the critical path of increment 1.
- Increment 1 cannot promise long-lived forwards, speed, latency or removal
  "in seconds" before AP-17, AP-16 and a measurement on a real network.
- Rig and numbers must be repeated after AP-17 (the limits section is then
  obsolete) and for a star before D6 is called verified.
- The control plane image of a topology provider must be built with `ct-wrap`
  (images with the feature are already built).
