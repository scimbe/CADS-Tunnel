# ADR-0031: Automatic superpeer election in a running member

trace: #121 Phase C (`ct_common::channel::elect_superpeers`), ct-agent #276 (super-peer relay)

## Status

Accepted (operator, 2026-12-29). Opt-in on both sides; default off.

## Context

`elect_superpeers` (#121 Phase C) is the election policy: a member is eligible when it
is `Public` and not vetoed by the operator, and the winners go by ascending holder key,
so every member that sees the same view computes the same result without a coordinator.
The relay a winner would run exists too (ct-agent `super_peer.rs`, a byte-transparent
UDP forwarder towards the edge that sees only ciphertext). But no program called the
election, so operators had to write the glue themselves. Three things were missing:

1. a membership view with each member's reachability and relay address;
2. a member that acts on the result, by offering a relay or routing through one;
3. failover when the elected superpeer goes away.

## Decision

1. **Signed reports, not a central decision.** A member that offers a relay signs a
   `SuperpeerReport` with its holder key: channel, holder, class, relay address and
   timestamp (`ct_common::superpeer`, domain `ct-superpeer-report:v1`). It renews the
   report every 15 s, and a report counts for 45 s.
2. **The control plane is a board.** It provides two endpoints:
   - `POST /channel/superpeer/report` stores the newest report of each member. Only a
     current member can store one, and the signature must check.
   - `POST /channel/superpeer/view` (holder-signed, `ct-superpeer-view:v1`) hands the
     current reports to members of the same channel only. A removed member's report goes
     away with its membership.

   The board is soft state in memory, bounded to 256 reports per channel and 4096
   channels. The control plane cannot forge or change a report, so it cannot route
   anyone through an address no member offered.
3. **Every member elects for itself.** `elect_from_reports` checks every signature and
   the timestamps again. It takes the newest report per holder. It keeps only `Public`
   reports whose relay address is global unicast, then runs `elect_superpeers`. The veto
   is the operator's (`CT_CHANNEL_SUPERPEER_VETO`) plus the member itself plus the
   superpeers that recently failed for this member.
4. **Routing only after a probe.** A user of superpeers (`CT_CHANNEL_SUPERPEER_USE=1`)
   routes its QUIC dials to its own edge address through the first winner that answers a
   probe. The relay answers the probe itself and never forwards it. The probe starts with
   a zero byte, which is no QUIC packet (QUIC v1 always sets the fixed bit), and the
   answer is as long as the probe. A host that merely appears as an address in a report
   therefore receives at most one probe; it receives no member traffic.
5. **Failover in seconds, fail static.** The superpeer in use is probed every second. Two
   misses in a row exclude it for this member for 10 min, and the next winner, or the
   edge itself, takes over at once. No superpeer means the old path. A session already
   running through a failed superpeer ends through its dead-peer check (5 s) and
   reconnects over the new route.
6. **Scope.** Only the QUIC broker/relay dial is routed, and only when `CT_CHANNEL_BROKER`
   equals `CT_CHANNEL_RELAY`, because a superpeer relays to one edge address. The `:443`
   TCP rungs always go straight to the edge, so a failing superpeer leaves the member the
   rest of its ladder. An offering member (`CT_CHANNEL_SUPERPEER_OFFER=<bind>[,<public
   ip:port>]`) runs its relay as long as it offers, so a takeover needs no start-up.

## Consequences

- The election that was previously only tested now runs in `ct-agent channel` processes.
  Operators no longer write the glue.
- **Trust.** A superpeer sees only ciphertext (QUIC/TLS to the pinned edge, Noise_IK
  inside), which is the trust position of the edge relay. It can drop or delay traffic.
  It can also observe that traffic flows, its size, and the members' addresses. That is
  why using superpeers is opt-in and every member can veto. A malicious member with a
  grant can offer itself and then drop traffic; the probe, the local veto and the `:443`
  rungs limit the damage to the seconds until failover. The operator veto excludes such a
  member for good.
- The class is self-reported: neither the control plane nor the edge attests it. A false
  `Public` gains the reporter nothing beyond what it could do by offering a relay at all.
- A public relay accepts datagrams from any source, but only towards its fixed edge, and
  with at most 256 client mappings. It is no open proxy and has no amplification.
- **Several control-plane replicas.** Each replica holds the reports sent to it, so
  members may elect from different views for up to one renewal. A member then uses
  another superpeer or none, never a forged one.
- **Load.** Each user asks for the view every 5 s, and each offerer reports every 15 s.
  This is meant for channels of tens of members, not thousands.
