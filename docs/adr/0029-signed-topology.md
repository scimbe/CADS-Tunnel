# ADR-0029: Signed topology on Grant v1 and `mesh-pq`

trace: topology editor plan 2026-12-23 (AP-09, AP-10, decisions E1 to E7 of the CTO)

## Status

Accepted by the CTO on 2026-12-23 (decision E1, E2, E3 as recommended in the
plan). This ADR sits in the immutable zone; the pull request that carries it
needs the CTO's review. It decides the shape of the core. Nothing in it says
that the code exists: every statement of the form "the provider cannot ..." is
a **target**, and `docs/security/topology-claims.md` says from which work
package on each sentence may be used.

Amended on 2026-12-23 after two independent attacks on the AP-11 code: D9 and
D11 to D19 were added and then tightened (head currency, recovery key, split
views, one checkpoint per epoch, clock); D1 to D8 and D10 stand. The format of the signed
objects was not frozen before this review and is now fixed by the golden files
of `crates/topology`.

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
and the grant recheck grace equals it.** The period is the signed field
`lease_secs` of each revision (1 second to 7 days, default 24 hours); a reader
takes the earliest of what the lease signer wrote, `issued_at + lease_secs` and
the end of the lease key's delegation, so a proof never outlives its key (D13). This is a policy choice, not a
measurement. What AP-09 supports is only this: with the control plane and edge
down for 12, 45 and 100 s, existing sessions were not rejected by the grant
check, and the agent noticed a dead peer after about 30 s. Claims about how
fast a removal acts are therefore **not** carried by the measurement (see the
claims list).

**D10. The list of allowed statements is closed.** Interface, help and
marketing may contain a sentence about the provider's view only if it is in
`docs/security/topology-claims.md`. A measurement supports a sentence only for
the kind, path, edge, size and run count in which it was taken.

**D11. The owner's checkpoint is the one way to replace a state.** The owner
signs `{topology, epoch, number, head, hash of places and revoked keys,
lease_secs, issued_at}`. A reader takes it if its epoch is higher than the
reader's (a reader that has seen nothing takes any) and then holds exactly what
it states, whatever it held before. It does three jobs with one object: it ends
a fork by a stolen issuer key (readers on either branch end on the owner's line,
the places and revocations the stolen branch added are gone); it is the start of
a reader that joins late or was away long, which then replays only later
revisions; and it is the only way to make room when the places a reader keeps
(D19) are full. Rotating an issuer key without a fork needs none: a revision
under a delegation of a higher epoch continues from the head as before.
**One checkpoint per epoch (rule).** The owner's side signs at most one
checkpoint for an epoch; the signer helper in the crate refuses a second and keeps
the highest epoch signed, which the caller stores before it publishes. A reader that
holds a checkpoint of an epoch and is shown another of the same epoch with different
content keeps what it has and reports a conflict; the pair is proof that the owner's
key signed twice. The only correction is a checkpoint of a higher epoch. A reader
that has seen nothing takes a checkpoint only if it is not older than a limit its
caller sets (default 30 days); a checkpoint also states until when its head counts
as current (`current_until`), as an issuer's delegation does for a revision.
*Limit:* "what the stolen key widened ends" holds for readers that receive the
checkpoint. A reader the provider keeps it from stays bounded only by the
delegation period and the freshness proof (D13); a late joiner that is handed an
old checkpoint starts from it. Neither is ended by the crate: a reader must not
act on a head without a valid proof (AP-13, AP-16, AP-17).

**D12. A reader starts only from the id it expects.** `ChainState::start`
takes the expected topology id and the genesis bytes and refuses a genesis that
does not hash to it. The id must come from a path the provider does not control
(the owner, an invitation). The fields of the state are private, so there is no
way to build one without it.

**D13. Delegations are checked as of the date of what they signed; a head is
current only while its issuer has a delegation in force and a proof says so.** A
revision is accepted if its delegation was valid at the revision's own
`issued_at`, and dates may not fall behind the revision before it (beyond 300 s of
clock difference), so a reader that replays history later accepts what was valid
when signed. That makes a back-dated revision of an expired key a valid *step*
and nothing more: a head counts as current only until the end of the delegation of
the key that signed it, whatever a freshness proof says, and a proof is needed on
top. The owner can renew the delegation of the same key and epoch (a proof may be
presented with the renewal), or the owner or a new issuer signs the next revision,
or the owner a checkpoint. Late joiners are not affected: history is still checked
as of its place. A reader's notion of time (`seen`) rises **only from signed times**:
the `issued_at` of accepted revisions, checkpoints and freshness proofs, each refused
when it lies beyond the reader's clock plus 300 s. It never rises from the local clock,
so a clock that jumps forward pins nothing, and a call whose clock is further behind
`seen` than 300 s is refused (a smaller difference is served at `seen`). An issuer
that signs into the future moves `seen` by at most those 300 s. What remains: a clock
held back inside the window of the last proof keeps that proof alive. A provider does
not control the machine's clock; whoever does can do this, and the claims say so.

**D14. Every signed object carries a version, the oldest reader that can read
it, and a bounded extension block.** An object whose `min_reader` is above the
reader's version is refused with "newer version needed" and never partly read;
what a newer writer marks as ignorable goes into the extension block, which is
kept as received so that signatures and hashes still check, and which must be
empty in an object of the current version. A writer raises `min_reader` for any content an
older reader must not ignore, and puts only ignorable content into the extension
block; the header type has no constructor that does otherwise. The genesis reserves
what the id cannot change later: a threshold (must be 1; another value is refused as
"newer version needed" because an owner who wants two signatures must not be
read as one) and a recovery key (refused like a threshold other than 1 until a version
defines it; the field is in the encoding so that the id of such a topology can
cover it).

**D15. The head of a revision is the hash of its body, without the signature.**
ML-DSA signatures are randomized; if the head covered them, two signatures over
one body would be two heads and a fork that is not one.

**D16. A repair revokes the key it replaces.** The owner's repair record moves
a place to a new holder key; the revision that carries it must list the old key
as revoked, and a revoked key is never admitted again, also not by a later
repair.

**D17. Readers compare positions; two signed revisions of one number are
equivocation or a race.** What two readers exchange is `{topology, epoch, number,
head}`. Same number and different heads means a split view: they exchange the signed
revisions. If both are signed by **one and the same** issuer key for the same epoch
and number, with different bodies, that is equivocation, and the pair is proof that
names the key. If two *different* delegated keys of one epoch signed them, two
keepers raced: a conflict for the owner to settle with a checkpoint of a higher
epoch, and no proof against either key. One keeper that signs different content
after a lost upload is equivocation by this definition, so **a keeper must store
what it signed before it uploads it** (requirement for AP-15). Revisions of
different epochs are the abandoned branch of an earlier key set, settled by the
owner's checkpoint. A position that is ahead is answered with the bundles after the
other's number: a head that is not on the chain fails `PrevMismatch`, which is the
fork. Binding the value into the session so that a provider cannot show each peer a
different chain without both noticing follows with AP-17.

**D18. Names and the provider list.** The opaque names of places and channels
come from one key per place and one per channel, derived from a naming secret
that only the owner side holds; a machine receives the keys of its own places
and channels in its sealed slice (AP-12), never the secret, so a compromised
machine together with the provider cannot test names of others. The list of
providers a machine may use lives in the sealed slices, not in the revision (the
provider has no use for it); the revision carries a commitment to it
(`providers_hash`, zeros while none is stated) so that it cannot be swapped.

**D19. Bounds.** A reader remembers at most 20 000 places; a revision carries at
most 20 000 admission lines and 10 000 revoked keys; a topology must compile to
at most 20 000 lines at its largest size, counted in validation without building
them; a star has at most 32 machines on the spoke side, a node of kind many
counting as its maximum. Places are never forgotten, so a full state is only
emptied by the owner's checkpoint. Whether a place name is *valid* is known only
to a reader that holds the topology in clear (`check_content`); the provider and
the bounded state cannot tell, and need not.

**D20. Sealed objects (`ct-seal/1`, AP-12).** A sealed object is one envelope: the
author encrypts the content once under a fresh content key, wraps that key once per
recipient (one entry each, 1 200 bytes), commits to the content key in the header and
signs the whole envelope with the hybrid signature of the signed objects. **No primitive
is new, the combination is:** the wrap is Noise `Npsk0` over X25519 with an ML-KEM-768
secret as the PSK, the PSK hashed with the header and the author. That follows the idea of
`psk0` in `ct-e2e/1` but is a different pattern and a different binding, so the review of
`ct-e2e/1` does not carry over; an independent review of `ct-seal/1` itself found no
forgery, swap, replay or operator read and asked for the fixes now in it. The body uses
the ChaCha20-Poly1305 of the same library with a fixed nonce, which is safe only because
the content key is fresh per object; no public function lets a caller choose it (the
test hook that does exists only in this crate's test build). This replaces the plan's
wish for a hybrid HPKE: no HPKE crate is in the repository and a new one needs a
decision; the suite byte lets the format move later. Header (with the commitment), author
and all entries are bound into the body; header and author into every wrap; a reader
states which topology, kind, object, epoch and serial it asked for and gets a refusal by
name if the envelope says another. The signature is checked before any key operation. X25519
keys of small order are refused (as recipient keys when sealing, as the sender's `e` when
opening). Padding to 16, 64, 256 or 1 024 KiB, canonical (zero padding, smallest bucket,
recipients ascending). A store that wants to order or index by the header uses the verified
header (one signature check); the unverified one is for hints.

*Key commitment.* The header holds `SHA-256(label ‖ content key ‖ the 89 header bytes
before it)`. Every recipient checks it after unwrapping and before the body. It gives:
all recipients that open an object read the same plaintext; an author who wrapped another
key for one of them is told apart, by its own error (`KeyCommitment`), from transit
damage and from a foreign signature; the Poly1305 partitioning construction (one
ciphertext that opens under two keys) does not reach a recipient. It does not give: an
honest author (the content may be wrong, an entry for somebody else may be garbage, a
recipient may be left out), nor knowledge to a recipient that the others can open.

*Not hidden:* the sizes (to the bucket), the number of recipients and their key
fingerprints, the author's fingerprint, topology id, kind, epoch, serial, and when
objects are stored and fetched. *Not provided:* **forward secrecy.** The wrap is to the
recipient's static keys because a stored object must open later for a recipient that was
offline when it was written; there is no round trip for an ephemeral key of the recipient. The
sender's ephemeral key does not help: whoever later holds the recipient's static X25519
secret and ML-KEM secret recomputes the wrap key, so a recorded envelope opens if both
leak. No retraction (a removed recipient keeps what it read, only later objects exclude
it); no authorisation of the author (the caller checks the author key against the chain);
no freshness (the caller compares serial and epoch). *Key hygiene:* our own secrets are
wiped on drop and the recipient's X25519 secret is handed over by value, but `snow` 0.9.7
does not wipe its internal keys (handshake and cipher state hold copies of the PSK, the
ephemeral and the content key), so a memory dump of a live process may still show key
material.

**D21. The root over the slices.** `slices_root` in a revision has one definition, in
`crates/topology`: zeros without slices, otherwise a SHA-256 under its own label over the
number of slices and, ordered by place, each place and the hash of the exact bytes of its
sealed object. The control plane checks it in the same transaction as the head. It proves
that the stored set is the one the issuer signed; it says nothing about content or age.

**D22. Claims need a ticket.** The ticket in an invitation is 32 bytes from the system's
random generator, never derived from a short code. The provider sees it when a machine
claims its place, so anything guessable would let it test codes. A ticket is spent once.

**D23. The owner key can live apart.** The keeper can export the owner key to a medium of
the owner's choice, reads it back, and then removes the local copy. Daily work (admission,
leases, grants, backups) runs without it; repair, recovery and delegation need it. A backup
made without it says so. Whoever loses the medium cannot repair or recover the topology
after a daily key was stolen; the tool says that at the export and in the status. Without an
export the owner key stays on the keeper's machine: this is allowed, and shown.

**D24. Epochs in a recovery.** The next epoch is never taken from an unsigned number of the
provider. The keeper asks for the stored checkpoint, checks the owner's own signature on it
and goes above it; in addition the epoch has a floor from the time, so that a provider that
withholds the checkpoint does not lead the owner to sign the same epoch twice. Epochs
therefore jump. A checkpoint the provider refused may still be in its hands; the next one
has a higher epoch and supersedes it.

**D25. What a member sees of the others.** The chain a member reads holds the whole list of
admissions: opaque names of places and channels, holder keys, roles, expiry. A member learns
how many others there are and how they are connected, not their names or services. Hiding
that too needs per-member proofs and another format; it is not promised.

## Consequences

- AP-11 and AP-12 (model, validation, diff, translator, sealing) can start;
  AP-17 is on the critical path of increment 1.
- Increment 1 cannot promise long-lived forwards, speed, latency or removal
  "in seconds" before AP-17, AP-16 and a measurement on a real network.
- Rig and numbers must be repeated after AP-17 (the limits section is then
  obsolete) and for a star before D6 is called verified.
- The control plane image of a topology provider must be built with `ct-wrap`
  (images with the feature are already built).
