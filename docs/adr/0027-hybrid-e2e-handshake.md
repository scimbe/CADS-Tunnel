# ADR-0027: Hybrid end-to-end handshake for ct-wrap channels (suite `ct-e2e/1`)

trace: ct-wrap build order 2026-12-05 (decisions 1-9, 16, 20), AP-03, AP-04, AP-10

## Status

Accepted by the CTO on 2026-12-23 (decision E1 of the topology plan, ADR-0029).
Original text: Proposed. This ADR changes a core component (the end-to-end handshake in
`ct-common`) and sits in the immutable zone: the decision is the CTO's, by
merging this pull request. Until then nothing here is in force.

The code this ADR describes exists on branch `ct-wrap/kern` at commit `24bff7a`
(draft pull request #1168), behind the cargo feature `ct-wrap`, which is off by
default. No caller outside `crates/common` uses it at that commit: `ct-agent`,
the edge and the control plane are separate work streams. Where this ADR states
a property of the product rather than of `ct-common`, it says which work stream
delivers it.

## Context

- The end-to-end layer of every channel today is
  `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`crates/common/src/noise.rs:13`): purely
  classical. Only the TLS hop to the edge is hybrid
  (`crates/common/src/tls_provider.rs:29-34`, `X25519MLKEM768` first, classical
  groups as fallback).
- Edge and relay splice the Noise ciphertext. Whoever records it there can
  decrypt it later with a quantum computer. That is the gap ct-wrap closes.
- The classical handshake has neither a version field nor a prologue
  (`noise.rs:69-78`, `:95-100`). The `HELLO` of the forward is the flow-control
  version and runs inside the finished session
  (ct-agent `native/src/channel_run/forward_stream.rs:611-652`); it cannot
  select a handshake suite.
- The session type is `snow::TransportState` throughout, separately for the
  relay leg and the direct leg (`noise.rs:250`, `:434`, `:441`, `:671-672`). The
  wasm package calls the same functions of `ct-common` (ct-agent
  `wasm/src/lib.rs:157-160`).
- The handshake buffers are 1024 bytes (`crates/common/src/a2a.rs:119-120`,
  `:234-235`, `noise.rs:114`); a hybrid message does not fit. Framing carries up
  to 65535 bytes (`noise.rs:182-187`).
- The peer's identity (Noise key, holder key, attestation) reaches an endpoint
  through the edge broker and the control plane
  (`crates/edge/src/channel_broker.rs:718`, `:865`). Anything added there is a
  format change for edge, control plane and every existing agent.
- Hard protection rule of the build order: existing channels, the mesh plane and
  the Praktikum paths stay byte-identical. Productive agents stay on v0.8.1.

Terms. This ADR speaks of the **classical suite** (today's handshake) and the
**hybrid suite** `ct-e2e/1`. The name "wire version 2/3" from the first
specification is dropped: it collides with `HELLO` v2 and delivery v2.

## Decision

### 1. Construction

`Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s` over `snow`
(`crates/common/src/ctwrap/e2e.rs`). Both pre-shared keys come from ML-KEM-768
(FIPS 203):

- **psk0** from one encapsulation against the responder's **static** ML-KEM key.
  Noise mixes it in before any other token, so message 1 (the initiator's static
  key and its payload) is protected by X25519 (`es`) and by ML-KEM.
- **psk2** from **two** encapsulations the responder makes for message 2: one
  against an **ephemeral** ML-KEM key the initiator sends inside message 1, one
  against the initiator's **static** ML-KEM key, which the responder takes from
  the initiator's grant v2. Noise mixes it in at the end of message 2, so the
  transport keys depend on X25519 (`ee`, `se`), on a fresh ML-KEM secret, and on
  a secret only the holder of the initiator's static ML-KEM key can recover.

```text
psk0 = SHA-256(len‖"ct-e2e/1 psk0" ‖ ss_static ‖ ct_static ‖ ek_static ‖ channel_id)
psk2 = SHA-256(len‖"ct-e2e/1 psk2" ‖ ss_eph ‖ ss_init ‖ ct_eph ‖ ct_init ‖ ek_eph ‖ ek_init ‖ channel_id)
```

The result is an ordinary `snow::TransportState`. The pumps in `noise.rs` and
`delivery.rs` carry a ct-wrap session unchanged; relay leg and direct leg each
run their own handshake with the same builder.

### 2. Wire format

Frames are the existing 2-byte big-endian length plus body.

| frame | body | size without payload |
|---|---|---|
| preamble | `"CTH" ‖ version(1) ‖ suite(1)` | 5 |
| message 1 | `ct_static(1088) ‖ noise_1(ek_eph(1184) ‖ payload)` | 2368 |
| message 2 | `ct_eph(1088) ‖ ct_init(1088) ‖ noise_2(payload)` | 2224 |
| confirmation | the initiator's first transport record, plaintext `"ct-e2e/1 confirm"` | 32 |
| refusal (instead of message 2) | `"CTN" ‖ version(1) ‖ reason(1)` | 5 |

- Prologue on both sides: `preamble ‖ channel_id ‖ ct_static`.
- `ct_eph` and `ct_init` travel outside the Noise message. They are bound to the
  transcript because they are inputs of psk2, which Noise mixes into the
  chaining key and the handshake hash.
- The classical buffers of 1024 bytes are not touched. `ct-e2e/1` has its own
  read path with its own limits (`MESSAGE1_MAX_PAYLOAD`, `MESSAGE2_MAX_PAYLOAD`).
- The classical handshake is 96 and 48 bytes without payload. The hybrid suite
  adds 2272 bytes to message 1 and 2176 bytes to message 2, plus the preamble
  and the confirmation: about 4.5 kB per session, once.

### 3. No negotiation, no classical state

A ct-wrap channel has exactly one suite. `ctwrap::e2e` cannot build a classical
handshake state, so there is nothing to downgrade to.

- The responder reads the preamble first. If it is missing, or names another
  version or suite, the responder answers with a refusal frame and ends, before
  any KEM operation. Local event: `pq_refused`, with the reason
  (`no-preamble`, `unsupported-version`, `unsupported-suite`, `busy`).
- A classical initiator is refused the same way. A classical responder cannot
  parse the preamble and closes the stream; the hybrid initiator reports
  `pq_refused_by_peer` ("peer closed the stream; it does not speak ct-e2e/1").
- A refusal frame is not authenticated. It is a hint for the operator, never
  something an endpoint acts on automatically.
- The suite byte in the preamble is not what protects against a downgrade. The
  protection is that both ends derive keys from a prologue that names the
  preamble and the channel id, and that the channel id commits to the suite
  (section 5). Two ends that disagree on any of this never derive the same keys.

### 4. Who is authenticated, and when

- **The responder** (`expose`), to the initiator, when message 2 verifies. It
  needed the X25519 static key (`es`) and the static ML-KEM key (psk0); the
  channel id commits to both.
- **The initiator** (`wrap`), to the responder, only when the **confirmation**
  verifies. Message 1 alone proves nothing about who is on the line: it can be a
  recording, and its only credential is the X25519 static key (`ss`), which an
  attacker with a quantum computer derives from the public key. To produce the
  confirmation the peer needs `se` (the X25519 static secret) **and** `ss_init`
  (the static ML-KEM secret of the key in its grant), both applied to the
  responder's fresh contribution to this session.

The initiator is therefore authenticated as long as X25519 **or** ML-KEM-768
holds, and a replayed message 1 never becomes a session.

The types enforce the order on the responder: `Responder::write_message2`
returns a `PendingResponder`, which has no transport state to read or write
with. Only `PendingResponder::confirm` turns it into an `Established`.
`e2e_respond` returns only after that. A caller connects to the service behind
the channel, and checks revocation, after it holds the `Established` and never
from the `authorize` callback.

The confirmation costs no round trip. The initiator sends it immediately after
message 2 arrives and may send application records directly behind it.

**Why KEM authentication and not an ML-DSA signature in a third message**
(decision 20 asked for a measurement). Measured with
`scripts/ct-wrap-e2e/wasm-interop.sh --bench 300` on the testbed host (x86_64, median,
µs; wasm under wasmtime 36), as reported in pull request #1168 for commit
`24bff7a`:

| | KEM authentication (chosen) | ML-DSA-65 signature |
|---|---|---|
| extra compute, native | 28 (encapsulate) + 29 (decapsulate) | 187 (sign) + 86 (verify) |
| extra compute, wasm | not measured separately | 754 (sign) + 313 (verify) |
| extra bytes per handshake | 1088 (`ct_init`) + 32 (confirmation) | 3309 (signature) |
| extra bytes in the grant | 1184 (ML-KEM key) | 1952 (ML-DSA key) |
| extra message | none (the confirmation is the first transport record) | a third handshake message |

KEM authentication is smaller and faster on every row that was measured, needs
no third message, and uses one primitive less in the handshake. The formal model
proves the property for it (section 9).

Whole handshake, same run: initiator message 1 277 µs native / 959 µs wasm;
responder reading message 1 218 / 817; responder message 2 (two encapsulations)
255 / 799; initiator finish (two decapsulations) plus confirmation 240 / 783;
responder checking the confirmation 1.5 / 2.4.

### 5. Where "PQ required" lives

Not in a negotiation and not in a new field the edge has to parse.

- The **channel id** of a ct-wrap channel is the SHA-256 of its descriptor
  (`ctwrap/channel_id.rs`): the operator's hybrid public key, the suite id, the
  policy flags (`pq=required`, `revocation=required`, `edge-ca-pin=required`,
  optionally `confirm-members`), the `expose` side's holder key, X25519 key and
  static ML-KEM key, the hash of the edge CA list, and a salt.
- The user receives the id in the invite code. `wrap` recomputes it from the
  descriptor and refuses on any difference. The descriptor may therefore come
  from the portal or the control plane.
- **Grant v2** (`ctwrap/grant.rs`) exists only for the `legacy-forward` profile.
  Its signing bytes name the channel, the holder, the member's X25519 key, the
  member's ML-KEM key, `profile=legacy-forward`, `pq=required` and
  `suite=ct-e2e/1`, under the operator's hybrid signature
  (Ed25519 and ML-DSA-65, both must verify).

What enforces the requirement is the endpoint, not the signature: a ct-wrap
endpoint builds only the hybrid handshake for a ct-wrap channel and accepts only
a grant v2 there. A grant v1 naming the same 32 bytes is refused. Whether a
given 32-byte id is a ct-wrap channel is local knowledge of the two ends, which
hold the descriptor; it cannot be read off the id. The edge treats the id as an
opaque address, as before.

The static ML-KEM key of the `expose` side does **not** travel through broker
or attestation. There is no attestation v2. This removes the format change at
edge, control plane and portal that the first draft of this ADR would have
required.

### 6. Static ML-KEM keys

- `expose` creates its static ML-KEM key with the channel. The key is part of
  the channel id. **Rotating it is a new channel** with new invitations for
  every member; there is no silent rekey. The same holds for the operator key,
  the `expose` holder and Noise keys, the policy flags and the edge CA list
  (see ADR-0028 and the operations guide).
- `wrap` creates its static ML-KEM key when it redeems an invitation. The key is
  named in the member's grant v2. Rotating it is a new redemption.
- Secrets are held in memory that is wiped on drop (`ctwrap/mlkem.rs`).
  Storage on disk is the business of `ct-agent` (work stream agent).

### 7. Rekeying

After 1 GiB or 1 hour, whichever comes first, the keys of a session are
replaced (`RekeyPolicy::DEFAULT`; the bound can be lowered, not raised). A key
change never ends a running stream (CTO decision 29: stable, continuous
connections come first). There are two ways to change keys, and which one is
used is decided per session by what both ends can do.

#### 7.1 In-band renewal: the session moves, the streams stay

Between two ends that both announced the capability, the session itself moves
to fresh keys. Nothing is rebuilt, no stream is touched, no byte is lost,
repeated or reordered.

**The handshake.** A renewal is a complete `ct-e2e/1` handshake: fresh X25519
and ML-KEM-768 ephemerals, both static encapsulations, the grants of both
ends, key confirmation. The messages and the key schedule are those of
section 1. Two things differ:

- The messages travel inside the session they renew, as frames of the forward
  protocol (`renewal`: offer, answer, refuse), without a preamble.
- The prologue is `"CTK" ‖ version ‖ suite ‖ channel_id ‖ ct_static ‖ previous_handshake_hash`
  (`prologue_renewal`). `"CTK"` separates a renewal from a handshake that opens
  a session (`"CT2"`): neither is accepted as the other. The handshake hash of
  the keys in use binds the renewal to this session and this generation of its
  keys: a message 1 recorded from another session, or from an earlier renewal
  of this one, verifies nowhere else. The generations of a session form a hash
  chain.

The new keys are derived from the new handshake alone. They depend on nothing
the old keys protect: whoever read the transport keys of one generation out
of an end's memory learns nothing about the next one (as long as the static
keys hold), which a ratchet of the old keys would not give.

**Authorization.** The responder checks the grant in message 1 as it checked
the one that opened the session (signature, channel, validity, Noise key,
revocation), and it must be the same member's. The initiator checks the
responder's grant from message 2 as it did then; its periodic revocation check
goes on with the grant the renewal brought. A renewal is therefore also the
moment at which a renewed grant takes effect; it never changes whom the
session belongs to.

**The move** (`crates/common/src/ctwrap/rekey.rs`). A session is one ordered
record stream per direction. A direction changes keys at a record boundary
that its sender marks with a *switch record*: a record with an empty plaintext
under the keys that are being left (16 bytes, an AEAD tag at the next nonce of
those keys). No end sends an empty record for any other reason. Everything
behind it is under the new keys, from nonce 0.

1. The initiator has the new keys when message 2 verified. Its sending
   direction moves: switch record, then the key confirmation (the first
   record under the new keys, as in section 4), then data.
2. The responder holds the new keys unconfirmed and uses them for nothing.
   When the initiator's switch record arrives, the record behind it must be
   the confirmation and must verify. Only then is the initiator authenticated
   for the new keys, and only then does the responder move its own sending
   direction: switch record, then data.
3. The initiator reads the responder's switch record and moves its receiving
   direction. Both ends drop the old keys.

Between 1 and 3 an end sends under one generation and receives under the
other; that lasts one round trip. The record stream runs over a reliable,
ordered transport (QUIC stream, or the relay's), so loss and reordering below
it cannot separate a switch record from its position. A switch record without
a renewal in flight, a confirmation that does not verify, or a record that
does not decrypt ends the session: none of these happens between two correct
ends.

**Negotiation.** The capability is announced inside the session, right after
the HELLO of the forward protocol, as a PING whose nonce carries a marker and
a capability bit set. An end that does not know it answers with a PONG, as it
answers every PING, and announces nothing; no renewal frame is ever sent to
it. Nothing in the handshake, the grant or the channel id changes, and a
session in which no renewal happens is byte for byte the record stream it was
before. An end can switch the capability off (`CT_REKEY_INBAND=off`).

**Who starts, and when.** Only the initiator of the session starts a renewal:
at three quarters of a bound (768 MiB or 45 min by default), whether or not
streams are open. The responder grants one renewal per second and session and
refuses more; it counts key use from the last completed renewal, and its
backstop (below) is measured from there. A renewal that is refused or not
answered within 20 s changes nothing. After three failures in a row the
initiator stops trying on that session and changes keys the other way (7.2).
A renewal whose answer verified but which the responder does not complete
within 20 s ends the session; the initiator has moved its sending direction
by then and there is no way back.

**Key use.** With in-band renewal a set of keys carries at most its bound plus
what passes during one renewal (a round trip; in the worst accepted case three
attempts of 20 s). The drain limit of 7.2 applies to nothing.

#### 7.2 Without the capability: successor session and bounded drain

With a peer that cannot renew in-band (an older `ct-agent`, the capability
switched off, or three failed attempts), keys change as they did before: the
initiator builds a new session with a fresh handshake, make-before-break.
Streams that are open when the bound is reached finish on the old session,
which takes no new stream (*drain*). A drain is bounded by time and by bytes,
whichever is used up first (`DrainPolicy`,
`crates/common/src/ctwrap/drain.rs`; CTO decisions 28 and 29):
2 hours or 2 GiB by default, configurable within 30 s to 2 h and 1 MiB to
2 GiB, and never unbounded: zero and "unlimited" are refused at the start. At
the limit the remaining streams are reset with a code of their own and the
session is closed; the agent implements that order.

Why these defaults:

- **A drain must be bounded at all.** Without a bound one stream that never
  ends keeps a set of keys alive for the life of the process. With the bound,
  a correct initiator uses no key for more than 3 h or 3 GiB, and the
  responder, which starts its own drain at twice the key bound, lets no peer
  exceed 4 h or 4 GiB.
- **2 hours and 2 GiB, the largest values of the range** (decision 29,
  replacing the 10 minutes and 256 MiB of decision 28): a key renewal must not
  reset a connection that is doing ordinary work, also not with a peer that
  cannot renew in-band. With 256 MiB a transfer of 1 GiB in one stream was
  reset 256 MiB after the renewal (gate G7 was red for it).
- **What that costs.** On this path a key is in use for up to three times its
  bound. That is far inside the limits of the cipher (the 64-bit nonce and the
  bounds for ChaCha20-Poly1305 are not what limits 3 GiB). What grows is the
  time in which a key that leaked from the memory of one end still decrypts
  live traffic. The protection against a recording adversary is unchanged.
- **Both bounds, not one.** Time alone does not bound the volume of a fast
  stream; bytes alone never end a silent one.
- **No "off".** A setting without a bound could not be told from a mistake.

The drain limit is local policy of each end. It is not part of the channel id,
the grant or the handshake. The stream reset code `rekey-drain` and the
`renewal` frame are additions to the forward protocol inside `ct-e2e/1`; the
classical channel wire is untouched (fixture `classic_wire_v1.txt`).

#### 7.3 Alternatives to 7.1, and why not

- **Ratchet of the transport keys (Noise `REKEY`, or a KDF over the old
  keys).** Smallest change, no round trip. The new keys are a function of the
  old ones: no fresh ML-KEM secret, so no recovery after a key was read from
  memory, and nothing a recording adversary with a later break of one
  generation would be stopped by. It also authorizes nothing: a revoked or
  expired grant would keep its session across key changes.
- **Per-stream migration to a second session** (build the successor, then
  move each open stream to it with a ticket that binds it to its old
  position). Keeps the session rebuild as the only handshake path. It needs a
  state machine per stream on both ends (hand-over point per direction,
  buffering across two transports that are not ordered relative to each
  other, tickets, failure of one stream's move while others succeeded) and a
  second connection for as long as the move takes. One move of the whole
  record stream replaces all of that, and the mux above it does not notice.
- **Typed records or a new preamble version** (a record type "handshake" next
  to "data"). Changes every record of every session and is refused by every
  existing end: it would need a flag day or a second suite.
- **Announcing the capability in the handshake payload or the HELLO.** Both
  are parsed strictly by existing ends (a HELLO of another length is an
  error, the payload is the grant). The PING is the one message an existing
  end accepts with content it does not interpret.

#### 7.4 In-band renewal of mesh sessions (`mesh-pq`)

Added on 2026-12-24 (AP-17). 7.1 to 7.3 describe the forward protocol of a ct-wrap channel. This
section states what holds for the channel sessions of profile `mesh-pq` (`ctwrap/mesh.rs`,
`ctwrap/mesh_rekey.rs`; `ct-agent` `mesh_pq_renew.rs`), where the capability travels in the
handshake payload and records carry a tag, two things 7.3 rejects for the other suite.

**What applies.** A `mesh-pq` session whose two ends both announced the capability changes keys
inside the session, as in 7.1: a complete `ct-e2e/1` handshake (fresh X25519 and ML-KEM-768
ephemerals, both static encapsulations, key confirmation), prologue
`"CTK" ‖ version ‖ suite ‖ channel_id ‖ ct_static ‖ previous_handshake_hash`, then the move of the
record stream by switch records (`rekey.rs`, unchanged). The bound, the first offer at three
quarters of it, and the one answer per second are those of 7.1. What differs:

- **Announcement.** The capability is bit `0x0002` of the capability payload (`CTC`,
  `SessionCaps`) that both ends already exchange, encrypted, in handshake messages 1 and 2. The
  initiator keeps what the responder answered and it offered; the responder keeps what it was
  offered and owns. The payload is part of the handshake hash, so removing the bit on the wire
  gives different keys and the handshake fails. The classic handshake never carries the bit.
- **A session that agreed it is no longer, byte for byte, what it was.** Every record of such a
  session starts with a tag byte: data (0), offer (3), answer (4), refuse (5); the empty plaintext
  stays the switch record. A session that did not agree the capability has no tag byte and is
  byte for byte what it was (the classic golden bytes are unchanged; a `mesh-pq` session with an
  end that does not offer it is the old record stream). The tag is one byte per record of
  overhead, and the stream of such a session cannot be read by an end that does not know it:
  this is why the agreement happens inside the authenticated handshake and nowhere else.
- **Authorization: the control-plane check replaces the grant re-read.** A mesh session carries no
  grant in its handshake; the grants are checked on the application stream by the peer-grant gate.
  A rebuilt session got a fresh look at the grants. A renewed one does not rebuild, so the
  question moves into the renewal: before the initiator offers and before the responder answers,
  the end asks the control plane (`/channel/grant-status`) about the peer's grant. Only `valid`
  renews. `revoked` and loss of membership end the session. An answer that cannot be read refuses
  this renewal; it is asked again later (see "stalls"), and the session ends at its bound as it
  always did if the control plane stays away. A session that cannot ask (no usable
  `CT_AGENT_CP_URL`, a kind other than a forward) does not announce the capability at all. The
  answer is reused for five seconds, so a peer cannot make the control plane work more often.
- **Both ends of a session that renews poll.** In addition the initiator of a forward runs the
  same revocation watch as the acceptor (default every 30 s, grace 90 s,
  `CT_CHANNEL_GRANT_RECHECK_SECS`, floor 5 s), **but only for a session that agreed in-session
  renewal.** An initiator whose session did not agree it (a classic session, an older peer, no
  usable control plane) behaves exactly as before AP-17: it does not poll, and an absent control
  plane ends nothing. This is a choice: a classic forward must survive a control-plane outage as
  it always did, and such a session has a rebuild at which a revoked grant is found. Without a
  usable `CT_AGENT_CP_URL` (also with `CT_CHANNEL_REVOCATION=require`, or a malformed value) an
  initiator is not refused: it prints one warning and does not offer the capability, so its
  sessions end at the key limit as before. Before AP-17 only the acceptor polled and the
  initiator learnt of a removed acceptor at the next rebuild, which with renewal would be about
  45 minutes or never. How fast a removal
  acts is now: the next poll, at most one interval, plus the answer's time and the local teardown.
  With the defaults that is about 30 s; with the interval of the profile of ADR-0028 N4 (5 s) it
  is about 5 s, and about 10 s when one query is lost. **The "about 10 s" of ADR-0028 N4 can be met
  only with the 5-second interval and a control plane that answers every query; the default of
  30 s does not meet it.** If no valid answer arrives for the grace period, the session ends. The
  grace is 90 s unless set otherwise; ADR-0029 D9 asks 24 h for topologies, which the node process
  already sets per channel through `CT_CHANNEL_GRANT_RECHECK_GRACE_SECS`, so the two do not
  conflict: the default of 90 s holds for everything else.
- **Stalls and back-pressure.** Only the question to the control plane and the confirmation that
  follows the initiator's switch record in the same write have a deadline (20 s). An offer has
  none: the peer answers or refuses each offer exactly once and in order, so the one answer that
  arrives while an offer is outstanding is that offer's; a consumer that is slow delays an answer
  and fails nothing. Reading of records is decoupled from delivery to the local side by a queue of
  16 chunks of at most 64 KiB (256 KiB with an honest peer, 1 MiB at most, plus the chunk in hand). That bounds memory, not time:
  with an honest peer control records wait behind data only as long as the stream's own buffers
  take to drain, but a peer that holds the keys and stops reading can hold them for as long as it
  likes. The real upper limit is the bound of the keys: the session ends at B, or at B plus one
  eighth of it (60 s at most for the time bound) when a renewal is in flight. A refused offer is a failure; the initiator offers again after a pause
  that doubles from 2 s to 60 s, until the bound ends the session. Nothing but the bound ends a
  session whose peer stalls elsewhere: what a stalled peer gains is limited by the bound and its
  grace (one eighth of it, or 60 s). Offers that cannot be right (they do not verify, name another
  peer or payload) are verified before the control plane is asked and counted; 16 of them without
  a renewal between end the session. Refusals for want of an answer of the control plane are not
  counted.
- **Half-closed directions.** A session with a half-closed direction cannot renew: an answer, a
  switch or a confirmation would have to travel the closed way. When an end sees the other's end
  of stream, or closes its own sending direction, a renewal in flight is dropped or completed on
  the direction that is open, and none is offered; the session goes on to its bound unharmed.
- **Clock.** The time bound is measured in the larger of the monotonic clock and the wall clock
  since the session began, and never goes back: a machine that slept does not extend it. A wall
  clock set forward beyond the remaining bound makes the bound arrive: the session then ends
  instead of renewing; set back, it changes nothing.
- **Binding.** The `binding` input of the channel context is the channel id when
  `CT_MESH_PQ_CHANNEL_ID` is set, and a join whose grant names another channel does not start. A
  bound and an unbound end, or two ends with different ids, share no handshake.
- **Fallback.** A session without the capability, and one that cannot renew before its bound, ends
  there (`REKEY_REASON`, exit status 75) and is rebuilt by its caller as 7.2 describes for the
  other suite. Pipe and MCP sessions, the opt-in relay-to-direct upgrade, the libp2p hole-punch
  session and `ct-client` tunnels are not covered and end at 1 GiB as before.

**Why the reasons of 7.3 do not hold here.**

- *"Announcing the capability in the handshake payload or the HELLO ... the payload is the
  grant."* That is true of the `ct-wrap` handshake. In `mesh-pq` the payload already is a
  capability set: an end reads the set it knows, takes anything else as the empty set, and keeps
  unknown bits out by intersecting with its own. An end that does not know the bit answers without
  it and is sent nothing it does not understand (0.8.2, 0.8.3 and 0.9.0-ctwrap.rc.3 against the
  new agent, in both roles: the report of AP-17).
- *"The PING is the one message an existing end accepts."* There is no forward protocol under a
  mesh session; its pumps carry raw bytes, and a PING would be data. The place an existing end
  accepts content it does not interpret is the capability payload.
- *"Typed records would need a flag day."* The tags exist only after both ends authenticated the
  agreement. An end that did not agree never sees one.
- *"A revoked or expired grant would keep its session."* This is why the authorization above is
  not optional, and why a session that cannot ask does not offer the capability.

**What is modelled and what is only tested.** `formal/ct-wrap/mesh_renewal_pq.spthy` (11 lemmas,
all proved with Tamarin 1.10.0, `scripts/ct-wrap-e2e/formal.sh`) models the handshake of one
generation: the key schedule, the channel context derived from the binding, and the capability
payloads. It proves agreement on binding and on the offered payload, authentication of both ends
against the static ML-KEM keys, injective agreement (no replay), secrecy of a generation's key
unless the static ML-KEM key it was encapsulated to is broken, forward secrecy per generation,
and that an initiator and a responder that hold the same key started from the same previous
handshake hash and context. The adversary is the active one of `renewal_pq.spthy` (no X25519).
The previous hash is a public name in the model: the lemmas hold for whatever previous hash an end
is given. **Not proved, and therefore not claimed:** that this value is the hash of the previous
generation's transcript and starts at a fixed constant (a model with a derived chain did not
finish the secrecy lemmas within the time budget), and the secrecy of generation n+1 after the
keys of generation n were revealed (a model with a reveal rule did not finish either; the two
tries ran 20 minutes and more). What the model shows for that case is structural: no value
derived from a transport key enters any later handshake, the only link between generations is a
public value. The chain and the behaviour after a reveal are covered by tests, not by a proof.
The earlier lemmas that claimed no downgrade to the classic suite, and `one_key_one_generation`,
were true of any implementation (no key of the two suites can be the same term) and are gone;
that a `pq-required` end never completes a classic handshake is enforced by the code and tested.
Only tested (`mesh_rekey_tests.rs`, `mesh_pq_renew_tests.rs`, `ctwrap_mesh.rs`, with mutations of
every check): the move of the record stream and the order of the two directions, the typed
records, the timers, the rate limit and the refusal counters, the authorization and its answer,
the half-close cases, the bound and the clock. The agreement on the payload of message 2 is
conditional on an unbroken KEM. The overwriting of retired keys is best effort (`snow` has no
zeroize; copies on the stack are not reached).

**What an adversary that holds one generation's keys gains.** If it also sits on the path, it can
inject `refuse` records under those keys and so block every renewal, however often the initiator
tries. The session then ends at the bound with its grace, and the compromised generation stays
readable until then, whereas dropping the connection would lead to fresh keys. It cannot lengthen a generation's life beyond that, cannot make an end accept an offer for
another generation, channel or peer, and cannot learn the next generation's key from the old one (no value derived from it enters a later
handshake; a proof of that statement under a reveal is not part of the model, see above). What is left is the denial of renewal until the bound, with the readability of the compromised generation for that time.

### 8. Load

The responder decapsulates before the initiator is authenticated. Three things
stand in front of the decapsulation in `e2e_respond`:

- **A read deadline.** Preamble and message 1 must arrive completely within the
  read timeout (default 10 s, capped at 60 s). The same deadline applies once
  more to the confirmation.
- **The gate is asked last.** `KemGate` is asked only after message 1 has been
  read completely. A bare preamble or a stream that dies half-way consumes no
  quota. A refusal costs no KEM operation.
- **The gate is keyed.** `WindowKemGate` counts per source (holder key, grant
  digest or source address, known before any KEM operation) and keeps a global
  ceiling. One source cannot use up the quota of the others.

Not bounded here: the number of streams that are open at the same time, each
waiting for its deadline. That limit belongs to the listener that accepts the
streams (work stream agent).

A replayed message 1 still costs the responder one decapsulation, the
authorization check and two encapsulations before it is dropped at the
confirmation. The gate bounds that.

### 9. Formal model

`formal/ct-wrap/` holds four Tamarin models; `scripts/ct-wrap-e2e/formal.sh`
proves them in CI (job `ct-wrap-formal`) and fails if a lemma is falsified, left
open, missing, or if the prover warns.

| model | lemmas | what it shows |
|---|---|---|
| `handshake.spthy` | 9 | hybrid confidentiality and authenticity of both ends; no downgrade; injective agreement of a confirmed responder session with one initiator run. The classical suite runs alongside with the same static X25519 keys, as an oracle for the adversary. |
| `handshake_pq.spthy` | 9 | the same with every X25519 shared secret public from the start: confidentiality, forward secrecy against a later leak of a static ML-KEM key, authenticity of both ends, no downgrade, on ML-KEM alone |
| `renewal_pq.spthy` | 10 | in-band key renewal (section 7.1) against the same adversary, who in addition gets the renewal's messages in the clear, to read and to replace, which is all the keys of the generation before could give: confidentiality and forward secrecy of each generation's key, authenticity of both ends with agreement on the generation, one key for one generation and channel without any assumption, no downgrade, no replay |
| `redeem.spthy` | 6 | the redemption protocol with the control plane as the adversary (ADR-0028) |
| `hardening.spthy` | 7 | the signed owner request and the operator's statement about the browser shell, with the login and the web entrance as the adversary's (ADR-0028, order 30) |

`authenticity_initiator` holds without a disjunct that assumes X25519 alone, and
`issue_only_for_the_code_holder` holds without any assumption on a signature
scheme. `message1_origin_classical` states the remaining classical fact: the
origin of message 1 **alone** rests on X25519.

Limits of the model: AEAD is an ideal cipher, hashes are random oracles, ML-KEM
is an ideal KEM without decapsulation failures. Not modelled: the transport
phase, the move of the record stream at a renewal (switch record, order of
the directions; it uses the keys the model is about and adds no key
material, and is covered by tests), a rule that hands out the transport key
of another generation (no rule takes a transport key as input but its own
confirmation; a variant with such a rule did not terminate for three lemmas
within the gate's time), the session rebuild, the gate, lengths and
encodings, side channels.
A symbolic proof is not a computational proof and not an implementation review.

### 10. ML-KEM and ML-DSA implementation

`libcrux-ml-kem` and `libcrux-ml-dsa`, one code path for native and
`wasm32-unknown-unknown`.

Measured in the spike (testbed host, Xeon E5-2680 v4, rustc 1.97.1, node v25.1.0;
best of 5 runs, µs per operation):

| operation | RustCrypto `ml-kem` 0.3.4 | `libcrux-ml-kem` 0.0.12 (AVX2) | `libcrux-ml-kem` portable | RustCrypto wasm | libcrux wasm |
|---|---|---|---|---|---|
| key generation | 84.8 | 24.3 | 48.2 | 152.1 | 62.0 |
| encapsulation | 93.3 | 27.7 | 54.2 | 168.5 | 71.0 |
| decapsulation | 117.5 | 28.6 | 60.6 | 211.2 | 85.9 |

wasm module size with the whole handshake (opt-level 3 / gzip): 300761 B /
115274 B with RustCrypto, 440208 B / 148943 B with libcrux.

Reasons for libcrux: it does not raise the workspace's minimum Rust version
(`ml-kem` 0.3.4 needs 1.87, the workspace is on 1.85); it is faster natively and
in wasm; its README states that the portable and AVX2 field arithmetic, NTT,
serialization and the generic high-level code are formally verified.
RustCrypto's `ml-kem` describes itself as never independently audited.

What speaks against it, and stays true:

- Version 0.0.12, roughly monthly 0.0.x releases, sub-dependencies pinned
  exactly. `Cargo.lock` pins it; an update is a reviewed change.
- The formal-verification statement does not name the NEON code path, which is
  what three of the eight release targets (aarch64 Linux, macOS, Windows) run.
  The two i686 targets run the portable path.
- aws-lc-rs is faster on x86_64 (pinned re-measurement: encapsulation 17.7 to
  20.7 µs, decapsulation 21.4 to 24.1 µs). It was not chosen because it is not
  available for `wasm32-unknown-unknown`, and one implementation for both sides
  is worth more here than about 10 µs per operation.
- Constant-time behaviour was not measured, neither natively nor under a wasm
  JIT.

Correctness evidence in CI: NIST ACVP vectors for ML-KEM-768 and ML-DSA-65
(`crates/common/tests/ctwrap_kat.rs`), cross-tests against aws-lc-rs and the
RustCrypto crates (`ctwrap_cross.rs`), and a native↔wasm interop job
(`ct-wrap-wasm-interop`) that reproduces the fixed vectors
(`tests/fixtures/ct_e2e1_vectors.txt`) byte for byte.

Byte-identical transcripts exist only for fixed randomness, through
deterministic encapsulation. That interface is for test vectors; production
code draws randomness from the operating system (`getrandom`, with the `js`
feature in the browser).

## Alternatives considered

- **Outer KDF over the Noise split keys (the first specification).** Possible
  with an unchanged `snow::TransportState`: `rekey_manually`
  (snow `transportstate.rs:115`) installs foreign keys, as the counter-check of
  the spike showed. The first draft of this ADR claimed the opposite; that
  argument is withdrawn. What remains against it: it needs the snow feature
  `risky-raw-split`, and the initiator's identity and the payload of message 1
  stay classical.
- **snow feature `hfs` with a custom KEM resolver.** Smallest messages
  (1296 / 1152 bytes), but ephemeral KEM only, so the initiator's identity stays
  classical; snow calls the feature unstable and knows only the name
  `Kyber1024`, so the protocol name would not match the algorithm.
- **Ephemeral KEM only.** Less to build, but message 1 and the initiator's
  identity stay classical.
- **Attestation v2 carrying the static ML-KEM key through the broker.** Rejected
  by decision 2: a format change at edge, control plane, portal and every agent,
  and the key would reach `wrap` over the path of the party it is meant to
  protect against. The channel id carries the commitment instead.
- **A post-quantum PSK from the control plane.** Rejected: the control plane
  would know a session secret.
- **ML-DSA-65 signature of the initiator in a third message.** See section 4.

## Consequences

- Existing channels stay classical and untouched. `noise.rs`, `a2a.rs` and
  `channel.rs` have no diff; `tests/golden_classic_wire.rs` pins 70 values of
  the classical wire against a fixture recorded on `main`, and
  `scripts/ct-wrap-e2e/golden-mutations.sh` shows the test catches a change
  (CI job `ct-wrap-golden-mutations`).
- The production dependency graph of a build without the feature is the one of
  `main`: `scripts/ct-wrap-e2e/dep-edges.py`, CI job `ct-wrap-dep-edges`.
- A ct-wrap channel is unreachable for existing agents and existing wasm
  bundles. That is intended.
- `ct-agent` pins `ct-common` by tag (v0.5.3 at v0.8.1). The ct-wrap work
  streams pin the commit of `ct-wrap/kern` by git revision; a release needs a
  tag that contains it.
- Everything the channel id binds is fixed for the life of the channel. An edge
  CA change or a key rotation is a new channel (accepted by the CTO,
  decision 19).
- Message 1 has no forward secrecy, not even classically for the initiator's
  identity: it is protected by the responder's two static keys.
- The mesh plane and `ct-client` tunnels are not changed by this ADR. They get
  the suite as a separate, per-mesh profile in work stream `ct-wrap/mesh`
  (decision 23); until that is switched on for a mesh, it is classical.
- The construction is a protocol-level design of our own. The evidence for it is
  the symbolic model, the test suite and a second-model review; an external
  cryptographic review by people has not taken place (ADR-0028, N13).

## Evidence

Reported in pull request #1168 for commit `24bff7a` (testbed host):

- `RUSTFLAGS="-D warnings" cargo test --workspace --locked --no-fail-fast`:
  2098 passed, 0 failed.
- `scripts/ct-wrap-e2e/formal.sh`: handshake 9/9, handshake_pq 9/9, redeem 6/6
  verified.
- `scripts/ct-wrap-e2e/wasm-interop.sh`: 51 checks, 0 failed.
- `scripts/ct-wrap-e2e/dep-edges.py`: 292 packages and 818 edges as on `main`,
  0 changed.
- Fixture `classic_wire_v1.txt` byte-identical to the file generated on `main`.

The numbers in this ADR that are constants of the code (frame sizes, labels,
suite name, grant size, lemma counts) are checked against the source by
`scripts/ct-wrap-e2e/docs-check.py`.

Not yet shown, and required before the product may be called post-quantum
secure (gates of the build order): the recording test on a real relay with an
oracle that holds all X25519 keys (G3) on the relay leg, the direct leg and
across the switch; the refusal against a classical peer with zero bytes at the
target (G4); revocation on two nodes within the deadline (G9).
