# ADR-0028: The post-quantum commitment of ct-wrap and its limits

trace: ct-wrap build order 2026-12-05 (decisions 2-5, 8, 9, 11, 12, 16, 19, 20, 23), AP-04

## Status

Accepted by the CTO on 2026-12-23 (decision E1 of the topology plan, ADR-0029).
Original text: Proposed. Immutable zone: the decision is the CTO's, by merging this pull
request. The list of non-commitments below is copied verbatim into
`docs/security/threat-model.md`; `scripts/ct-wrap-e2e/docs-check.py` fails if
the two copies differ.

Depends on [ADR-0027](0027-hybrid-e2e-handshake.md).

## Context

The first specification promised confidentiality "also against the operator"
and mixed three different attackers. The review showed that the promise holds
for only one of them without further conditions. This ADR states per attacker
what ct-wrap commits to, under which conditions, and what it does not commit to.

ct-wrap is the `legacy-forward` profile: a provider runs
`ct-agent expose <host:port> --name <service>` next to an unchanged legacy
service, a user runs `ct-agent wrap <invite code>`, and the unchanged legacy
protocol travels as payload through an end-to-end channel with the hybrid suite
`ct-e2e/1`.

## Attacker model

1. **Passive recorder today, quantum computer later.** The line, the edge, the
   relay, any TLS-terminating middlebox, a recording kept by the operator.
2. **Active operator or compromised control plane today** (classical). Can
   deliver, withhold, replay or replace identities, invitations, manifests and
   stored grants, and can run its own endpoints.
3. **Active attacker with a quantum computer in the future.** Can forge
   classical signatures and compute classical private keys from public keys.

## Decision

### The commitments

**Z1, against attacker 1: yes.**

> The confidentiality of the payload bytes between `wrap` and `expose` depends
> on X25519 and ML-KEM-768 together. Whoever records the ciphertext stream today
> cannot decrypt it later as long as one of the two holds. A classical handshake
> is refused, not downgraded.

Z1 applies to channels of the `legacy-forward` profile only. It rests on a
construction of our own for which a symbolic proof exists and no computational
proof (N13); every statement of Z1 to the outside carries that reservation.

**Z2, against attacker 2: only if the invite code was handed over outside the
portal and outside e-mail.**

> If the provider gave the invite code to the user over a path the operator does
> not control, the operator and the control plane can neither read the payload
> nor place a party of their own between `wrap` and `expose`, nor obtain a grant
> for the channel.

Why the condition: the invite code carries the channel id and the one-time seed.
The channel id is the hash of the channel's descriptor (operator key, suite,
policy, the keys of `expose`, edge CA list), so `wrap` detects a swapped key or
a cleared policy flag. The seed is the right to redeem the invitation once.
Whoever sees the code first can redeem it, and whoever can replace the code can
name a channel of their own. A code sent with `expose invite --to <mail>` or
shown in the portal is in the hands of the control plane, the identity provider
and the mail provider. Z2 does not hold for it.

What carries Z2: the operator key and the redemption journal never leave the
provider's host; the control plane stores bytes only; the proof of the code is a
MAC, not a signature; grants v2, invitations and manifests carry a hybrid
signature (Ed25519 and ML-DSA-65, both must verify); `wrap` pins operator and
`expose` holder at first contact and shows a short fingerprint. With
`expose --confirm`, the provider additionally confirms the fingerprint of every
new member.

**Z3, against attacker 3: no commitment.** Several links are hybrid
nevertheless: both ends of the handshake are authenticated as long as X25519 or
ML-KEM-768 holds, and grants, invitations and manifests as long as Ed25519 or
ML-DSA-65 holds. Other links are classical (N1, N5, N6, N12), so ct-wrap makes
no promise against this attacker.

Until the gates named under "Conditions" are green, the accurate statement about
the product is: "only the TLS hop is hybrid". Until then the product is not
called post-quantum secure.

### Non-commitments (verbatim in the threat model)

<!-- ct-wrap-non-commitments:begin -->
- **N1 Classical signatures.** Grants v2, invitations and manifests of a ct-wrap
  channel carry a hybrid signature (Ed25519 and ML-DSA-65). Everything else is
  classical: the holder's identity key and its attestation of the Noise key
  (still carried; nothing in ct-wrap rests on it), the request with which an
  endpoint asks the control plane about a revocation, the OIDC tokens of the
  control plane (since order 30 an owner request to the ct-wrap routes is
  accepted on the operator's hybrid signature, not on a token), every TLS
  certificate, and the release signature of `ct-agent` until a release ships
  whose manifest is hybrid-signed. Against an active attacker with a quantum
  computer these links give no protection. The code a browser runs is delivered
  under a TLS certificate: see "Browser path" in ADR-0028.
- **N2 Active operator and control plane.** The only anchor outside the control
  plane is the channel id in the invite code. If the code travels through the
  portal or by e-mail, whoever controls that path can redeem it first or replace
  it with a code for a channel of their own, and then sits in the middle.
  The pin `wrap` stores at first contact protects from the second contact on,
  not the first. Admission at the edge is no barrier against an active control
  plane, which can replace the operator key it stores for a channel; only the
  checks the two endpoints run themselves are.
- **N3 Grant issuance.** The commitment assumes that the operator's private key
  and the redemption journal never leave the provider's host. Whoever obtains
  the operator key can issue grants; whoever obtains the journal before an
  invitation is redeemed can redeem it. Losing the host means a new channel and
  new invitations for every member. If `expose` is offline, a redemption waits.
- **N4 Revocation.** Revocation depends on the control plane being reachable.
  In the profile both ends ask it every 5 seconds and refuse to start without
  its address; the target is that a revoked member's streams end within
  10 seconds. A single unanswered query makes it longer. If no valid answer
  arrives for the grace period (default 90 seconds), the session ends: an outage
  of the control plane ends all forward streams, and while it lasts no
  revocation can be issued at all. The query is classically signed and travels
  over web TLS. The edge cuts only relayed legs, and only where its membership
  re-check runs; a direct leg is ended by the accept side alone.
- **N5 Edge TLS certificates and the hop.** In the profile the edge connection
  must present a certificate under the CA list of the manifest. That
  authenticates the edge classically; it does not make the hop post-quantum
  secure. Direct legs between two members use self-signed certificates and are
  not pinned; there the end-to-end handshake is the authentication. The hybrid
  key exchange of the hop (`X25519MLKEM768`) is displayed and is not a
  condition of the commitment.
- **N6 Web certificates.** Certificates for `--web` hostnames are classical.
  Where the hostname's DNS-01 validation runs through the control plane, the
  operator can obtain a certificate for that hostname.
- **N7 Remaining legs.** Application to `wrap`, and `expose` to the legacy
  service, carry the unchanged original protocol. With `--allow-remote` that
  also holds inside the provider's network.
- **N8 Loopback effects at the legacy service.** Every connection reaches the
  service from the agent's address, 127.0.0.1 by default. IP allowlists, rate
  limits, block lists and audit logs no longer see the source. A service that
  trusts loopback gives every member of the channel the rights of a local user.
  If the service does not listen on loopback, its configuration has to change
  after all. "Byte for byte unchanged" holds for the data stream, not for the
  security posture of the service.
- **N9 Metadata.** Time, volume, channel id, membership and SNI are visible to
  the edge and the control plane.
- **N10 Display of the PQ state.** The PQ state per session shown in the portal
  is what the endpoints report about themselves, not a proof.
- **N11 Static ML-KEM keys.** Message 1 of the handshake has no forward
  secrecy: it is protected by the two static keys of `expose`. If the static
  ML-KEM key of `expose` is stolen later, only X25519 still protects the
  member's identity and the payload of message 1 in a recording; the transport
  keys still depend on the ephemeral ML-KEM secret. If a member's static ML-KEM
  key is stolen, that member's authentication rests on X25519 alone until its
  grant is revoked.
- **N12 Supply chain.** Installation with `curl | bash`, the self-update and the
  release signature depend on web TLS and on classical signatures until a
  hybrid-signed release manifest ships. A manipulated binary defeats every
  commitment.
- **N13 Implementation.** The handshake and the redemption protocol are designs
  of our own. They are proved in a symbolic model with idealised primitives and
  were reviewed by a second model, not by an external cryptographer; there is no
  computational proof. Constant-time behaviour of ML-KEM and ML-DSA was not
  measured, neither natively nor in wasm. The formal-verification statement of
  the ML-KEM library does not cover the code path used on aarch64.
- **N14 Browser path.** The client is loaded over ordinary web TLS. An XSS flaw
  in the legacy application shares the origin with the service worker. For a
  high need for protection only the native path applies. A web application host
  has a second hostname, its key origin (ADR-0030); the login of the application
  host does not apply to it, only the ct-wrap grant does.
- **N15 Other modes of operation.** Browser-plane passthrough, the libp2p direct
  path and every classical channel are outside the commitment. The mesh plane
  and `ct-client` tunnels are outside it as long as the mesh in question has not
  been switched to the hybrid profile; classical is their default.
- **N16 Changes in behaviour.** Forward streams end after 300 seconds without
  bytes unless the profile's keepalive is active; 16 concurrent streams per
  channel are the default; session keys are renewed after 1 GiB or 1 hour. Long idle
  database and SSH connections behave differently from a direct connection.
- **N17 Application classes that do not work or work only in part.**
  - Services that tell the client follow-up addresses: MongoDB replica sets,
    Redis Cluster and Sentinel, Kafka, Oracle TNS redirect, passive FTP,
    absolute HTTP redirects.
  - Connections initiated by the server: active FTP, callbacks, replication.
  - Clients with a hard-wired IP address.
  - Clients on which nothing can be installed: smartphones, embedded devices,
    printers, managed machines without administrator rights.
  - Public services with anonymous users.
  - Services on occupied system ports (for example SMB 445) and applications
    with several coupled ports (Kerberos, Active Directory).
  - ICMP, arbitrary IP routing, multicast, WebRTC media; UDP only through the
    UDP forward of a named service.
<!-- ct-wrap-non-commitments:end -->

### Conditions for any statement to the outside

1. The gates of the build order are green on the final build, not on an
   intermediate one: G1 to G5, with G3 (recording at a real relay, oracle with
   all X25519 keys) on the relay leg, on the direct leg and across the switch;
   G9 (revocation on two real nodes within 10 seconds).
2. The coverage matrix (works / works with `--hostname` or SOCKS / does not
   work) is part of the delivery and lists the classes of N17 as expected
   negative cases.
3. Every statement names the attacker it holds against, and for Z2 the
   condition on the delivery path of the invite code.
4. A review of the handshake by an external cryptographer is recommended before
   a public post-quantum claim. The CTO decided on 2026-12-05 to rely on the
   formal model in CI and a second-model review for the build; whether that is
   enough for a public claim is his decision and is not taken here.

### Fixed parts of a channel (decision 19)

The channel id commits to the operator key, the suite, the policy flags, the
holder, X25519 and ML-KEM keys of `expose`, and the edge CA list. None of them
can change for an existing channel:

- **A change of the edge CA is a new channel.** The provider creates a new
  channel, issues a new invitation to every member, and removes the old one.
  The operations guide has the procedure.
- The same holds for `expose rotate` (new keys) and for a changed policy.
- What may change without a new channel is in the manifest under the operator's
  hybrid signature and a serial number that never goes backwards: edge
  addresses, service names, the control-plane URL.

This is deliberate. A mutable CA list would mean the id binds only the initial
state, and whoever controls the delivery path of the manifest could introduce a
CA of their own later.

### Hardening against broken classic cryptography (order 30, 2026-12-06)

From this order on the attacker model for ct-wrap is: RSA and elliptic curves
(X25519, Ed25519, ECDSA) are broken, ML-KEM-768 and ML-DSA-65 hold. A link whose
security rests on RSA or elliptic curves alone is a finding. What was changed,
and what stays:

**Mesh and tunnels (a).** A plane with pinned hybrid keys (`CT_MESH_PQ_PEERS`,
`CT_TUNNEL_PQ_CLIENTS`, `CT_CLIENT_PQ_ORIGIN`) runs `pq-required` unless a mode
is named. `pq-accept` and `pq-prefer` are a transition: they need an end date
(`CT_MESH_E2E_UNTIL`, `CT_TUNNEL_E2E_UNTIL`, `CT_CLIENT_E2E_UNTIL`, a day or unix
seconds, at most 90 days ahead), warn at start and in `ct-agent mesh-pq status`,
and are `pq-required` from that day on. Without an end date the process does not
start. A plane without pinned hybrid keys is the classic plane, unchanged
(golden tests). Stays: a classic session that was set up during a transition
lives until it ends; the end date stops new ones.

**Browser path (b).** The operator signs, with its hybrid key, the manifest of
the shell its agent delivers (`ct_common::ctwrap::shell`, channel id and SHA-256
of `manifest.json`; delivered as `/.ct-wrap/shell.sig`). The anchor is the
channel id in the invite code, later the one stored with the member. The shell
checks the statement, the build it was built as and the hash of every delivered
file before it redeems a code and before it registers a worker; a worker checks
it before it installs (never `skipWaiting` before that) and before it follows
the control document to another build. Stays, and cannot be closed in a browser:
the page and the worker script are fetched under a WebPKI certificate, on the
first call and on every later one (a browser re-fetches `sw.js` by itself). Who
can forge that certificate and replaces `index.html` and `shell.js`, or `sw.js`,
as a whole runs code that makes no check and can read the invite code from the
address and the keys from the browser's storage. The check stops everything
short of that: a single changed file, an older or foreign build that is
consistent in itself, a manifest that was rewritten to match. A member that
needs more than this uses the native path (`ct-agent wrap`), whose binary is
verified under the hybrid release signature.
A navigation without a referrer counts as cross-site in the worker (it cannot
be told from another site that suppresses the referrer): `SameSite=Strict`
cookies do not travel with it, so a typed address or a bookmark arrives without
a Strict session cookie.

**Control plane (c).** Every request below `/me/wrap/` carries the header
`ct-wrap-auth`: a hybrid signature of the channel's operator key over method,
path with query, SHA-256 of the body, a time (accepted within 120 s) and a nonce
that is accepted once per key (`ct_common::ctwrap::request`). A login is asked
for at the first registration of a channel only, next to the operator's
signature; an account that already has a service takes another operator key
only with an endorsement signed by one of its keys. The portal's service pages
open with a pass the control plane gives to a signed request. Stays: the first
service of an account that has none is registered on login and the new key's
own signature (a forged token can create a service of its own under a foreign
account, and nothing else); the portal pass and its cookie travel over TLS;
the host name is not part of the signed bytes; the status report of a member is
signed with its Ed25519 holder key (it changes no state).

**First installation (d).** `setup.sh` and `setup.ps1` carry their own verifier
of the hybrid release manifest (`scripts/ct-release-verify.py` in ct-agent:
ML-DSA-65 per FIPS 204 and Ed25519, Python 3 standard library, verification
only) and the pinned hybrid release key. The downloaded binary is never asked
about itself. A release without a hybrid manifest is installed only if the file
hashes to a pinned v0.8.1 asset. Without Python 3 and without an installed
ct-agent named as the checker the installation is refused. Stays: the script
itself is fetched over TLS; `docker/verify-release.sh` (image build) checks
Ed25519 only; `setup.ps1` was not run in this work (no PowerShell on the build
host).

**Edge and TLS hop (e).** The hop between an endpoint and an edge, and between a
browser and the web entrance, is authenticated by a certificate: classic, even
where the key agreement of the hop is X25519MLKEM768. Confidentiality and
integrity of a channel do not rest on it. They rest on `ct-e2e/1` end to end:
ML-KEM-768 in the key agreement, and admission by a grant v2 under the
operator's hybrid signature. An attacker who owns the hop has a ciphertext
stream and can cut it. No entrance takes application data before the handshake
with grant and key confirmation is complete: the QUIC listener (tests
`a_peer_without_the_suite_is_refused_and_no_byte_reaches_the_service`,
`a_replayed_first_message_never_becomes_a_session`), the browser's tunnel socket
(browser test "a tunnel socket without the end-to-end handshake carries nothing
to the application"). Stays: the key agreement of `ct-e2e/1` authenticates the
two ends by their static X25519 keys and the ML-KEM encapsulation against the
static ML-KEM key of the expose side and of the member's grant; a member is
authenticated towards expose by decapsulating under the ML-KEM key its grant
names (ADR-0027).

**Inventory (f).** `scripts/ct-wrap-e2e/crypto-inventory.py` lists, per host,
the SSH key exchange and host key, the TLS group and certificate key of every
listening port and the mesh-pq settings of running agents, and exits with 1
while a row is classic in both key agreement and authentication.

Model: `formal/ct-wrap/hardening.spthy`, 7 lemmas (`request_authentic_with_ed25519_broken`,
`request_not_replayed`, `shell_authentic_with_ed25519_broken`).

### Additional gates

- A manifest from the portal with another operator key, another edge CA or the
  PQ flag cleared makes `wrap` stop before the first dial (G19).
- A control-plane database with an injected holder yields no valid grant and no
  forward session (G20).
- A service that trusts loopback is not exposed without
  `--accept-loopback-trust`; `expose --observe` and `doctor` warn (decision 11).
- An audit event per stream with the member replaces the lost source address.

### Known limits (accepted, issue #1183)

Two limits are accepted by design for v0.8.1 and the ct-wrap candidates. They
are written down here so that no statement to the outside claims more.

**L1 No monotonicity of the release manifest.** The hybrid release manifest
carries `issued`, but no check compares it with anything: neither
`verify_hybrid_manifest` in `setup.sh` (and its counterpart in `setup.ps1`) nor
`native/src/self_update.rs` in ct-agent keeps a lowest acceptable `issued` or
version. What the signature proves is "a release the release key signed", not
"the newest one". Consequences:

- `setup.sh` / `setup.ps1` without `--version` install whatever the download
  answers as the latest release. Whoever controls that answer (the release
  host, or the TLS path to it) can serve an older, correctly signed release.
- `ct-agent update --version <older>` installs an older release on purpose and
  says so (`... is OLDER than the running ...`); the manifest check does not
  object, because the release is genuine.
- `ct-agent update` by channel never installs a version below the running one,
  but it relies on the release listing for what "newest" is: it can be held
  back, not pushed back.

Rationale: rolling back to a known build is the documented recovery path
("Rolling the product back" in `docs/ct-wrap/operations.md`), and an older
release is still a release the key holder signed. A downgrade can bring back a
fixed bug; it cannot bring in foreign code. Possible future mitigations: a
minimum-`issued` (or minimum-version) pin carried in the installer and in the
running binary, raised with each security release, so that an older manifest
is refused unless the operator overrides it explicitly; and a signed
"latest" statement with a short validity, so that withholding a newer release
becomes visible.

**L2 Classic first registration of a service.** The first registration of a
channel id under an account that has no ct-wrap service yet
(`crates/control-plane/src/wrap.rs`, branch `Ok(None)` of the owner lookup in
the request check) accepts the account's login, next to the new operator
key's own signature, as the statement which account the service belongs to.
The login rests on classic cryptography (OIDC token, TLS). If that is broken,
a forger can enrol an operator key of their own for an account that has no
service yet. From then on the account counts as one that has a service: the
legitimate owner's key is accepted only with an endorsement by an enrolled
key, which is the forger's. The forger gains a service of their own under the
foreign account and nothing else: no grant, invitation or channel of the
legitimate owner, and no plaintext (see "Control plane (c)" above). The
effect is a lockout of the owner, not a leak.

Rationale: an account that has nothing yet has no hybrid key that could vouch
for a first one; some statement outside the hybrid keys is needed, and the
login is the one every account already has. Accounts that already have a
service are not affected. Recovery is administrative: the operator of the
control plane removes the foreign registration, after which the owner
registers again. Possible future mitigations: an out-of-band first enrolment
(a one-time enrolment code shown in the portal and typed into
`ct-agent expose init`, or confirmed over a second channel), or an
administrative confirmation of the first key of an account before it takes
effect, and an alarm on a first registration so that the owner sees it.

## Consequences

- The commitment is narrower than the first specification: "against the
  operator" holds for the operator's recording without condition, and for the
  operator's active interference only under the condition of Z2.
- The non-commitments are part of the product. If one of them changes (a
  hybrid-signed release, the mesh profile), this ADR and the threat model are
  updated together, not the marketing.
- N2 and N3 are as small as building makes them; what remains is the delivery
  path of the code and the security of the provider's host. N4 is bounded by the
  availability of the control plane. N12 and N13 can only be reduced by
  decisions outside the code: a hybrid-signed release chain and an external
  review.

## Evidence

- `formal/ct-wrap/hardening.spthy`, 7 lemmas: an owner request and a shell
  statement are the operator's with Ed25519 broken, and with ML-DSA broken; a
  request is accepted once.

- `formal/ct-wrap/redeem.spthy`, 6 lemmas, with the control plane as the
  adversary: `issue_only_for_the_code_holder` without any assumption on a
  signature scheme, `grant_authentic_hybrid_no_downgrade`,
  `handshake_key_authorized_only_by_an_issued_grant`.
- Negative tests in `crates/common/tests/ctwrap_handshake.rs`, reported green in
  pull request #1168 for commit `24bff7a`: wrong MAC, reused code with other
  keys, a grant for another Noise or ML-KEM key, replayed message 1.
- Measured before the build, on ct-agent v0.8.1 and one node only: with a
  re-check interval of 5 seconds a revoked initiator's direct stream ended after
  2.45 s and 3.49 s (two runs). With default settings and without the
  control-plane address on the accept side a direct stream did not end at all.
  That is why the profile requires both settings. The measurement on two nodes
  with the final build (G9) is still to be done.
