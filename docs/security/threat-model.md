# Threat model & secrets management (production)

Production security posture for the hosted + self-hostable service. Updates the
v1 academic posture (SPEC §7–§9) for the productionization pivot: conventional
Keycloak/OIDC accounts everywhere (the pseudonymity marketing claim is dropped),
while the end-to-end Noise payload encryption is retained.

## Assets

- **Payload traffic** between a client and its origin.
- **Account / identity** data (Keycloak subject ↔ tunnel account, credit ledger).
- **Enrollment + registry state** (join tokens, agent bindings, tunnel routes).
- **Signing material**: the edge's internal CA key, the Keycloak realm keys.

## Trust boundaries & what each party sees

| Party | Sees | Does **not** see |
|-------|------|------------------|
| Edge / control plane (operator) | Ciphertext, routing metadata, account id, billing; **browser-plane plaintext of a hostname while it is Gelb** (edge terminates TLS with the shared wildcard cert, #233) | **Payload plaintext** (Noise E2E terminates at client↔origin; Grün hostnames are raw-TLS passthrough) |
| Control plane | Keycloak subject, credit balance, tunnel registry | Origin private key, payload |
| Client | Its own payload, the edge CA root | Other tenants' traffic |

The operator can route and bill your traffic but cannot read it — the honest
claim is "we can't read what you send", not anonymity. The one exception is the
time-bounded Gelb admission window for browser-plane hostnames, during which the
operator's edge holds the key that decrypts that hostname's traffic
([ADR-0002](../adr/0002-zero-knowledge-boundary.md)).

## Adversaries & controls

| Adversary / abuse | Control | Status |
|-------------------|---------|--------|
| On-path eavesdropper | Noise_IK E2E; QUIC/TLS transport; edge sees only ciphertext | shipped (M8, M20) |
| Rogue/rotated edge cert | Internal CA, clients trust the CA root (rotation without re-pinning) | shipped (M20) |
| Unauthenticated actor | OIDC bearer verification on `/me/*`; account derived from the token subject | shipped (M19) |
| Rendezvous flood (unfunded) | PoW gate (always on) + per-token rendezvous rate limit (600/min) and per-edge connection cap (8192), both **on by default** since #95 — tune via `CT_EDGE_RENDEZVOUS_MAX_PER_MIN` / `CT_EDGE_MAX_CONNECTIONS`, `0`/`off` disables either | shipped (ADR-0018; #86, defaults flipped on in #95) |
| Single account exhausting issuance | Per-subject issuance rate limit → 429 before any ledger touch | shipped (M23.1) |
| Vulnerable dependency | `cargo audit` against a committed, pinned `Cargo.lock` | shipped (M23.2) |
| Committed credential leak | `scripts/check-no-secrets.sh` guard (PEM keys, cloud keys, tracked `.env`) | shipped (M23.3) |
| State loss on restart | Durable SQLite (enrollment/registry/ledger) | shipped (M18) |
| Poisoned local build (gate write-mount) | Server-side CI (`.github/workflows/ci.yml`) re-runs build+test+audit+secret-guard on `main`, independent of the local gate | accepted residual (#78 SEC78c; mitigated by SEC78b) |
| Funded sybil / billing fraud | **unresolved** — PoW does not deter a paying adversary | open (SPEC §9.1) |
| Capability holder registers as the Agent (#540) | **none today** — agent registration is `role='A' \| token(32)` and every TLS context is `with_no_client_auth()`, so the client capability already contains everything registration requires. Confidentiality/authenticity hold (Noise_IK to the pinned `OriginIdentity`); **availability does not** | open (#540, residual risk 7) |
| Admin-blocked account keeps serving | Block refuses new tunnels, auto-provisioning, debits and signup; admin delete keeps the blocked row as a tombstone. **Existing tunnels, routing tokens, gate sessions and share links keep working** — revoking them on block is destructive and needs an unblock/re-provision path | open (operator decision) |
| Tenant replays a realm token from another client app against `/me/*` | Bearer tokens are RS256 + issuer + expiry checked; **audience/`azp` is not** (`CT_OIDC_ACCESS_AUD` unset in the deploy) — any client in the realm can present a user's token here | open (needs a Keycloak audience mapper) |
| A token the mobile app (`cads-mobile`) holds for another resource server (My Daily Idea wrapper, `aud: mydailyidea-api`) is replayed against `/me/*` | `CT_OIDC_CLIENT_AUD` (default `cads-mobile=ct-api`): tokens of that client must carry `aud: ct-api`; the app requests one token per resource (scope `ct-api` / `mdi-api`, narrowed on refresh) | mitigated (needs the Keycloak client scopes, runbook in mdi-greenfield `2026-11-11-oidc-apps.md`) |
| Unlimited free accounts via self-service service accounts | Each service-account client has its own `sub` and so its own ledger account and free quota; the device-fingerprint cap is client-reported and optional | open (needs `sa_sub → owner` mapping) |
| Ex-grantee keeps a tunnel's routing token | Revoking a grant deletes the row; the long-lived routing token the grantee already saw is not rotated | open (needs token rotation) |
| One account drains the shared CA budget | Per-hostname issuance floor (#407); **no per-account limit** on `acme_issuance_log`, so create/claim/delete loops can exhaust the per-zone budget for every tenant | open |

## Secrets inventory & handling

| Secret | Where it lives | Handling |
|--------|----------------|----------|
| Keycloak realm signing key | Keycloak; the verifier fetches/holds the public half | never in this repo; issuer URL is public config, not a secret |
| Edge internal CA key | Generated on first boot, **persisted to disk** beside the published root cert (`edge-ca-key.pem`, owner-only `0600`, on the Edge's runtime/shared volume — `Ca::load_or_create` in `crates/edge/src/pki.rs`) | never committed; a fresh volume (or a wiped one) generates a new CA, which rotates the root under every pinned Agent/Client (issue #2) — back up or persist that volume across redeploys the same way `cpdata` is |
| Origin Noise private key | Agent process (custodian) | only the public half travels (in the Capability) |
| Deployment env (`CT_OIDC_ISSUER`, ports) | `docker/deploy/.env` (self-host) / K8s Secret (hosted) | `.env` is **gitignored**; only `.env.example` templates are committed; K8s secrets supplied out-of-band (sealed-secrets / external-secrets) |
| Join token | Operator → agent, single-use | short-lived, consumed on first redeem |
| **Headless-pipeline customer TLS private key (#322)** | Generated transiently on the **operator's own machine** by `scripts/authorize-pipeline.sh` (real Let's Encrypt cert via DNS-01 against the operator's `DESEC_TOKEN`), then handed to the pipeline maintainer out of band | **Documented exception to ADR-0001/0003**, not an oversight — see Residual risk 6 below for why this exists and its actual exposure |

**Rules:** no real secret is ever committed; `Cargo.lock` is committed and pinned;
`scripts/check-no-secrets.sh` runs in CI to enforce the no-committed-secrets rule;
the edge CA key is **stable across restarts/redeploys** by design (`Ca::load_or_create`
reloads the persisted key so pinned Agents/Clients keep working, matching
`docs/ops/runbook.md`) — a restart does **not** rotate it. To actually rotate the CA,
delete `edge-ca-key.pem` from the Edge's runtime volume before restart; every Agent/Client
pinned to the old root must then re-pin against the new one, so treat this as a
break-glass operation, not routine maintenance. The self-host `docker-compose` case keeps
this file on the same volume as the published cert; the Kubernetes case is tracked
separately (#308: an `emptyDir`-mounted CA key does not survive pod rescheduling, which
silently forces this same rotation-and-re-pin path on every reschedule).

## Residual risks

1. **Funded sybil / billing fraud** — accounts are now real (Keycloak), which
   raises the bar, but a paying adversary is still not deterred (SPEC §9.1).
2. **Control-plane metadata** — the operator sees account id, routing and billing
   metadata (not payload). Minimize retention; document in the privacy policy.
   Where the operator turns on the client address toward the control plane
   (`CT_EDGE_CLIENT_ADDR_TO_CP`, off by default), the control plane also sees the source
   address of each request that reaches it through the front door. It uses it as a
   rate-limit key held in memory (IPv6 truncated to /64) and does not log or store it;
   the edge's own connection-source audit log already holds such addresses.
3. **Jurisdiction / lawful-floor process** — operational, not code (SPEC §9.2–9.3).
4. **Trust-primitive clock skew (#88 SEC88d)** — `credential::verify_stateless`/`verify_fresh`
   and `channel::verify_stateless`/`verify_fresh` (`SignedCredential`, `ChannelGrant`) take a
   caller-supplied `now`, so a **backwards-skewed edge clock extends a token's
   validity window** beyond its `expires_at`. There is no fix inside `ct-common` —
   the verifying host owns its clock — so this is an operational control: run edge
   hosts under NTP with monotonic-time discipline and alert on large steps.
   *Replay* itself is bounded independently of skew: the channel broker gates every
   join on a fresh single-use possession challenge (#81), the `ReplayCache` /
   `verify_fresh` primitive (#88 SEC88a/b) is available for any future live
   `SignedCredential` path, and enrollment now requires proof-of-possession (#88
   SEC88c). accepted residual.
5. **~~Unverified-email / open-registration accounts~~ (#89 SEC89b) — CLOSED 2026-08-16
   (#535/#536)**. This entry used to accept unverified email as residual, on the grounds
   that the deployment had **no SMTP** and so could not enforce verification. Both premises
   are now false: SMTP is configured, and the realm runs `verifyEmail=true` with a registered
   `VERIFY_EMAIL` required-action provider. The provider matters as much as the flag — the
   flag alone is inert without it, which is precisely how an unverified account was still
   created *after* the flag was set (#535). The gate `CT_GATE_REQUIRE_VERIFIED_EMAIL=1` is
   committed in `docker/deploy/compose.sso.yml` rather than left to `.env`, and a startup
   check asserts the enforcement independently instead of trusting the realm import
   (`keycloak_admin.rs`, `RealmEnforcement`) — a setting that is not read back is a claim.
   Retained here rather than deleted because the reasoning it recorded is still worth
   knowing: even while unenforced, the exposure was bounded to **funded sybil abuse**
   (residual #1), since billing and all per-subject authorization key off the Keycloak `sub`
   (#82/#92 sub mapper) and never the email claim, and free issuance is closed (#87 SEC87a/b).
6. **Operator-generated TLS keys for headless pipelines (#322)** — `docs/ops/runbook.md`'s
   "Authorize a new pipeline hostname (headless agents)" procedure has the operator run
   ACME DNS-01 (via their own `DESEC_TOKEN`) and generate a real Let's Encrypt cert +
   private key **on the operator's own machine**, then hand `fullchain.pem`/`privkey.pem`
   to the pipeline maintainer out of band. This is a genuine, acknowledged violation of
   ADR-0001 ("TLS private keys and certificates live only on the customer's Agent/Origin,
   never on the Edge") and ADR-0003 ("Operator-issued certificates are prohibited: they
   would place the decrypting key on the operator side") — for every tunnel onboarded
   this way, the "the operator cannot read your bytes" claim does not hold during the
   transient window the key exists on the operator's machine, until the pipeline
   maintainer rotates it themselves (they never do, in practice, since the delivered key
   is what their origin's Caddyfile serves indefinitely). This exists because headless
   pipeline agents (flappy-demo, cookbook-demo — no portal/Keycloak account, so no
   session to drive the self-serve `POST /portal/tunnels` flow) have no path to the
   properly zero-knowledge agent-side ACME flow ADR-0003 describes (the Agent generates
   its own keypair and drives its own ACME client; the operator only satisfies the DNS-01
   challenge, whose value derives from the ACME account-key thumbprint, never the
   certificate key). **The real fix is agent-side**: `authorize()` in
   `crates/control-plane/src/acme_broker.rs` gates the admission broker purely on
   routing-token ownership, not a Keycloak session — so a headless pipeline agent that
   already has a routing token (which `authorize-pipeline.sh` already mints) may already
   be able to drive `ct-agent`'s own ACME client against this control plane's existing
   `/agent/acme-admission/*` + DNS-01-challenge broker instead of the operator running
   certbot locally. **Not verified or implemented this pass** — it needs real testing
   against a live headless pipeline (flappy-demo or cookbook-demo) to confirm `ct-agent`'s
   ACME orchestration actually works unattended for a static-Caddyfile origin, which is a
   deliberate scope/testing decision, not a code change I want to make speculatively
   against a runbook procedure live pipeline maintainers currently depend on. Until that's
   done: accepted residual, now honestly documented instead of silently contradicting
   ADR-0001/0003.

7. **A capability holder can silence a tunnel (#540)** — the routing token is deliberately a
   bearer credential (ADR-0014: *"possession is sufficient to reach and authenticate an
   Origin"*), and that statement is about the **Client** side. The same 32 bytes also
   authorize the **Agent** side: `register_agent` (`crates/edge/src/serve.rs`) reads
   `role='A' | token(32)` and asks for nothing further, and every TLS context on the edge is
   built `with_no_client_auth()` (`pki.rs`, `transport.rs`, `relay_gate.rs`), so no
   certificate binds a registration to a particular agent either. A client capability carries
   `{token, origin, edge_addr}` — that is, **everything registration requires is already in
   the credential the customer hands to every legitimate user**. This was never decided; it
   follows from both roles resting on one secret.

   The routing rule sharpens it: `EdgeState::route` returns `v.last()` and `routes` orders
   registrations most-recently-first (the #8 failover order), so the newest registrant takes
   **all** of a tunnel's traffic, not a share, and can stay newest by re-registering. The #8
   failover does not rescue this — it triggers on a failed `open_bi()`, i.e. against a *dead*
   agent, whereas a hostile registrant answers at the transport layer and simply lets the
   Noise handshake go nowhere. The genuine agent is still registered and never tried.

   **Bounded deliberately**: confidentiality and authenticity are unaffected. The client runs
   Noise_IK against the pinned `OriginIdentity`; without the origin's private key the
   registrant completes no handshake, decrypts nothing and impersonates no one. The
   zero-knowledge property of the data path holds. What fails is **availability** — anyone
   holding a capability can take a customer's tunnel down completely, using a credential they
   are supposed to have, with no privilege escalation and no exploit.

   **The real fix is an agent-side possession proof** (the private origin key, which a
   capability holder does not have), bound to the registration through the control plane —
   the same place that already answers `is_revoked`. It is not a change to slip in: it alters
   the registration wire format, requires every agent to be rolled out *before* the edge may
   demand it (otherwise the edge locks out legitimate agents and causes the very outage the
   measure prevents), and needs a count-then-enforce transition whose cut-over is the
   operator's call. #495/#524 already built these pieces for the channel path; the
   Browser-Plane registration is the remaining path with no possession proof, so it belongs
   there as a slice rather than as a second parallel mechanism. **Open, pending an operator
   decision (#540)** — documented here rather than left as a gap the model silently implies
   is covered.

8. **Revocation on ct-agent's direct-connect path (ct-agent#45, ct-agent#291) — partly
   closed; residual below.** The runbook's #554 fix ("Revoking a tunnel now cuts live
   sessions too") is scoped to the Edge. `ct-agent`'s **direct-connect** listener
   (`serve_direct`, `native/src/serve.rs`, only with `CT_AGENT_DIRECT_ADVERTISE`) never touches
   the Edge: it terminates Noise_IK with the Agent's own `origin_keys`, and every Capability
   distributes the Origin Identity out of band. Before ct-agent v0.7.26 nothing else was
   checked there, so any party that had ever learned the Origin Identity kept direct access,
   whatever the Routing Token's state.

   **What is in place now.** The client carries the Routing Token inside Noise message 1
   (`0x01 ‖ token(32)`, encrypted to the Origin key); ct-client does so since CADS-Tunnel
   v0.4.20 (#770). Before it sends message 2, the Agent (since v0.7.26, ct-agent#159/#162):
   - refuses a presented token that is not its own (constant-time compare);
   - refuses every direct handshake while its cached revocation flag is set. The flag is set
     when the Edge answers the Agent's own registration with `NO`: over QUIC the first such
     answer, over the TLS-TCP fallback the third in a row (per pool worker);
   - refuses a handshake that carries **no** token, by default from the ct-agent release that
     flips this default (ct-agent#291). Every earlier release serves it (clients did not send
     the token yet), and so does an agent started with the opt-out `CT_DIRECT_REQUIRE_TOKEN=0`.

   A refused client gets QUIC close code 1 and never reaches the Origin. All three checks run
   once per connection, in the handshake.

   **Residual risk.**
   - **A revoke does not reach a QUIC-registered Agent.** Its flag only moves on a registration
     attempt. `revoke_token` removes the registration and cuts live relays, but leaves the
     Agent's QUIC connection open, so the Agent never re-registers, never hears the `NO`, and
     keeps serving direct clients that present the revoked token until that connection drops
     for another reason (edge restart, network loss, agent restart). Measured for ct-agent#291
     against the ct-edge code: still served 1, 6 and 26 s after the revoke. An Agent on the
     TLS-TCP fallback re-registers after a revoke and flips after three refusals (read, not
     measured).
   - **Open direct sessions are not cut.** A direct session established before the flag sets
     runs on until the client or the Origin closes it: nothing on the direct path re-checks a
     live session the way #554 does for relays. Measured for ct-agent#291: a session opened
     before the flip was still carried 12 s after it, while a new handshake with the same token
     was refused. On the Agent's side only a restart ends it. Closing the revoke gap therefore
     takes both halves: the Edge closes the token's agent connections on revoke, and the Agent
     closes its open direct sessions when the flag sets. Both are open.
   - **The flag starts clear and fails open.** Every Agent process starts with a clear flag,
     its direct listener serves before the first registration verdict, and a transient failure
     (edge unreachable, dial error, timeout) never sets the flag. A restarted Agent therefore
     serves direct clients that present the revoked token until that verdict, and for as long
     as it cannot reach the Edge. The Edge no longer hands out a revoked token's direct
     endpoint (#665), and the restarted listener has a new ephemeral port, so such a client has
     to find the port on its own.
   - **Token-less handshakes** on agents without the ct-agent#291 default, or with the opt-out:
     whoever knows the Origin Identity gets past the check by leaving the token out, so a token
     rotation does not cut a former capability holder off the direct path; only an Origin-key
     rotation (ct-agent#12) does. The opt-out says so in a startup `WARNING` and counts each such
     session as `ct_agent_events_total{kind="direct_legacy_served"}`. Agents older than v0.7.26
     check nothing on this path.
   - **The token is a shared bearer (ADR-0014).** Every holder of a tunnel's Capability has the
     same token, so cutting off one of them on either path means rotating the token for all of
     them (see "Ex-grantee keeps a tunnel's routing token" above).
   - **Old clients pay in availability.** A ct-client built before CADS-Tunnel v0.4.20 loses the
     direct path to an Agent that requires the token. In p2p mode it then fails instead of
     falling back to the relay: its fallback reuses the edge connection of its `'P'` query, on
     which the Edge serves no second stream (a client defect older than ct-agent#291).

   **Bounded**: confidentiality is unaffected — Noise_IK still requires the Origin's private
   key, so a party without a valid Capability learns nothing. What is exposed is continued
   *access* for a party whose Capability was meant to be cut off, and only on Agents that run
   the opt-in direct listener. **Status: token-less handshakes are refused by default from the
   ct-agent release that flips the default (ct-agent#291). Open, pending an operator decision:
   the revoke gap on QUIC, open direct sessions, the fail-open start, the shared token (the
   "Ex-grantee" row above) and the p2p fallback of old clients. The opt-out is the operator's
   own, logged choice.** The runbook's #554 section states the scope for incident response.

## ct-wrap (`legacy-forward` profile)

ct-wrap carries an unchanged legacy application through a channel whose
end-to-end handshake is the hybrid suite `ct-e2e/1` (X25519 and ML-KEM-768).
Design: [ADR-0027](../adr/0027-hybrid-e2e-handshake.md). What is promised and
what is not: [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md). This section
applies to channels of the `legacy-forward` profile only; every other channel,
the mesh plane and the browser plane are as described above.

**State.** The core (`crates/common/src/ctwrap/`, cargo feature `ct-wrap`, off
by default) is on branch `ct-wrap/kern`. No deployed service uses it. Until the
gates named in ADR-0028 are green on the final build, the accurate statement is
"only the TLS hop is hybrid".

### Attackers

1. **Passive recorder today, quantum computer later**: the line, the edge, the
   relay, a TLS-terminating middlebox, a recording kept by the operator.
2. **Active operator or compromised control plane today**: delivers, withholds,
   replays or replaces identities, invitations, manifests and stored grants.
3. **Active attacker with a quantum computer in the future**: forges classical
   signatures, computes classical private keys from public keys.

### What each party sees on a ct-wrap channel

| Party | Sees | Does **not** see |
|-------|------|------------------|
| Edge / relay | Ciphertext of the handshake and the session, channel id, membership, time, volume | Payload; any input from which the session keys follow without X25519 **and** ML-KEM-768 secrets |
| Control plane | Manifest, invitations (with a hash commitment to the one-time seed), redemption requests (with a MAC), grants v2, revocations | The one-time seed, the MAC key, the operator's private key, any private key of a member |
| Provider host (`expose`) | Operator key, redemption journal, its own static keys, the payload in the legacy protocol | The members' private keys |
| Member (`wrap`) | Its own keys, the invite code, the payload in the legacy protocol | Other members' traffic |

### Adversaries & controls

| Adversary / abuse | Control | Status |
|-------------------|---------|--------|
| Record now, decrypt later (attacker 1) | `Noise_IKpsk0+psk2` with both pre-shared keys from ML-KEM-768; no classical state exists for a ct-wrap channel | core built; recording test on a real relay (G3) pending |
| Downgrade to the classical suite | No negotiation; preamble and channel id in the Noise prologue; the channel id commits to the suite and `pq=required`; refusal `pq_refused` before any KEM operation | core built; formal lemmas `no_downgrade_*` |
| Control plane swaps a key or clears a policy flag | Self-certifying channel id from the invite code; `wrap` recomputes and refuses | core built; end-to-end gate G19 pending |
| Control plane issues itself a grant | Operator key and journal only on the provider host; proof of the code is a MAC over the member's three keys; grant v2 hybrid-signed | core built; formal lemma `issue_only_for_the_code_holder`; end-to-end gate G20 pending |
| Impersonating a member with a quantum computer | The responder encapsulates against the ML-KEM key in the member's grant and has no session before the key confirmation | core built; formal lemmas `authenticity_initiator`, `authenticity_initiator_pq` |
| Replay of message 1 | No session without the confirmation; KEM gate per source bounds the cost | core built; formal lemma `injective_agreement_initiator` |
| Flood of handshakes at `expose` | Read deadline, gate asked after message 1 is complete, per-source and global limits | core built; listener limits are the agent's |
| Revoked member keeps a stream | `require` mode on both ends, 5-second re-check, edge sweep on relayed legs | measured on one node with v0.8.1 only; two-node gate G9 pending |
| Invite code intercepted on its delivery path | **none** if the path is the portal or e-mail (N2); TOFU pin and fingerprint from the second contact on; `expose --confirm` | by design |
| Service that trusts loopback exposed to all members | `expose` refuses without `--accept-loopback-trust`; audit event per stream names the member | agent work stream |

### Commitments

- **Z1, against attacker 1: yes.** The confidentiality of the payload between
  `wrap` and `expose` depends on X25519 and ML-KEM-768 together; a classical
  handshake is refused, not downgraded.
- **Z2, against attacker 2: only if the invite code was handed over outside the
  portal and outside e-mail.**
- **Z3, against attacker 3: no commitment.**

The full wording and the conditions are in ADR-0028.

### Non-commitments

The list is identical, byte for byte, to the one in ADR-0028
(`scripts/ct-wrap-e2e/docs-check.py` checks it).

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
  The client's source address of a request to the portal is visible to the control
  plane only where the operator enabled `CT_EDGE_CLIENT_ADDR_TO_CP`; it is never sent to
  a tunnel origin.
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

## Signed topology (format 2)

The provider is treated as an active attacker that can store, delay, withhold, replay and answer
differently (ADR-0029). What may be said about its view and powers is the closed list in
`docs/security/topology-claims.md`, including what the AP-09 measurement does not carry. Until the
work packages named there are delivered, none of the "cannot" sentences is true of the product.
