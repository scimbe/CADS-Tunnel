# ct-wrap operations guide

Revocation, rotation, teardown and monitoring of ct-wrap channels (profile
`legacy-forward`). For the first setup see the quickstarts for
[providers](quickstart-provider.md) and [users](quickstart-user.md).

> **State.** The commands are delivered by the agent work stream and are not in
> a `ct-agent` release yet. The mechanisms in `ct-common` (channel id, grant v2,
> invitation, journal, handshake) exist and are tested on branch `ct-wrap/kern`.
> Procedures on this page have not been replayed on a host. See
> [State of the delivery](README.md#state-of-the-delivery).

## What lives where

| thing | where | if it is lost or stolen |
|---|---|---|
| operator key (Ed25519 and ML-DSA-65) | provider host only | lost: new channel. Stolen: the thief can issue grants; new channel at once. |
| redemption journal | provider host only | holds one MAC key per open invitation, as sensitive as the invite code until the invitation is redeemed or withdrawn. Lost: open invitations cannot be redeemed; issue new ones. |
| `expose` holder key, X25519 key, static ML-KEM key | provider host only | new channel (the channel id commits to them) |
| member keys (holder, X25519, static ML-KEM) | the member's machine | revoke the member, invite again |
| invite code | printed once by `expose invite` | withdraw the invitation |
| manifest, invitations, stored grants, open redemptions, revocation list | control plane (`/wrap/v1/...`, the provider's uploads under `/me/wrap/channels/...`) | bytes only, each signed by the operator key; the control plane can drop or delay them, not forge them |
| ciphertext of sessions that cannot run directly | the edge's channel relay | the edge admits both legs on their grants and copies ciphertext; it holds no key of the session |

Back up the operator key and the journal together, encrypted, to a place the
operator of the edge and control plane cannot read. A backup that the operator
can read gives away exactly what
[Z2](../adr/0028-ct-wrap-pq-commitment.md) protects.

## Revocation

### Revoke a member

```bash
ct-agent expose members pg-prod
ct-agent expose revoke pg-prod <member>
```

`<member>` is the fingerprint shown by `members`.

What happens:

1. `expose` records the revocation of the member's grant at the control plane.
2. Both ends of a ct-wrap session ask the control plane every 5 seconds whether
   the grants in use are still valid (`CT_CHANNEL_REVOCATION=require`,
   `CT_CHANNEL_GRANT_RECHECK_SECS=5`; the profile sets both, and neither end
   starts without the control-plane address in `CT_AGENT_CP_URL`). `revoked`
   or `not-member` ends the session at once.
3. The initiator also checks the grant of the accept side.
4. Independently, the edge cuts relayed legs of a revoked grant in its
   membership re-check.
5. The revoked member's `wrap` ends with exit status 77; the service
   installation does not restart it.

Target: no payload byte of the revoked member later than **10 seconds** after
the revocation was confirmed, on the relay leg and on the direct leg (gate G9).

Check it once per channel, before you rely on it:

```bash
# on the member's side, keep a stream busy; on the provider's side:
ct-agent expose revoke pg-prod <member>
# the stream must end within 10 s, and a new connection must be refused
```

### What revocation depends on

Read N4 in [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md). In short:

- **The control plane must be reachable.** While it is down you cannot revoke.
- **A control-plane outage ends sessions.** An end that gets no valid answer for
  the grace period (default 90 seconds, `CT_CHANNEL_GRANT_RECHECK_GRACE_SECS`)
  ends the session. This is fail-closed and deliberate; plan control-plane
  maintenance accordingly.
- **A direct leg is ended by the accept side alone.** The edge is not on that
  path.
- **The edge sweep must be running.** Before the edge work stream, the sweep
  started only on an edge with `CT_FRONT_DOOR`; an edge without it never cut a
  relayed leg (measured for 120 seconds). The edge work stream starts it whenever
  `CT_EDGE_CP_URL` and `CT_EDGE_ADMIN_TOKEN` are set. Confirm on your edge that
  the log shows the membership re-check as active.

### Withdraw an invitation that was not redeemed

An invitation ends by itself at its `--ttl`; keep it short, hours rather than
weeks, when the code travels over a path you do not fully trust.

The journal can also mark an open invitation as withdrawn, after which a
redemption with that code is refused (`RedemptionJournal::record_revoked` in
`crates/common/src/ctwrap/invite.rs`). The build order fixes no command name for
this; the agent work stream has to add one, and this section has to name it
before the page is merged.

### A code was redeemed by the wrong party

The user reports "invitation was already redeemed by another member". Someone
else had the code first.

1. `ct-agent expose members pg-prod`: find the member you do not know.
2. `ct-agent expose revoke pg-prod <member>`.
3. Issue a new invitation and hand the code over on a better path.
4. If the service saw connections from that member, treat it as an incident of
   the service: the audit event per stream names the member.

## Rotation

### What can be renewed in place

| what | how |
|---|---|
| a member's grant before it expires | the member redeems a new invitation (`expose invite`, then `wrap '<new code>'`). A grant v2 has an expiry and is not extended in place. |
| edge addresses, service names, control-plane URL | `expose` publishes a new manifest with a higher serial. `wrap` accepts it only under the operator's hybrid signature and never accepts a lower serial than it has pinned. |
| session keys | automatic: renewed after 1 GiB or 1 hour inside the running session, connections keep running ([key renewal](#key-renewal)); with a peer that cannot do that, a new session is built and connections open at that moment finish on the old keys within the [rekey drain limit](#rekey-drain-limit) |

### What is a new channel

The channel id commits to the operator key, the suite, the policy flags, the
`expose` holder key, X25519 key and static ML-KEM key, and the edge CA list.
Changing any of them gives a different id. There is no silent rekey.

```bash
ct-agent expose rotate pg-prod
```

creates new keys and a new channel for the service, prints the new fingerprint,
and keeps the old channel serving until you remove it. Then:

1. Invite every member again (`expose invite`), on the path you chose for the
   first invitation.
2. Each member runs `ct-agent wrap '<new code>'`. Their local port and their
   application settings stay the same; the pinned fingerprint is replaced only
   by this explicit step.
3. When `expose members` shows every member on the new channel, remove the old
   one with `ct-agent expose remove`, naming the old channel by its fingerprint.

Rotate when: a key on the provider host may have been read; a member's machine
with a pinned channel was compromised and you want a clean start; the operator
key's backup was exposed.

### Edge CA change

**A change of the edge CA is a new channel and a new invitation for every
member** (decision of the CTO, 2026-12-05). The CA list is part of the channel
id so that nobody who controls the delivery path of the manifest can introduce a
CA of their own later.

Procedure when the operator of the edge announces a CA change:

1. Before the change: fetch the new CA list from the operator over a path you
   trust and compare its fingerprint.
2. `ct-agent expose rotate pg-prod` creates the new channel; its manifest must
   carry the new CA list. The old channel keeps serving as long as the edge
   still presents a certificate under the old CA.
3. Invite all members again and let them switch, as above.
4. After the edge has switched, the old channel no longer connects (the pin
   refuses the new certificate). Remove it.

If the CA changes without notice, existing channels stop connecting with a
certificate error. That is the pin working. Do not work around it; rotate.

### Member's machine replaced

The member's keys do not move. Revoke the old member, invite again.

## Key renewal

Session keys are renewed after 1 GiB or 1 hour, whichever comes first. The
renewal runs inside the session: both ends make a complete new handshake
(fresh ML-KEM and X25519 secrets, both grants checked again) and the session
moves to the new keys while every connection it carries keeps running. No
connection is reset, nothing is retransmitted, the application notices
nothing. The member's side (`wrap`) starts it at three quarters of the bound.

Both sides say so in the log (`renewed its keys in-band (renewal N); M open
stream(s) keep running`) and count it: `rekeys_inband` in `status --json`,
and `rekey` there shows the bound in effect:

```json
"rekey": { "max_secs": 3600, "max_bytes": 1073741824, "inband": true, "renewed_inband": 3 }
```

| setting (environment of `expose run` / `wrap run`) | default | allowed |
|---|---|---|
| `CT_REKEY_INBAND` | `on` | `on`, `off` |
| `CT_REKEY_MAX_SECS` | 3600 | 10 to 3600 |
| `CT_REKEY_MAX_BYTES` | 1073741824 | 1048576 to 1073741824 |

The bound can be lowered, never raised. Anything else ends the command with
exit status 64.

In-band renewal needs both sides. A side announces the capability inside the
session; an older `ct-agent` does not, and is then treated as before: see the
next section. The same happens with `CT_REKEY_INBAND=off` on either side, and
on a session whose renewal failed three times in a row (the log says so).

## Rekey drain limit

### What it is

This section applies only where keys cannot be renewed inside the session
(see [Key renewal](#key-renewal)): one of the two sides is an older
`ct-agent`, or in-band renewal is switched off or failed.

Then session keys are renewed by building a new session: after 1 GiB or 1 hour the
member's side (`wrap`) opens a session with fresh keys and sends every new
connection there. Connections that were open at that moment are not cut for
the renewal. They stay on the old session, under the keys they started with,
until they end by themselves. An old session in that state is *draining*.

A drain is never unbounded. It has two limits, counted from the moment the
drain began, and whichever is used up first ends it:

| limit | default | allowed |
|---|---|---|
| time | 2 hours (7200 s) | 30 s to 2 h (30 to 7200) |
| bytes carried by the old session, both directions | 2 GiB (2147483648) | 1 MiB to 2 GiB (1048576 to 2147483648) |

`0`, a negative number, `unlimited` and the like are refused: there is no
setting that switches the limit off.

### What it means for security

The limit is how long, and for how much data, a set of keys stays in use
after it should have been replaced. With the defaults no session key of a
correct member is used for more than 3 hours or about 3 GiB. The defaults are
the largest values that are accepted (CTO decision 29): a key renewal must not
reset a connection that is doing ordinary work, and a transfer of 1 GiB in
one connection is ordinary work.

- A **longer** limit keeps long connections alive across a key renewal, and
  lengthens the time in which a key that leaked from the memory of one end
  still decrypts live traffic. It does not weaken the protection against a
  recording adversary: every session has its own hybrid handshake.
- A **shorter** limit bounds key use tightly and resets long connections
  sooner after a renewal. The application sees a connection reset and has to
  reconnect; the new connection is on fresh keys at once.

The accepting side (`expose`) enforces the same limit on its own, for a member
that does not move on: at twice the key bound (2 GiB or 2 hours) it stops
taking new connections on that session and starts the drain itself. So no set
of keys is used for longer than twice the key bound plus the drain limit,
whatever the other side does.

### Recommendation

Keep the defaults unless you want keys to be used for a shorter time and know
that your connections end or reconnect well. Then:

| workload | setting |
|---|---|
| request/response, short connections (HTTP APIs, most database clients with a pool) | defaults, or lower (time 600, bytes 268435456); the drain ends by itself within seconds |
| interactive sessions and long transactions (SSH, `psql`, replication) | defaults; expect one reset per connection that outlives a renewal by more than the limit |
| bulk transfer over one connection (backup, dump, large upload) | defaults; a transfer of more than 2 GiB after a renewal is reset, split it so that it reconnects |
| strict key hygiene, clients reconnect well | time 30 to 120, bytes 1048576 to 67108864 |

A connection that must live longer than the key bound plus 2 hours cannot be
carried without a reset. That is intended.

### Setting it

Each value is taken from the first place that sets it:

1. the option `--rekey-drain-max-secs N`, `--rekey-drain-max-bytes N` of
   `ct-agent expose run` and `ct-agent wrap`
2. the environment, `CT_REKEY_DRAIN_MAX_SECS` and `CT_REKEY_DRAIN_MAX_BYTES`
3. the configuration file
4. the default in the code

The configuration file of `expose` is the `wrap.toml` the channel was created
from (`expose init --config`, changed later with `expose reconfigure`). The
one of `wrap` is an optional `wrap.toml` in the state directory of the joined
channel (`<state>/wrap/join/<name>/wrap.toml`). In both:

```toml
[rekey]
drain_max_secs = 1800
drain_max_bytes = 536870912
```

The two values are independent: one may come from the file and the other from
the environment. The limit is local to each side and not part of the channel
id; changing it needs a restart of that side and no new invitation. The two
sides may differ, and then the lower one ends the drain.

A value that is set and not allowed stops the start with exit status 64 and a
message that names the value, where it came from and the allowed range, for
example:

```
CT_REKEY_DRAIN_MAX_SECS = "0": a rekey drain is never unbounded; allowed are 30 to 7200 seconds (default 7200)
```

That holds for every place, including one that a higher place overrides: a
bad value in the file is not hidden by a good one on the command line.

### Seeing it

At the start both sides log the limit in effect and where each value came
from (`rekey drain limit: ...`). `ct-agent wrap status <name> --json` and
`ct-agent expose status <name> --json` carry it as `rekey_drain`:

```json
"rekey_drain": {
  "max_secs": 7200, "max_secs_source": "default",
  "max_bytes": 2147483648, "max_bytes_source": "default",
  "warn_percent": 80, "forced_ends": 0, "streams_reset": 0
}
```

The sources are `default`, `file`, `env` and `cli`. `forced_ends` counts
sessions that were ended at the limit, `streams_reset` the connections that
were reset for it (on either side) since the process started.

### What happens at the limit

1. At 80 % of either limit the side logs one warning that names the limit,
   what is used of it and how many connections are still open.
2. At the limit every connection the old session still carries is ended with
   a reset of its own code, `rekey-drain` (wire code 10), in both directions.
   The local socket of each is reset as well, so the application sees a
   connection reset and never a clean end of a truncated stream.
3. The session is closed with the QUIC application code 79, reason
   `rekey drain limit`, and counted in `forced_ends`.

Connections on the new session are not touched, and a connection that ends
before the limit is not reset.

## Hardening settings (order 30)

### Transition modes of mesh-pq have an end date

`pq-accept` and `pq-prefer` allow the classic suite and are a transition. Each
needs its end: `CT_MESH_E2E_UNTIL`, `CT_TUNNEL_E2E_UNTIL` (agent) and
`CT_CLIENT_E2E_UNTIL` (`ct-client`), as `YYYY-MM-DD` (UTC) or unix seconds, at
most 90 days ahead. Without it the process does not start and says which
variable is missing. From that day on the mode is `pq-required`; sessions that
run under the classic suite at that moment end when they end. With pinned
hybrid keys and no mode named, the mode is `pq-required`.

```
ct-agent mesh-pq status          # mode, end date, days left, warnings
ct-agent mesh-pq status --json
```

### Requests to the control plane are signed

`ct-agent expose` signs every request to the control plane with the channel's
operator key; there is nothing to configure. A second service under an account
that already has one needs the endorsement of an existing one:
`ct-agent expose init <name> ... --endorse-with <existing service>` on the host
that holds that service's key. The portal's service pages open with
`ct-agent expose portal-pass <name>`, which prints a link valid for ten
minutes. Clocks: a request is accepted within 120 seconds of the control
plane's time.

The very first service of an account is registered on the account's login and
the new key's own signature (ADR-0028, known limit L2). If an account that you
have not used for ct-wrap yet already shows a service you did not create, a
foreign key was enrolled: `expose init` will then ask for an endorsement you
cannot give. Have the operator of the control plane remove that registration
before you register again.

### Installing

`setup.sh` and `setup.ps1` check the hybrid release signature themselves and
need Python 3 for it (`CT_AGENT_PYTHON` names another one). Where there is none,
name a ct-agent that is already installed as the checker
(`CT_AGENT_VERIFIER=/usr/local/bin/ct-agent`). A release without a hybrid
manifest installs only if it is v0.8.1 (pinned by SHA-256);
`CT_AGENT_ALLOW_CLASSIC_RELEASE=1` is for a private mirror of an older build
and says so in the output.

The check proves that a release is signed, not that it is the newest one: an
older, correctly signed release passes (ADR-0028, known limit L1). Name the
release with `--version` when it matters which one is installed.

### Inventory

`scripts/ct-wrap-e2e/crypto-inventory.py` reads the hosts over SSH and changes
nothing; exit 1 means at least one path is classic in key agreement and
authentication. `--host NAME=SSH_TARGET` or `--hosts-file FILE` name the hosts
(the script carries none), `--json FILE` keeps the raw result.

## Teardown

### User side

```bash
ct-agent wrap remove
```

removes the service, the entries in the hosts file, the loopback addresses and
the local state including keys and pin. Afterwards the hosts file and the
service list are as they were before `wrap`; the application reaches its target
on the old path again, if the provider still offers one.

### Provider side

```bash
ct-agent expose remove pg-prod
```

revokes all grants of the channel, removes the channel and the stored bytes at
the control plane, removes the service installation and deletes the keys and the
journal of that channel. The legacy service itself was never changed and needs
no step.

Keep the old access path to the legacy service until every user has confirmed
the new one. ct-wrap does not switch the old path off.

### Rolling the product back

ct-wrap is additive at every layer, so a rollback does not touch existing
channels:

- `ct-common`: the code is behind the cargo feature `ct-wrap`. A build without
  it has the dependency graph of `main` (`scripts/ct-wrap-e2e/dep-edges.py`) and
  the classical wire bytes of `main` (`tests/golden_classic_wire.rs`).
- Agents: productive agents stay on v0.8.1 until the CTO rolls out. Going back
  is installing the previous release; classical channels never used the new
  code.
- Edge and control plane: the edge keeps verifying grant v1 unchanged and learns
  v2 in addition; the control plane stores additional bytes. Rollback order is
  the reverse of the rollout: agents, then control plane, then edge. ct-wrap
  channels stop working after it; nothing else changes.

Every host change is framed by the production smoke test (`prod-smoke.sh`):
green before, change, green after, otherwise back. Rollout to the core edge and
control plane happens only after a testbed run and with the CTO's
release, outside Praktikum hours.

### Which build is rolled out

Edge and control plane exist in two builds of the same commit. The image pipeline
(`.github/workflows/images.yml`) makes both from `docker/Dockerfile`; the build
argument `CT_FEATURES` is the only difference and accepts nothing but these two
values.

| image tag | `CT_FEATURES` | edge | control plane |
|---|---|---|---|
| `ct:sha-<short>` | empty | answers a join v2 with `len-oob`, as an edge before ct-wrap; grant v1 unchanged | no route under `/wrap/v1`, `/me/wrap` or `/portal/services`, no `wrap_*` table |
| `ct:sha-<short>-ctwrap` | `ct-wrap` | admits a grant v2 on a `legacy-forward` channel; grant v1 unchanged | serves those routes; creates the additive `wrap_*` tables at start |

Both builds run the complete test suite in CI (jobs `gate` and `gate-ct-wrap`), and
`scripts/ct-wrap-e2e/feature-matrix.py` fails if a test run could be the other
build. A running container says which build it is:
`cat /usr/local/share/ct/build-features` prints `none` or `ct-wrap`.

The order on the productive hosts, each step framed by `prod-smoke.sh` as above:

1. **Image gate, before any host is touched.** On a test node, against exactly the
   two images that are about to be rolled out (pulled, not rebuilt):

   ```bash
   CT_IMAGE_DEFAULT=ghcr.io/scimbe/cads-tunnel/ct:sha-<short> \
   CT_IMAGE_CTWRAP=ghcr.io/scimbe/cads-tunnel/ct:sha-<short>-ctwrap \
   CT_AGENT_OLD_BIN=/path/to/ct-agent-0.8.1 \
     scripts/ct-wrap-e2e/gates/image.sh
   ```

   It takes the binaries out of the images and runs them as the testbed: classical
   tunnel and classical channel on grant v1 with both images (the released agent
   v0.8.1 as one member), the profile closed on the first image, one command per
   side and G18 on the second. Every `RESULT IMAGE-...` line must be `GREEN`.
2. **`ct:sha-<short>`, control plane, then edge.** The build without the feature is
   what the merge alone changes on a host. Existing channels, the mesh and the
   Praktikum paths behave as on `main`; ct-wrap is not available yet
   (`ct-agent expose` against this control plane reports that it cannot publish, the
   answer being 404, and keeps trying; the code it prints opens nothing: `ct-agent
   wrap` ends without a session because the invitation is not there, and the edge
   refuses the join v2 as `len-oob`). This step separates "the merge broke something" from "the profile
   broke something".
3. **`ct:sha-<short>-ctwrap`, control plane, then edge.** The control plane creates
   the `wrap_*` tables at start and serves the routes of the profile; an edge
   of step 2 in front of it still refuses a join v2 as `len-oob`, so the
   in-between state fails closed. After the edge, `legacy-forward` channels can be
   created.

Going back: from step 3 to the image of step 2, edge first, then control plane (the
tables stay and are not read); from step 2 to the image that ran before. On
Kubernetes the image is set in `docker/deploy/k8s-icc/kustomization.yaml`
(`kustomize edit set image ct-testbed=ghcr.io/scimbe/cads-tunnel/ct:sha-<short>` or
`...:sha-<short>-ctwrap`).

`ct-client` has the feature too (profile `mesh-pq`, tunnels under `ct-e2e/1`). The
`ct-client` in `ct:sha-<short>` speaks the classic suite only; the one in the
`-ctwrap` image can be switched per tunnel with `CT_CLIENT_E2E`; without the
feature a value that asks for the hybrid suite is refused at start, not ignored.

### What changes for existing channels at the rollout

The agent of this delivery pins a newer `ct-common` than v0.8.1 did. Two things
change for a classical channel, with or without ct-wrap in use; both belong in
the release note of the agent release that carries ct-wrap.

- **The channel socket is bound dual-stack.** The channel dialer, and with it
  the shared socket of the relay-to-direct upgrade, binds `[::]:0` and falls
  back to `0.0.0.0:0` only on a host without IPv6 (CADS-Tunnel#1114). v0.8.1
  bound `0.0.0.0:0`. A local firewall rule that names the socket by address
  family has to allow both.
- **`CT_CHANNEL_REFLEXIVE_EDGE` as a host name is asked on every address, IPv4
  first.** v0.8.1 took the first answer of the socket's own family, which was
  always IPv4. On the dual-stack socket the same rule picked the AAAA answer; an
  edge whose `'W'` echo answers on IPv4 only then gave no reflexive address and
  the channel stayed on the relay. The agent now asks at most four addresses of
  the name in turn inside the same three seconds, IPv4 before IPv6
  (`reflexive_candidates`, ct-agent `native/src/channel_run/dialing.rs`). An
  `ip:port` value and the unset default behave as before.

Check after the rollout, on one upgraded pair per site: the agent log has no
line `no 'W' answer from`, and `ct-agent status` shows the pair on the direct
path where it was before.

## Monitoring

### Events

| event | emitted by | meaning | act |
|---|---|---|---|
| `pq_e2e_established` | both ends | a `ct-e2e/1` session exists; on `expose` only after the member confirmed the keys | none |
| `pq_refused` | the responder (`expose`) | it refused before any KEM operation; reason `no-preamble`, `unsupported-version`, `unsupported-suite` or `busy` | **alert on every one.** `no-preamble`: something classical dialled a ct-wrap channel. `busy`: the KEM gate is full; see below. |
| `pq_refused_by_peer` | the initiator (`wrap`) | the peer refused or closed without answering: it does not speak `ct-e2e/1` | check that the provider runs `expose` for this channel |
| `e2e_not_confirmed` | the responder | a message 1 arrived and the key confirmation did not: a replay, or an initiator without the member's ML-KEM key | a few are noise (broken connections). A steady rate from one source is an attack on that member's identity or a replay; look at the source. |

The names `pq_refused`, `pq_refused_by_peer` and `e2e_not_confirmed` and their
meaning are fixed in `crates/common/src/ctwrap/e2e.rs` (`E2eError::event_name`).
`pq_e2e_established` and the audit event per stream are emitted by the agent.

### Metrics

On the agent's `/metrics`:

| metric | watch for |
|---|---|
| `ct_e2e_handshake_total{suite}` | on a ct-wrap agent only `suite="ct-e2e/1"` may grow for ct-wrap channels |
| `ct_hop_kx_group{group}` | `X25519MLKEM768` is expected; a classical group means an old edge or a middlebox. Displayed only, not a condition of the commitment (N5). |
| streams, bytes, aborts per service | reaching the stream limit (default 16 per channel) |
| remaining grant lifetime | renew before it reaches zero; an expired grant ends the member with exit status 77 |
| `rekey_drain.forced_ends`, `rekey_drain.streams_reset` (in `status --json` of both sides, not on `/metrics`) | growth: connections outlive a key renewal by more than the drain limit; see [Rekey drain limit](#rekey-drain-limit) |

### Alarms worth having

1. Any `pq_refused`.
2. `e2e_not_confirmed` above a handful per hour from one source.
3. Revocation re-check unreadable for more than two intervals (the session will
   end at the grace period).
4. Stream limit reached.
5. Grant lifetime below your renewal lead time.
6. `expose` not running: open redemptions wait, and nobody can be confirmed.
7. `rekey_drain.forced_ends` growing: either raise the limit for that
   workload or make the client reconnect. The warning at 80 % in the log comes
   first.

### The KEM gate

`expose` decapsulates before it knows who is calling, so a gate limits
handshakes per source and in total per time window, and each handshake must
deliver its first message within 10 seconds. `pq_refused` with reason `busy`
means the gate refused. One source over its own limit does not use up the
others' quota. If legitimate members hit the limit, raise the per-source limit;
if the total is reached by many sources, you are being flooded, and the gate is
doing its work.

### What you cannot see

The PQ state shown in the portal is what the ends report (N10). The edge sees
ciphertext and metadata only (N9), and the handshake frames travel inside the
hop's TLS, so a capture on the wire does not show them. The proof that a
recording is useless without the ML-KEM keys is the recording test of the gate
suite (G3), run per release, not something to observe in operation.

## Fault finding

| symptom | likely cause | check |
|---|---|---|
| `wrap` waits at redemption | `expose` not running, or `--confirm` pending | `ct-agent expose members`, provider's service state |
| "manifest does not belong to the channel id of the invite code" | wrong or manipulated manifest delivered | compare fingerprints over another path; report to the operator |
| "manifest serial is older than the pinned one" | a replayed old manifest | as above |
| certificate error to the edge | edge CA changed, or interception on the hop | see "Edge CA change" |
| every session ends after about 90 s | control plane unreachable from that end | `CT_AGENT_CP_URL`, network, control-plane state |
| exit status 77 | own grant ended or revoked | `expose members`; renew or invite again |
| a long connection is reset some time after a key renewal (2 hours or 2 GiB by default); the log says `rekey-drain` | one side cannot renew keys in-band (older `ct-agent`, or `CT_REKEY_INBAND=off`) and the rekey drain limit was reached | update both sides; `status --json`, `rekey_drain`; see [Rekey drain limit](#rekey-drain-limit) |
| exit status 64 at the start, message names `rekey-drain-max-secs`, `CT_REKEY_DRAIN_MAX_BYTES` or `drain_max_secs` | a drain limit outside the allowed range, or an attempt to switch it off | correct the value in the place the message names |
| application times out after idle | idle limit of forward streams (N16) | keepalive of the profile or of the application |
| service sees only 127.0.0.1 | by design (N8) | use the audit event per stream for the member |
