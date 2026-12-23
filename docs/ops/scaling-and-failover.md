# Scaling and failover

What the code does today for (B1) several agents behind one token, (B2) splitting load
across hostnames, and (A4) a manual active/passive control plane. Everything here is derived
from the current edge and control-plane code; where something is **not** supported it says so.
Companion to [runbook.md](runbook.md) and [backup-restore.md](backup-restore.md). Tracking
issue: #860.

**Not built:** a second *active* edge (A3, active/active). Decision 2026-12-21: no second edge
host is built. A5, B3 and B4 remain open in #860. This deployment is one edge plus one control
plane; everything below works within that.

## B1 — Several agents on one token (HA origin, not load balancing)

Setup is the one in [Run redundant agents](runbook.md#run-redundant-agents-ha-origin-issue-8):
every agent for the tunnel shares **one identity** (same routing token and origin key), each
with its own join token, each pointing at its own origin replica.

What the edge does with them (`crates/edge/src/state.rs`, `serve.rs`):

- **Registry.** The edge keeps a list of live registrations per routing token, each with a
  monotonic id. The code enforces no per-token limit on the list length (only the edge's global connection caps).
- **Selection is "newest wins", not distribution.** Every new client stream goes to the most
  recently registered agent. Older agents receive **nothing** while the newest one is
  healthy. Adding agents adds availability, **not throughput**.
- **Failover.** The edge opens a stream to the newest agent with a 5 s timeout; on error or
  timeout it tries the next older one (`ct_edge_failovers_total` counts relays served by a
  non-newest agent). When an agent's connection drops, only its own registration is evicted;
  the tunnel stays up while at least one remains. Streams already in flight on a dead agent
  are lost; new ones fail over.
- **Reconnect side effect.** A restarted or reconnecting agent becomes the newest and takes
  all new traffic back immediately. There is no sticky behaviour and no "primary" setting.
- **TCP-fallback agents** (UDP blocked) are consulted *before* QUIC agents: a parked fallback
  agent takes the client if one is available (oldest parked first); otherwise the newest QUIC
  agent serves. If agents of one token are split across both transports, the fallback ones
  win while they are parked.
- **Different hosts.** Registrations from a different source IP are admitted but counted
  (reason `duplicate_holder` in the edge's agent-key metrics); whichever host registered last serves. A stale host
  that reconnects last silently takes the tunnel over, so alert on that counter.
- **Agent key.** All agents must present the same origin key. On a tunnel in agent-key
  `Enforce` mode (`CT_EDGE_AGENT_KEY_MODE`, see runbook) a registration with a different key is
  refused; in the default `Log` mode it is only counted.

Consequences for the origin replicas:

- They must be **interchangeable** (stateless or sharing state): any request may land on any
  replica after a failover, including mid-session.
- Not supported: weighted, round-robin or least-connections balancing across agents, session
  stickiness, or health-based demotion beyond "connection dropped / `open_bi` timed out". If
  you need to spread load, use B2 below, or put a balancer *in front of the origin replicas*
  and run one agent against it.

Check: `ct_edge_active_agents` (registrations, redundant agents counted) minus
`ct_edge_active_tunnels` (distinct tokens) is the number of standby registrations. With
`CT_EDGE_TRACE=1` the edge logs `agent 2/2` when it fails over. `scripts/redundancy-smoke.sh`
exercises the whole path.

## B2 — Sharding across hostnames

One hostname maps to exactly one routing token at the edge (a second token trying to bind the
same hostname is refused), and the control plane stores one hostname per tunnel. So to split
load, give each shard its own tunnel and hostname and send clients to different names:

1. Create one tunnel per shard, each with its own hostname, e.g. `a.app.example.com`,
   `b.app.example.com`. Self-serve: the portal (`POST /portal/tunnels` flow, authorizes the
   hostname automatically). Operator/headless: mint a join token with `POST /enroll/issue`
   and authorize the hostname through the control plane (`POST /registry/authorize-host/<host>`,
   or `scripts/authorize-pipeline.sh`; see
   [Authorize a new pipeline hostname](runbook.md#authorize-a-new-pipeline-hostname-headless-agents-214)).
   Never call the edge's own `/admin/authorize-host` directly — only the control-plane path
   records the ownership that survives an edge restart.
2. Run one agent (or an HA group per B1) per shard with `CT_AGENT_HOSTNAME=<shard host>` and
   that shard's routing token.
3. DNS: point every shard name at the edge. With a wildcard record (`*.app.example.com` →
   edge) no per-shard DNS change is needed; otherwise add one record per shard.
4. TLS: the hostname needs a certificate path — either the shared wildcard front-door
   certificate, or a per-hostname certificate on the origin (see the runbook's certificate
   sections). Each shard is an independent tunnel for rotation, revocation and metering.
5. Splitting traffic *between* shards (by user, tenant, path) is the application's job:
   the platform does not hash or round-robin across hostnames. DNS round-robin over several
   names only works if the clients resolve one name to several A records, which the edge does
   not provide — each hostname resolves to one edge.

Limit: with one edge, sharding spreads work across agents and origins but **not** across edge
capacity. The edge's global caps still apply to all shards together
(`CT_EDGE_MAX_CONNECTIONS`, default 8192; per-listener caps in the runbook; per-token
rendezvous limit `CT_EDGE_RENDEZVOUS_MAX_PER_MIN`, default 600). Scaling the edge itself would
need A3, which is not built.

## A4 — Control plane active/passive, manual failover

### What the control plane holds

- `control-plane.db` — SQLite (WAL) at `CT_CONTROL_PLANE_DB` (`/data/control-plane.db`, volume
  `cpdata`): tunnels, enrollment, credits, hostname ownership registry (edge-mesh), channel
  registry, admin audit log.
- Host-side files outside the database: `docker/deploy/.env` (all secrets, including the admin
  token shared with the edge) and the BYO certificate directory.
- In the self-host stack the control plane, the edge (`CT_EDGE_CP_URL` is the internal
  `http://control-plane:8090`), and Keycloak are **one compose project**. The edge CA lives in
  the `shared` volume. The existing backup and restore scripts therefore cover the **whole
  stack**, and so does this failover: the standby is a standby for the full stack, not for the
  control plane alone. Everything is in the nightly snapshot — see
  [backup-restore.md](backup-restore.md); this runbook does not repeat it.

### What the edge does while the control plane is down

Derived from the code, not measured end to end:

- **Keeps working:** established agent registrations, hostname routes and relays are held in
  edge memory; the data path does not call the control plane per request. Established tunnels
  continue; agents that reconnect during the outage can still bind hostnames already
  authorized in edge memory.
- **Stops working:** portal, enrollment (new agents cannot onboard), hostname authorization
  changes, revocation pushes, billing/payment webhooks, certificate-admission work.
- **Agent-fabric channels:** new joins need the control plane to authorize membership. A
  failed lookup is refused (fail closed) unless the same holder was resolved successfully a
  few seconds earlier (short cache). Live channel splices are not cut by an outage.
- **Edge heartbeat/registry calls** are fail-soft: they log and retry, they never crash the
  edge.
- **Do not restart the edge during an outage.** On boot it replays hostname authorizations
  and revoked tokens from the control plane. If that is unreachable it retries with backoff
  but starts with an empty view: Browser-Plane hostnames do not route, and an already-revoked
  token could re-register until the fetch succeeds. Restart the edge only after the control
  plane is answering again.
- The edge reads `CT_EDGE_CP_URL` only at start. Moving the control plane to a new address
  therefore needs an edge restart unless the name or address stays the same — which is why
  the whole-stack standby below (edge and control plane move together) is the supported shape.

### Prepare the passive host (once, and keep it current)

1. Docker, git, gpg installed; the repository cloned; host sizing equal to the primary.
2. The backup passphrase on the standby, out of band (never in the backup repository), and
   read access to the backup repository. The restore script's defaults are host-specific;
   set `CADS_BACKUP_REPO`, `CADS_BACKUP_PASSFILE`, `CADS_TUNNEL_SRC`, `CADS_CERT_PARENT` and
   `CADS_RESTORE_WORK` for this host.
3. Any compose overlays that live outside the repository (`CT_COMPOSE_SITE_OVERLAYS`, see
   [Restore and host-local compose overlays](runbook.md#restore-and-host-local-compose-overlays))
   copied over; they are not in the snapshot.
4. Firewall and ports equal to the primary (4433, 443, channel ports as deployed).
5. DNS TTL for the public names (portal zone, wildcard or per-tunnel hostnames, the name
   agents use for `CT_AGENT_EDGE`) lowered to 60–300 s **in advance**, and agents configured
   with a **hostname**, not an IP literal, for the edge. Agents with an IP literal need
   reconfiguration after a failover.
6. Rehearse: `./scripts/restore-selfhost.sh --list` and `--dry-run` on the standby on a
   schedule (decrypts and checks the newest snapshot, changes nothing). On the primary,
   `./scripts/backup-verify.sh` (exit 0 = restorable) already runs daily.
7. **Leave the standby stack stopped.** Never run both stacks against the same public names:
   two control planes diverge in SQLite and there is no merge.

### Failover

1. **Fence the old host.** `docker compose ... down` with the host's compose file set
   (`scripts/compose-files.sh --frontdoor --sso` prints it), or power it off. If it is
   unreachable, cut its network or DNS so it cannot return and serve the old database.
2. **Restore on the standby:**
   ```bash
   ./scripts/restore-selfhost.sh --list              # pick the newest snapshot
   ./scripts/restore-selfhost.sh --dry-run           # decrypt + verify, nothing changes
   ./scripts/restore-selfhost.sh                     # newest snapshot (or pass a timestamp)
   ```
   The script checks out the source commit the snapshot came from, restores secrets,
   certificates and volumes (including the edge CA, so pinned agents and clients keep
   trusting it), deploys with `--frontdoor --sso --skip-cert`, then replays the control-plane
   database and Keycloak, and waits for `/readyz`. It exits non-zero if the control plane
   cannot open the restored database. Images are tagged from the commit
   (`main-<short sha>`), never `latest`.
3. **Redirect traffic:** change the public DNS records to the standby's address. If the edge
   certificate's SANs contained the old host's name only, add the new names with
   `CT_EDGE_EXTRA_SANS` in `.env` and restart the edge **after** the control plane is ready.
4. **Verify** (below). Then announce the failover: sessions that existed at snapshot time
   but not since are gone (see data loss).

### Data loss window

Everything written to the control plane after the snapshot is lost: tunnels created,
credits spent, hostname authorizations and enrollments since then, plus Keycloak changes. The
window equals the backup interval — the default cron is nightly (03:17 UTC), so **up to about
a day**. A shorter window means running `backup-selfhost.sh` more often; note the repository
keeps only the last 7 snapshots, so hourly runs keep seven hours of history. Tunnels created before the snapshot are in the restored database, so their agents
reconnect without re-enrollment; tunnels created after it must be re-created.

### Verify

- Control plane: `GET /readyz` returns 200 (the restore script already checks it);
  `GET /status` shows `tunnels` and `agents` plausible against the old host.
- Edge: `curl` the edge's metrics endpoint (`CT_EDGE_METRICS_LISTEN`) and watch
  `ct_edge_active_agents` and `ct_edge_active_tunnels` climb back to the pre-failover values
  as agents reconnect (typically within a minute or two; `ct_edge_registrations_total`
  grows alongside). A value that stays low points at agents with a stale address or
  untrusted CA, not at the control plane.
- Public hostnames: `curl -I https://<hostname>/` for each tunnel returns the origin's
  response with the expected certificate.
- `./scripts/edge-watch.sh` and the daily `backup-verify.sh` return to green on the new host;
  re-enable the backup cron there.

### Failback

Treat it as a second failover in the other direction, never as "start the old host again".
After the old host is repaired: keep it stopped, take a fresh snapshot on the active (new)
host, restore that snapshot on the old host with the same steps, move DNS back, and stop the
now-passive host. Data written on the old host after the failover point does not exist
anywhere else; if the old host was fenced as above there is none.

### Not covered

No automatic failure detection or promotion, no replication between hosts (the snapshot is
the only copy path), no shared virtual address, and no way to run two control planes at the
same time. A second active edge (A3) is not built (decision 2026-12-21).
