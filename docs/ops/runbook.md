# Operations runbook

How to deploy, operate, and respond to incidents for a CADS Tunnel deployment.
Commands assume the repo root.

## Deploy

### Self-host (Docker Compose)

```bash
cp docker/deploy/.env.example docker/deploy/.env   # then edit secrets
docker compose -f docker/deploy/compose.selfhost.yml --env-file docker/deploy/.env up --build -d
```

> **Image tag (required).** The compose files tag the locally built images as
> `ct-testbed:${CT_TESTBED_TAG}` and refuse to run without it (never `latest`).
> `scripts/deploy-selfhost.sh` derives `main-<short git sha>`; for manual `docker compose`
> calls set `CT_TESTBED_TAG` in `docker/deploy/.env` (or export it). Guard:
> `scripts/check-pinned-images.py`.

Brings up the control plane (durable `cpdata` volume) and one edge, both with
`restart: unless-stopped` and a `/readyz` healthcheck. The base stack publishes
the **mesh-plane relay on `:4433`** and the **Agent-Fabric channel
rendezvous/relay on `:4435`/`:4436`** (all udp+tcp), plus metrics on `:9600` — but
**no `:443`**. The channel-broker ports are mapped but the edge only binds them
once `CT_EDGE_ADMIN_TOKEN` is set (#100/#105), so they sit idle until then. Add the
overlays below for the public-facing planes.

**Scripted end-to-end** (recommended): `./scripts/deploy-selfhost.sh --frontdoor
[--sso] [--help-site]` handles Docker install, `.env` generation, a Let's
Encrypt cert per public hostname (via `acme.sh` + deSEC DNS-01, see
[dns01-desec.md](../dns01-desec.md)), the `compose up` below, and — with
`--sso`/`--help-site` — the SSO and help-demo overlays further down this
section too, all in one idempotent, re-runnable command. `--help` for every
flag. The manual steps below are what it automates; read them for the *why*,
run the script for the *how*.

**The script can refuse to run, on purpose.** Some safeguards live only in the environment of
the deploy *call*, not in `.env`, so re-running without them recreates the container without
the safeguard — the deployment looks identical, comes up healthy, and is quietly less
protected. That happened three times in one night before the check existed. Now the script
compares the running stack against what this call would set and stops if a safeguard would be
lost:

```
! CT_EDGE_ADMIN_TOKEN is armed on the running stack, and this deploy would leave it unset
error: refusing to disarm a safeguard that is currently armed. Re-run with the variable(s)
       set, e.g.  CT_EDGE_REQUIRE_ATTESTED_ENDPOINT=1 ./scripts/deploy-selfhost.sh …
       or, if turning it off is really intended, pass --allow-security-downgrade.
```

The watched set is **derived from the compose files this call uses**, not a list in the
script — a switch added to a compose file is watched the day it is added. Only the
*disarming* direction stops the deploy; arming something never does, and a stack that was
already unarmed stays that way without complaint. Values are never printed: one of them is a
secret, and the answer an operator needs is on/off.

Two things it deliberately does **not** cover, both because there is nothing running to
compare against: the **first** deploy on a fresh host, and `--fresh`. Put the switches you
want permanently into `docker/deploy/.env` — that is what survives both.

**Overlays are chosen for you, and one is keyed off `.env`.** `--frontdoor`, `--sso` and
`--help-site` add their compose files; `compose.relay.yml` is included automatically whenever
`CT_RELAY_NODE_PEER` is set in `.env`. That auto-include exists because the relay-gate overlay
used to be applied by hand, so every scripted redeploy silently dropped it and the gate then
answered every NAT'd channel member with "relay gate not configured" while the rest of the
edge looked perfectly healthy (live incident 2026-08-13). **A new overlay belongs in the
script the same way — never applied by hand.**

**Optional `:443` front door** (`compose.frontdoor.yml`, #60) — publishes one
`:443` that serves the **Portal landing page**, **Browser-Plane subdomains**
(`help.<zone>`), the tunnel data-plane relay, and the **Agent-Fabric channel
fallback** (ALPN `ct-edge-channel`) for members whose network blocks the
`:4435`/`:4436` channel ports (#106), all SNI/ALPN-multiplexed, plus a
redirect-only `:80` that 308-bounces plain `http://<zone>/` to `https` (#66). The
channel fallback has a second, low-visibility route to the same broker for members
behind DPI that drops the distinctive `ct-edge-channel` ALPN: SNI
`edge-cdn.invalid` with an ordinary `h2` ALPN, so the handshake looks like any
other HTTPS connection on the wire. That hostname is an RFC 2606 `.invalid` name —
never resolved via DNS, identical on every deployment, and impossible to collide
with a real tunnel or terminate host. Point
the Portal hostname's DNS at the edge, get a BYO cert for it (LE via deSEC DNS-01),
then set these in `.env`:

```dotenv
PORTAL_PUBLIC_HOST=bunsenbrenner.org
PORTAL_CERT_DIR=/etc/ct/certs/portal    # holds fullchain.pem + privkey.pem
CT_EDGE_ADMIN_TOKEN=<64-hex, generated>  # same value used by both edge + control plane
```

```bash
docker compose -f docker/deploy/compose.selfhost.yml \
  -f docker/deploy/compose.frontdoor.yml \
  --env-file docker/deploy/.env up --build -d
```

`https://<PORTAL_PUBLIC_HOST>/` then serves the operator page, `/portal` the
customer portal, and `help.<zone>` (a bound Browser-Plane tunnel) passes through;
plain `http://<PORTAL_PUBLIC_HOST>/` 308-redirects to the `https` URL.

**Optional SSO overlay** — add a real Keycloak login to the portal with
`docker/deploy/compose.sso.yml` (a Keycloak IdP + `CT_OIDC_*`; Keycloak itself is
served via the front door on `auth.<zone>`, #48). Stack it **on top of** the front
door: `-f compose.selfhost.yml -f compose.frontdoor.yml -f compose.sso.yml`. See
the [Keycloak SSO runbook](../deploy/keycloak-sso.md). The base stack runs
unchanged without either overlay.

**Optional edge address pin** — `docker/deploy/compose.edge-pin.yml` keeps the edge on
fixed container addresses when it is re-created. Without it, a re-created edge may get a
new address on the default network, and agents that resolve the edge only once at start
(ct-agent before 0.7.37) lose it silently. Use it only on a host that runs
`compose.relay.yml` (it pins the `relay_internal` address too), and load it with `-f`
alongside the base files; it is never loaded by default and `deploy-selfhost.sh` does not
use it. Set both `CT_EDGE_IPV4_DEFAULT` and `CT_EDGE_IPV4_RELAY` (no defaults; copy them
from `docker inspect` of the running edge before the first use). Both networks must already
exist with a subnet that contains these addresses.

**Values that name an operator have no default (AP-07).** A deployment that forgot one must stop and say which, not
fall back to somebody else's domain, mailbox, IP or backup repository. `scripts/check-provider-neutral.py` is red when
one comes back as a default.

| value | where it is read | when it is required |
|---|---|---|
| `PORTAL_PUBLIC_HOST` | `deploy-selfhost.sh`, `issue-wildcard-cert.sh`, `authorize-pipeline.sh` | `--frontdoor`; kept in `docker/deploy/.env` |
| `CT_CP_DNS_EDGE_IP` | `compose.selfhost.yml`, `deploy-selfhost.sh` | `--frontdoor`; kept in `.env` (the edge's public IP, the target of auto-created tunnel hostnames) |
| `ACME_EMAIL` | `deploy-selfhost.sh`, `issue-wildcard-cert.sh`, `authorize-pipeline.sh` | whenever a certificate is issued (not with `--skip-cert`); kept in `.env` |
| `CT_CHANNEL_BROKER` | control plane (`main.rs`) | when `CT_BRIDGE_HOLDER_KEY`/`CT_BRIDGE_NOISE_KEY` are set; unset, the log names it and the bridge dialer stays off |
| `CADS_BACKUP_REPO` | `backup-selfhost.sh`, `backup-verify.sh`, `backup-freshness-check.sh` (environment, else `docker/deploy/.env`); `restore-selfhost.sh` (environment only: an empty machine has no `.env`) | always for a push, a check and a restore |
| `CADS_RECOVERY_TO` | `backup-verify.sh`, `backup-freshness-check.sh`, `edge-watch.sh`, `mail-recovery-bundle.sh` (environment, else `.env`) | the recipient of alarms; without it an alarm stays in the log |
| `KC_SMTP_HOST`, `KC_SMTP_USER` | `compose.sso.yml` | Keycloak profile; the sender defaults to `no-reply@<PORTAL_PUBLIC_HOST>` |

`edge-watch.sh` takes its zone from `CT_WATCH_ZONE`, else `PORTAL_PUBLIC_HOST` of the `.env`; `keycloak-theme-cache-check.sh`
takes the realm from `KC`, else `auth.<PORTAL_PUBLIC_HOST>`. **Put the values in `docker/deploy/.env`**: the scripts read them
from there when the environment lacks them, so no crontab has to change.

The paths `CADS_BACKUP_PASSFILE` (`~/.config/cads-backup/passphrase`), `CADS_TUNNEL_SRC` (the checkout the script lives
in), `CADS_CERT_DIRS` (`~/ct-certs`) and `CADS_CERT_PARENT` (`~`) now follow the invoking user instead of a fixed
`/home/<name>`; a host that kept the old layout sets them explicitly.

**Before this reaches an existing installation, run the pre-flight — it is the first step:**
`scripts/check-operator-values.sh` (read-only; it prints every missing value for the profile of
`docker/deploy/.env` and exits 1 if any is missing; `--skip-cert` for a deploy without certificates, `--with-env` to count
the calling shell). Enter what it names into `.env` (`CT_CHANNEL_BROKER` is read by the control plane from the
environment the compose file forwards), run it again until it prints "nichts fehlt", then roll out. Snapshots taken before
this change lack `CT_CP_DNS_EDGE_IP` in their `deploy.env`: `restore-selfhost.sh` checks that before it stops anything and
names the value; pass it as an environment variable for that restore.

**Backup and restore per profile.** The Keycloak dump belongs to a snapshot only when the deployment runs Keycloak:
`backup-selfhost.sh` records `"keycloak": true|false` in `MANIFEST.json`, `backup-verify.sh` and `restore-selfhost.sh`
follow it, and a manifest without the field (older snapshots) still demands the dump. A deployment whose `.env` configures
Keycloak but whose database container is gone is refused, not backed up without its accounts.

**Certificates without a third-party service (AP-34).** Two variables replace the two outside services of the
default setup; either can be used alone.

- `CT_CP_DNS01_SELFHOSTED_LISTEN=<host:port>` (optionally `CT_CP_DNS01_STORE_PATH=<file>` so a record survives a restart)
  makes the control plane answer the CA's `_acme-challenge` TXT queries itself, over UDP and TCP, and publish challenge
  records there instead of at deSEC. It wins over `DESEC_TOKEN` when both are set. The port is bound at start; if it is
  taken or needs a privilege, the log says so and DNS-01 publishing stays **off** (the challenge routes do not exist).
  What the operator must still arrange: the zone's NS record (or a CNAME of `_acme-challenge.<host>` into a zone served here)
  has to lead the CA's validator to this address, and the container's port has to be published (`compose.selfhost.yml` does
  not publish one). The automatic A records for tunnel hostnames are a separate deSEC feature and stay as they are.
- `CT_CP_ACME_INTERNAL_DIRECTORY=<directory URL>` makes the operator's own ACME authority the **only** CA new hostnames
  are assigned to (`https://`, or `http://` to a loopback host; no EAB). A value that cannot be used assigns no CA at all
  and the log names the variable; it never falls back to a public CA. Its certificates are trusted only by clients that
  carry that authority's root: use it for a deployment whose clients do, not for browsers outside it. Hostnames assigned
  before the switch keep their CA (`assigned_ca` is permanent).

Proof (lab): a real ACME client (certbot) obtained a certificate from a real ACME server (Pebble) in a docker network
without a route out, the challenge going through the control plane's router into its own DNS responder, which Pebble
queried. It is the ignored test `internal_acme_issuance_without_internet` in `crates/control-plane/src/dns01_challenge.rs`
(its doc comment says how to run the test binary on a host with docker).

### Hosted (Kubernetes)

Before `apply`, create the two out-of-band Secrets the base needs (never
committed — see `docker/deploy/k8s/kustomization.yaml`'s header for details):

```bash
kubectl -n ct-system create secret generic ct-edge-admin-token \
  --from-literal=token="$(openssl rand -hex 32)"
# ct-edge-portal-tls (tls.crt/tls.key) is auto-created by edge-certificate.yaml
# if you run cert-manager with a DNS-01 ClusterIssuer configured; otherwise
# create it yourself the same way as above (`kubectl create secret tls ...`).
```

```bash
kubectl kustomize docker/deploy/k8s   # review
kubectl apply -k docker/deploy/k8s
```

Deploys into namespace `ct-system`: control plane (PVC-backed, liveness/readiness
probes) and edge (LoadBalancer UDP+TCP+the front door — see below). Also update
`edge-config.yaml`'s `CT_EDGE_PORTAL_HOST` and `control-plane-config.yaml`'s
`CT_PORTAL_BASE_URL`/`CT_OIDC_ISSUER` placeholders with your real values first.

**Front door (#309)**: the edge runs the SAME unified `:443` front door as the
self-host compose deployment (`compose.frontdoor.yml`, ADR-0019) — it is the
sole public TLS-terminating entry point for the Portal, reverse-proxying to
`ct-control-plane:8090` in-cluster. This **replaced** a separate TLS-terminating
`Ingress` (`control-plane-ingress.yaml`) that used to do this job; that file is
kept in the directory as a documented, opt-in alternative (see its header) for
operators who'd rather use a conventional `ingress-nginx` + `cert-manager`
HTTP-01 setup instead of the edge's own `:443` mux — but not both at once for
the same hostname. The edge Service also publishes the Agent-Fabric channel
broker (`4435`/`4436`, UDP+TCP) and keeps its admin API (`9601`) cluster-internal
only (`ct-edge-admin`, a separate `ClusterIP` Service, not on the public
LoadBalancer — mirroring the self-host stack's loopback-only publish of the
same port).

**Deliberately out of scope (#309)**: Keycloak/OIDC login — there is no
Keycloak Deployment/Service in this kustomize base yet, so `CT_EDGE_AUTH_*` and
`CT_OIDC_CLIENT_*` are left unset rather than half-wired against infrastructure
that doesn't exist. `CT_OIDC_ISSUER` alone (already present) only enables
JWKS-verified `/me/*` for bearer tokens minted elsewhere; it does not turn on
browser login. A follow-up should add a Keycloak k8s Deployment (mirroring
`compose.sso.yml`'s Postgres-backed setup) before wiring the rest.

## Configuration

| Variable | Component | Purpose |
|----------|-----------|---------|
| `CT_CONTROL_PLANE_LISTEN` | control plane | bind address (default `0.0.0.0:8090`) |
| `CT_CONTROL_PLANE_DB` | control plane | SQLite path (put it on durable storage) |
| `CT_CP_SHUTDOWN_GRACE_SECS` | control plane | on SIGTERM/Ctrl-C, how long (seconds) in-flight HTTP requests are given to finish before the process force-exits regardless; **default 30** (#400). Stops accepting new connections immediately; a stuck/slow request past this bound is cut off rather than hanging shutdown forever |
| `CT_CP_ADMIN_AUDIT_RETENTION_DAYS` | control plane | opt-in retention window for `admin_audit_log`: the hourly retention sweep deletes entries older than this many days. **Unset/`0` = keep forever** (default). The same sweep always ages out `acme_issuance_log` (>30 d), consumed/expired claim invites (>30 d past), and runs a daily `wal_checkpoint(TRUNCATE)` + `PRAGMA optimize`; `token_issuances` (paid-token records) is never pruned (#775) |
| `CT_OIDC_ISSUER` | control plane | Keycloak realm issuer URL; **alone** enables OIDC — the realm JWKS is fetched at startup to mount `/me/*` (#42) |
| `CT_OIDC_PUBKEY_PATH` | control plane | PEM of the realm's RSA public key; an **offline override** of the JWKS fetch (takes precedence when set) |
| `CT_OIDC_ACCESS_AUD` | control plane | **opt-in** access-token `aud` enforcement for `/me/*` (#82); set to your realm's field-checked access-token audience so a token whose `aud` omits it is rejected. Unset ⇒ audience not checked |
| `CT_OIDC_CLIENT_AUD` | control plane | per-client access-token `aud` rules for `/me/*`, `client=audience[,…]`; **default `cads-mobile=ct-api`** (the mobile app holds one token per resource server, so a token issued for the My Daily Idea wrapper — `aud: mydailyidea-api` — is refused here, RFC 9700 §2.3). Needs the optional client scope `ct-api` (audience mapper `ct-api`) on `cads-mobile` before the app is used; `off` disables; a malformed value stops the boot. Tokens of other clients are unaffected |
| `CT_OIDC_AUTHORIZE_URL` / `CT_OIDC_TOKEN_URL` | control plane | Portal OIDC endpoints (`PortalOidc`); both **derived from `CT_OIDC_ISSUER`** (`<issuer>/protocol/openid-connect/{auth,token}`, the Keycloak layout) when unset, so a Keycloak deployment never needs either. Set explicitly only against an IdP with a non-Keycloak endpoint layout |
| `CT_PAYMENT_WEBHOOK_SECRET` | control plane | provider webhook signing secret (unset ⇒ payment disabled) |
| `CT_PADDLE_WEBHOOK_SECRET` | control plane | Paddle webhook signing secret for `POST /webhooks/paddle`. That path confirms **plan purchases only**: the transaction must contain the plan's `CT_PRICING_<TIER>_PADDLE_PRICE_ID` and the intent must carry exactly `CT_PRICING_<TIER>_CREDITS`, otherwise `422` (#818). Portal top-ups (`/portal/account/credits`) are confirmed via `/payment/webhook` (`CT_PAYMENT_WEBHOOK_SECRET`), never via Paddle. Don't change a tier's credits while checkouts for it are still open |
| `CT_PORTAL_SESSION_KEY` | control plane | **HMAC key for the portal session cookie** (#294) — a *distinct* secret from the webhook one above, since that one is shared with an external payment provider; unset ⇒ a random key is generated at boot, so portal sessions just don't survive a restart until it's set |
| `CT_PORTAL_SESSION_KEY_PREVIOUS` | control plane | #862: the OLD session key during a rotation, accepted for verifying existing cookies only, never used to sign. Unset/empty/equal to the current key = no rotation; set without `CT_PORTAL_SESSION_KEY` refuses startup. See "Rotating the shared secrets without downtime" |
| `CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS` / `CT_EDGE_ADMIN_TOKEN_PREVIOUS` | control plane / edge | #862: the OLD 64-hex admin token during a rotation, accepted for verification only, never sent. Unset/empty/equal to the current token = no rotation; malformed, or set without a valid current token, refuses startup. Compose maps `CT_EDGE_ADMIN_TOKEN_PREVIOUS` onto both |
| `CT_ADMIN_SUPER_EMAIL` | control plane | ADR-0025 — the one Google account allowed to reach the admin console and manage other admins. **Required, fail-closed**: the process refuses to start without it, same posture as `CT_EDGE_ADMIN_TOKEN` — unlike most vars in this table, there is no "unset ⇒ feature off" option here |
| `CT_CP_UNAUTH_WRITE_PER_MIN` | control plane | **opt-in** per-IP rate cap on the unauthenticated DB-writer endpoints, bounding disk-DoS from a single address (#87); positive integer ⇒ on, unset ⇒ off. The address is the client's when [the edge hands it over](#the-client-address-toward-the-control-plane), else the edge's (then it is one bucket for everybody); IPv6 counts per /64. Size it for the largest network behind one address, not for one user: `600` fits a university network of a few hundred users |
| `CT_CP_CLIENT_ADDR` / `CT_EDGE_CLIENT_ADDR_TO_CP` | control plane / edge | the client's source address on the edge → control-plane hop, **off by default** (`proxy-v2`, also `1`/`on`/`true` ⇒ on; `0`/`off`/`false`/unset ⇒ off; anything else is treated as off and logged). See [the client address toward the control plane](#the-client-address-toward-the-control-plane) |
| `CT_EDGE_HOST_SOURCE_ALLOW` | edge | hostnames whose browser connections are relayed only from named source networks, `host=cidr,cidr;host=cidr` (e.g. `app.example.test=198.51.100.0/24`). Unset ⇒ no restriction; hostnames not listed are untouched. Checked on the TCP source address; a client behind a proxy or VPN counts with that exit's address. A network that does not parse admits nobody, and a restricted hostname is refused over the mesh relay, which does not know the client. Logged at start |
| `CT_CP_EDGE_ADMIN_TOKEN` | control plane | **required for multi-edge** 64-hex shared admin token. **Unset ⇒ the edge-mesh routes `/internal/edges/*` are not mounted at all (404) and the control plane logs `ERROR #934` at startup (#934)**; it gates the machine/operator writer endpoints (`/enroll/issue`, `/registry/register`, `POST /registry/agents`, `/accounts/open`, `/payment/intent`, `/billing/issue`, `/bootstrap/mint`) (#87/#90/#161); unset ⇒ those routes stay open (dev/back-compat). Reads, customer `/me/*`, and the portal are unaffected. The front-door overlay sets it from `CT_EDGE_ADMIN_TOKEN`, so the edge and control plane share one value |
| `CT_BRIDGE_HOLDER_KEY` / `CT_BRIDGE_NOISE_KEY` | control plane | Agent-bridges-v2 — this deployment's own shared identity for dialing a tunnel owner's agent (over the platform's own channel broker) on their behalf, from the portal's "Agent bridges" page. 64 hex chars each (`openssl rand -hex 32` twice). **Optional, graceful** — unlike `CT_ADMIN_SUPER_EMAIL` above, unset or malformed just disables the dialer (the two Agent-bridges portal routes 503 clearly); it does **not** stop the process from booting |
| `CT_CP_AGENT_BINDING_ISSUER_KEY` / `CT_CP_AGENT_BINDING_ISSUER_PUBKEY_PREVIOUS` | control plane | scimbe/ct-agent#524 — the key that signs agent-key bindings (64 hex, `openssl rand -hex 32`; lives in `.env` and so in the backup snapshot with every other key). **Optional, graceful**: unset ⇒ the enrolment endpoints (`/agent-key/*`) are not mounted and agents keep registering as before. Edges with `CT_EDGE_CP_URL` fetch the public key and the per-tunnel reset floors from `/internal/agent-key/state` (every 30 s and at boot), so no edge restart is needed; `CT_EDGE_AGENT_BINDING_ISSUER_PUBKEYS` still works and is merged. To rotate the issuer key: set `…_PUBKEY_PREVIOUS` to the old public key, replace `…_KEY`, restart the control plane, remove the previous key after 14 days (the binding lifetime). Nothing is enforced until a tunnel is on the edge's enforce list (`CT_EDGE_AGENT_KEY_ENFORCE_FILE`); the default stays `log`. The owner's reset is on the tunnel's "Agent key" page and is audited as `agent_key_reset` `CT_CP_AGENT_BINDING_LIFETIME_SECS` (optional, 60 s to 30 days, default 14 days; agents renew at five sevenths of it) sets how long a binding lives. Edge side: `CT_EDGE_AGENT_KEY_STATE_FILE` (optional, a path on the edge's persistent volume) keeps the last issuer keys and floors the edge fetched, so an edge restart while the control plane is down does not lose them; the note key is pinned on first contact in `<file>.pin`, and `CT_EDGE_AGENT_KEY_ACCEPT_DB` (`<database id>:<note key>`, hex) is how an operator accepts a control plane rebuilt on purpose (see "After a restore: agent keys"). |
| `CT_CHANNEL_BROKER` | control plane | Agent-bridges-v2 — `host:port` of the Agent-Fabric channel broker the bridge dialer above connects through; unset ⇒ defaults to this deployment's own production broker address (`bunsenbrenner.org:4435`) — not a secret, override only for a different/self-hosted broker |
| `CT_PORTAL_BASE_URL` | control plane | public base URL embedded in the customer install one-liner (`/portal/tunnels/{id}/install`), e.g. `https://<zone>`; **unset ⇒ silently defaults to `https://localhost`** (warned at startup, #68). The front-door overlay wires it from `PORTAL_PUBLIC_HOST` |
| `CT_RELEASE_BASE` | control plane | base URL the served `/install.sh` + `/install.ps1` scripts download the `ct-agent` binary from (#75); unset ⇒ GitHub Releases `latest/download`. Point at a mirror or pinned tag to override |
| `CT_EDGE_LISTEN` | edge | bind address (default `0.0.0.0:4433`) |
| `CT_EDGE_POW_DIFFICULTY` | edge | rendezvous PoW cost |
| `CT_EDGE_RENDEZVOUS_MAX_PER_MIN` | edge | per-token rendezvous rate limit (rendezvous attempts per routing token per minute); **on by default at 600/min** (#95) — set a positive value to tune, or `0`/`off` to disable (#86/#95) |
| `CT_EDGE_MAX_CONNECTIONS` | edge | cap on concurrent connections, shared globally across the QUIC + TCP accept loops; **on by default at 8192** (#95) — set a positive value to tune, or `0`/`off` to disable (#86/#95) |
| `CT_EDGE_JOIN_REJECT_THROTTLE` | edge | repeat channel-join refusal guard (aggregated log + tarpit): **on by default**; `0`/`off`/`false`/`no` restores one log line per refusal and no delays |
| `CT_EDGE_JOIN_REJECT_AFTER` | edge | the N-th *consecutive identical* refusal (same peer IP — IPv6 per /64 —, channel and reason) is the first one whose answer is delayed; default `5`, range 1–1000. A different reason, a success for that peer+channel, or `CT_EDGE_JOIN_REJECT_QUIET_SECS` of quiet restarts the count |
| `CT_EDGE_JOIN_REJECT_DELAY_BASE_MS` | edge | first tarpit delay (at the N-th refusal), doubling per further refusal; default `500` |
| `CT_EDGE_JOIN_REJECT_DELAY_MAX_MS` | edge | cap of that backoff; default `10000`, **hard ceiling 10000** (below the 15 s admission budgets of edge and ct-agent) and never more than what is left of the join timeout |
| `CT_EDGE_JOIN_REJECT_QUIET_SECS` | edge | a key with no refusal for this long starts at zero again; default `600` |
| `CT_EDGE_JOIN_REJECT_MAX_KEYS` | edge | capacity of the streak table (memory bound); at the cap an expired entry, else the lowest-count/oldest one is evicted, so key rotation cannot flush a persistent offender; default `4096` (`ct_edge_channel_join_refusals_evicted_total`, `..._tracked_keys{,_max}`) |
| `CT_EDGE_JOIN_REJECT_MAX_TARPITTED` | edge | most connections held by the tarpit at once; beyond it refusals are answered immediately (`..._tarpit_shed_total`); default `256` |
| `CT_EDGE_JOIN_REJECT_LOG_WINDOW_SECS` | edge | the full `channel-join NO` line is logged once per (peer, channel, reason) per window, then one summary line with the counts when the window rolls over; default `600` |
| `CT_EDGE_SHUTDOWN_GRACE_SECS` | edge | on SIGTERM/Ctrl-C, how long (seconds) already-admitted connections/tunnels are given to finish before the process force-exits regardless; **default 30** (#400). Every listener (QUIC front door, TCP fallback, `:443` front door, `:80` redirect, Browser-Plane SNI, ws-channel, both Agent-Fabric channel-broker endpoints) stops accepting new connections immediately; a still-open connection past this bound is force-closed rather than hanging shutdown forever |
| `CT_SECURITY_HEADERS_HOSTS` | control plane | comma-separated hosts that get the security headers (HSTS, nosniff, Referrer-Policy, Permissions-Policy, CSP) and serve `/.well-known/security.txt`; default: the host of `CT_PORTAL_BASE_URL`. Other hosts the process answers are untouched; neither set ⇒ feature off. Decided by `Host`, never `X-Forwarded-Host`. In the front-door compose overlay the three below come from `.env` as `SECURITY_CSP`, `SECURITY_HSTS_INCLUDE_SUBDOMAINS`, `SECURITY_HSTS_MAX_AGE`, `SECURITY_TXT_CONTACT` |
| `CT_SECURITY_CSP` | control plane | `report-only` (default) \| `enforce` \| `off` — delivery of the portal host's Content-Security-Policy (`security_headers::CSP`). Report-only first because the login-gated pages could not be browser-tested; click through the portal with the console open, then `enforce`. `off` removes only the CSP header |
| `CT_ALERT_WEBHOOK_ALLOW_HTTP` | control plane | **opt-in, off by default** (#927): dead-man alert webhooks must be `https://`; set `1` to also accept plain `http://` targets. It does not relax the address check below |
| `CT_ALERT_WEBHOOK_ALLOW_HOSTS` | control plane | comma-separated host names / IP literals (exact match, e.g. `hooks.corp.internal,10.0.0.5`) that an alert webhook may reach although they are loopback/private/internal. Unset (default) ⇒ every connection of an alert delivery must go to a public address: loopback, RFC1918/ULA, link-local (incl. `169.254.169.254`), CGNAT, multicast, reserved ranges and IPv4-in-IPv6 forms are refused, checked on the resolved address at connect time (DNS rebinding) and with redirects and `HTTP(S)_PROXY` disabled for this client. The portal shows and logs only `ok`/`failed` for a delivery, never the receiver's status code. Alerts stored earlier with a now-refused target stop delivering (`failed: target not permitted`); allow-list the host to restore them |
| `CT_SECURITY_HSTS_INCLUDE_SUBDOMAINS` | control plane | default on (`includeSubDomains`, never `preload`); `0` drops `includeSubDomains`. It covers EVERY name in the zone, customer tunnel hostnames included |
| `CT_SECURITY_HSTS_MAX_AGE` | control plane | HSTS `max-age` in seconds, default `86400` (1 day), accepted `0..=63072000`, anything else ⇒ default plus a warning. Roll out in stages: 1 day → after a clean week `2592000` (30 days) → `31536000` (1 year). A browser keeps the value it last saw, so a bad stage costs at most its own length; `0` withdraws HSTS from every browser that fetches the page again |
| `CT_SECURITY_TXT_CONTACT` | control plane | comma-separated `mailto:`/`https:`/`tel:` URIs for `/.well-known/security.txt` (RFC 9116, `Expires` = now + 180 days, computed). **Unset ⇒ the path stays 404**: no contact is invented |
| `CT_EDGE_EXTRA_SANS` | edge | comma-separated DNS names appended to the SANs of **every** CA leaf the edge presents to ct-agent clients (tunnel plane QUIC/TCP, `:443` channel front door, both channel-broker QUIC endpoints, relay gate), so an agent dialing with an SNI other than `localhost` (e.g. `CT_CHANNEL_FRONT_DOOR_SNI=core.cads.inf.haw-hamburg.de`) verifies the leaf. Unset/empty ⇒ SANs unchanged. IP literals, empty entries (stray comma) and malformed names abort startup with an error naming the variable. Takes effect on restart; leaves are minted at boot |
| `CT_EDGE_CERT_OUT` | edge | path the edge writes its CA root to |
| `CT_EDGE_METRICS_LISTEN` | edge | bind address for `GET /metrics` (unset ⇒ off, issue #10) |
| `CT_FRONT_DOOR` | edge | bind address for the unified :443 front door (SNI/ALPN-multiplexed relay + Portal + browser tunnels); unset ⇒ off, additive to `:4433`/`:8090` (#31) |
| `CT_EDGE_PORTAL_HOST` | edge | SNI hostname the front door treats as the Portal (terminate + reverse-proxy); other SNIs stay passthrough tunnels |
| `CT_CP_PROXY_ADDR` | edge | control-plane address the front door reverse-proxies the Portal to — a hostname (`control-plane:8090`) or literal `IP:port` (required to serve the Portal on :443; a set-but-unresolvable value logs a warning and disables the Portal route) |
| `CT_EDGE_PORTAL_CERT` / `CT_EDGE_PORTAL_KEY` | edge | PEM cert+key so the front door terminates the Portal's TLS and reverse-proxies HTTP to the control plane (FD4-a, #31); absent ⇒ raw-proxy needing a TLS-speaking upstream |
| `CT_EDGE_AUTH_HOST` | edge | a second front-door terminate host (e.g. `auth.<zone>`) — routes that SNI to the IdP (Keycloak) behind the same `:443`, no separate published port (#48) |
| `CT_EDGE_AUTH_ADDR` | edge | upstream the Auth host reverse-proxies to (e.g. `keycloak-proxy:8080`, the HTTP hop in front of Keycloak, see `docs/deploy/keycloak-sso.md`); a hostname or `IP:port` |
| `CT_EDGE_AUTH_CERT` / `CT_EDGE_AUTH_KEY` | edge | PEM cert+key for `CT_EDGE_AUTH_HOST` so the front door terminates its TLS (same BYO-cert story as the Portal) |
| `CT_EDGE_WS_CHANNEL_CERT` / `CT_EDGE_WS_CHANNEL_KEY` | edge | **optional** PEM cert+key so the browser WS-channel listener terminates TLS natively (`wss://`). Absent is a normal config, not a misconfiguration — plain `ws://` behind a reverse proxy that already terminates TLS (e.g. the deployed CADS-webconference-demo's Caddy front) or local dev with no TLS at all. Only a *partially* set pair (one var present, the other absent/unusable) warns loudly |
| `CT_EDGE_HTTP_REDIRECT` | edge | optional `:80` listener (e.g. `0.0.0.0:80`) that 308-redirects to `:443` (unset ⇒ off) |
| `CT_CP_EDGE_CERT_PATH` | control plane | path it reads the edge CA root from to publish at `/pki/ca` (default `/shared/edge-cert.der`, issue #11) |
| `CT_AGENT_EDGE_CERT_URL` | agent | fetch the edge CA root from this control-plane URL instead of a local file (issue #11) |
| `CT_AGENT_STATE_DIR` | agent | **opt-in** persistent directory for the bound identity/tenant (#141); first boot redeems the join token and persists there, later boots **restore** instead of re-redeeming — so a container restart never replays an already-spent single-use token. Point it at a durable volume; unset ⇒ every boot redeems again (prior behaviour) |
| `CT_AGENT_ONBOARD_TIMEOUT_SECS` | agent | bound the one-shot onboarding flow (#73); **unset ⇒ wait indefinitely** — a spent single-use join token can't re-onboard, so production stays patient. Set for fail-fast (CI/smoke) |
| `CT_AGENT_EDGE_CERT_WAIT_SECS` | agent | bound the shared-volume edge-cert wait (#73); **unset ⇒ wait indefinitely** (same resilience reason). Set for fail-fast |
| `CT_AGENT_EDGE_CERT_LOG_INTERVAL_SECS` | agent | throttle the "waiting for edge cert" log line (default 5s, #73) — cosmetic; does not affect the wait |
| `CT_DIRECT_REQUIRE_TOKEN` | agent | only read with `CT_AGENT_DIRECT_ADVERTISE`: a direct-connect handshake **without** the tunnel's routing token is refused. **On by default** from the ct-agent release that flips it (ct-agent#291); every earlier release serves such a handshake. ct-client sends the token since CADS-Tunnel v0.4.20 (#770); an older ct-client loses the direct path, and its p2p mode then fails instead of falling back to the relay. `0`/`false`/`no`/`off` is the opt-out: the old behaviour, a startup `WARNING`, and every token-less session served counted as `ct_agent_events_total{kind="direct_legacy_served"}` on `/metrics` (needs `CT_AGENT_METRICS_LISTEN`; without it only the rate-limited `ct-agent event: direct_legacy_served` lines on stderr and in the event ring that `ct-agent status` prints show them) — remove the opt-out once that stays at 0. Any other value keeps it on. The relayed path never reads it ([threat model](../security/threat-model.md) residual risk 8) |
| `CT_CLIENT_EDGE_CERT_WAIT_SECS` | client | bound the edge-cert wait (default 30s, #73); the client is a bench/test tool, so it fails fast rather than hanging |
| `CT_CLIENT_CAPABILITY_WAIT_SECS` | client | bound the capability wait (default 60s, #73); fail-fast with a precise error instead of an indefinite poll |
| `CT_CLIENT_TUNNEL_TIMEOUT_SECS` | client | overall deadline (default 10s, issue #2) for the tunnel operation once the edge connection is up, so the client never hangs when the edge accepts the connection but cannot relay (e.g. no agent registered for the token). Also the per-iteration deadline of `CT_CLIENT_MODE=udp` and of the bench modes (#914): a stalled iteration is skipped; for stream/throughput it is the longest the echo may stay silent, not a total transfer time |

Secrets come from `.env` (self-host, gitignored) or Kubernetes Secrets (hosted) —
never commit them. Verify with `./scripts/check-no-secrets.sh`.

### Distribute the edge CA root cross-host (issue #11)
On a single host the edge CA root reaches agents/clients via the shared Docker
volume. **Cross-host**, the control plane serves the current root at `GET /pki/ca`
(public key material only — the CA signing key never leaves the edge; the root is
stable across edge redeploys thanks to the persisted CA). A remote agent/client
fetches it self-serve instead of an out-of-band copy.

Reach it over the **`:443` front door** (`compose.frontdoor.yml`), which terminates
TLS and reverse-proxies the control plane. The base stack's plain-HTTP `:8090` is
bound to **loopback** (#85), so it is not reachable cross-host — and fetching a
trust root over plain HTTP would be MITM-able anyway. Use the HTTPS front-door URL:

```bash
# agent — fetches the root automatically, no local file needed:
CT_AGENT_EDGE_CERT_URL=https://<zone> ct-agent onboard
# client (kept HTTP-client-free) — fetch once with curl, then point it at the file:
curl -s https://<zone>/pki/ca -o edge-cert.der
CT_CLIENT_EDGE_CERT=edge-cert.der ct-client
```

## Monitor

- **Dashboard**: `GET /` on the control plane — a self-contained operator
  landing page showing health plus live counts (tunnels, agents, accounts,
  published pipelines, discoverable agents, uptime), plus the actual lists of
  published workflow pipelines and directory agents (each linking to its full
  spec / agent card) and buttons to the raw `/registry/pipelines` and
  `/registry/agents` endpoints — auto-refreshing. `:8090` is loopback-bound
  (#85), so open it locally at `http://localhost:8090/`, or publicly via the
  `:443` front door at `https://<zone>/`. It shows metadata and health only;
  the payload is end-to-end encrypted and never visible here.
- **Status (JSON)**: `GET /status` — the machine-readable data behind the
  dashboard: `{ready, tunnels, agents, accounts, payments_confirmed,
  pipelines_published, agents_directory, uptime_seconds}`. Scrape or alert on it.
- **Liveness**: `GET /healthz` on the control plane (always 200 while up).
- **Readiness**: `GET /readyz` (200 only when the database is reachable; 503
  otherwise — orchestrators route around it).
- **Metrics**: agent-side Prometheus `/metrics` (per ADR-0016; customer-owned).

Alert on: `/readyz` flapping (DB reachability), edge TCP-listener down,
sustained `429`s on `/me/issue` (a client hitting the rate limit), and webhook
`401`s (misconfigured `CT_PAYMENT_WEBHOOK_SECRET` or a forgery attempt).

`scripts/edge-watch.sh` covers the first two every 10 minutes: it probes
`/readyz` directly (not `/healthz` — since #541 only `/readyz` reads from a real
table, so only it says anything about the DATABASE) and watches the control
plane's restart counter, because the CP's own container healthcheck probes
`/readyz` too — so a **rising** restart count is the flapping signal that a
momentary 200 hides. The edge's listeners are covered by `/healthz` (#553).

The remaining two are now **observable** (#561), which they were not: both
refusals used to be returned to the caller and leave no trace at all, so the
instruction to alert on them had nothing to watch. `GET /status` carries:

| field | meaning |
|---|---|
| `issue_rate_limited` | `POST /me/issue` refused by the per-subject limiter |
| `unauth_write_rate_limited` | unauthenticated writes refused by the per-IP limiter (#87) |
| `unauth_write_limit_per_min` | what that limiter is armed at; **`0` = not running** (#572) |
| `payment_webhook_rejected` | webhook whose signature did not verify |

Read the second and third rows together. The per-IP limiter is opt-in
(`CT_CP_UNAUTH_WRITE_PER_MIN`, **off by default and unset in this deployment**), so
its refusal count sits at `0` by construction whenever it is not armed — which is
indistinguishable from calm unless you also read `unauth_write_limit_per_min`.
`edge-watch.sh` reports every change of that value, in both directions, once per
change rather than once per run: leaving the limiter off is a legitimate operator
decision, but it must never be a silent one. Arming it also needs the variable
forwarded in the compose file, where it is not listed today.

The first two are counted only — a rate limiter exists for floods, so a log line
per refusal would reproduce the flood in the log. The **webhook** one also logs
every occurrence (`payment webhook REFUSED (<reason>)`), because that path is not
a flood surface and one of its two causes is someone forging webhooks. A refusal
is the system working; a refusal nobody can see is not.

`edge-watch.sh` section 0b consumes all three: it alarms on the **increase since
the last run**, never the absolute (they are process-wide sums since start). A
control-plane restart resets them, which the watcher detects via `uptime_seconds`
on the same response — without that, refusals vanish exactly when the post-restart
count happens to reach the pre-restart one, which is not hypothetical: it swallowed
two rejected webhooks on 2026-08-18. Thresholds: 20 per 10-minute window for the
two rate limiters — that is the "sustained" the rule asks for, a single refusal is
a hectic client — and **1** for the webhook, which has no benign explanation in
steady state. If the running control plane predates #561 and the fields are absent,
the watcher says the check *could not run* rather than staying silent.

## Routine procedures

### Authorize a new pipeline hostname (headless agents, #214)

**When you need this**: a remote pipeline maintainer's agent (flappy-demo,
cookbook-demo, or any future headless pipeline with no portal/Keycloak account)
tries to bind a hostname and the agent log shows:

```
ct-agent: hostname binding for '<host>' failed (edge rejected hostname binding)
```

This is expected, not a bug — it's caused by `CT_EDGE_REQUIRE_HOST_AUTH=1`
(set by `compose.frontdoor.yml`, on for this deployment), which requires every
hostname bind to be explicitly authorized by an operator (#23 BP4b) before the
edge will route it. It's the price of the front door being public: without
this gate, anyone could claim any hostname. Two ways an agent gets past it:

- **It has a portal/Keycloak account** → uses the self-serve `POST
  /portal/tunnels` flow, which authorizes automatically. Nothing for the
  operator to do.
- **It doesn't** (a headless pipeline agent, e.g. flappy-demo/cookbook-demo)
  → needs the steps below, **once per hostname**.

**One-time setup, not per pipeline**: give the pipeline maintainer the shared
`CT_CP_EDGE_ADMIN_TOKEN` (find it in `docker/deploy/.env` as
`CT_EDGE_ADMIN_TOKEN` — same value) **directly, out of band** (chat, not a
GitHub issue/comment — this repo is public). With that one token they can call
`POST /enroll/issue` themselves over the public HTTPS API to mint their own
join tokens for any future pipeline — no further relay needed for that half.

**Per-hostname** (the part a remote agent still can't self-serve — the edge's
own admin API is loopback-only on the operator's host): run, from an operator
checkout with `docker/deploy/.env` present:

```bash
./scripts/authorize-pipeline.sh <hostname> [tenant]
# e.g.:
./scripts/authorize-pipeline.sh cookbook.bunsenbrenner.org cookbook-demo
./scripts/authorize-pipeline.sh <hostname> [tenant] --staging     # LE staging cert, testing only
./scripts/authorize-pipeline.sh <hostname> [tenant] --skip-cert   # host-auth + token only, no cert
```

> **#322 — this step is a documented exception to ADR-0001/0003, not the
> zero-knowledge path.** Running ACME DNS-01 here means the operator's own
> machine generates and transiently holds this hostname's real TLS **private**
> key before handing it off — for the window it exists locally, the "the
> operator cannot read your bytes" claim does not hold for this tunnel. This
> is accepted because headless pipeline agents (no portal/Keycloak account)
> have no path today to the properly zero-knowledge agent-side ACME flow
> ADR-0003 describes. See `docs/security/threat-model.md` residual risk #6 for
> the full rationale and the real (unimplemented) fix. Use this for demo/
> pipeline hostnames you control the risk tolerance for — not as the general
> onboarding path.

It authorizes `<hostname>` at the edge (via the public, admin-gated `POST
/registry/authorize-host/:host` with the routing token in `x-ct-routing-token`, #214/#936 — no loopback access needed),
**issues a real Let's Encrypt cert for that single hostname** (DNS-01 via the
operator's own `DESEC_TOKEN`, run HERE — the pipeline never sees or holds it,
#219/#221) into `CERT_DIR` (default `~/ct-pipeline-certs/<hostname>/`), and, if
`[tenant]` is given, mints a single-use join token too. It prints the
`CT_AGENT_TOKEN` (routing token), the cert file paths, and, if minted, the join
token response — **relay all of it to the pipeline maintainer out of band**,
never to GitHub. They point their origin's Caddyfile at the delivered
`fullchain.pem`/`privkey.pem` as static files (no ACME client, no DNS plugin,
no `DESEC_TOKEN` in their repo, ever), then onboard with:

```bash
CT_AGENT_HOSTNAME=<hostname> CT_AGENT_TOKEN=<routing token> \
CT_AGENT_JOIN_TOKEN=<join token> CT_AGENT_CP_URL=https://<zone> \
CT_AGENT_EDGE=<zone>:4433 CT_AGENT_EDGE_CERT_URL=https://<zone> \
  ct-agent onboard
```

(`CT_AGENT_EDGE_CERT_URL` is the bare control-plane base URL — `ct-agent`
appends `/pki/ca` itself; a stray extra `/pki/ca` 404s, see `examples/help-site/run-demo.sh`'s history.)

Confirm it worked from anywhere: `curl -I https://<hostname>/` should return
`200` with a real (non-staging) Let's Encrypt cert — `openssl s_client -connect
<hostname>:443 -servername <hostname> </dev/null 2>/dev/null | openssl x509
-noout -issuer` should **not** say `STAGING`.

Before telling the pipeline maintainer their compose file is ready, run
`./scripts/verify-tunnel-only.sh <their-compose-file>` against it — it exits
non-zero and lists every offending line if their origin/bridge publishes a
host port instead of using `expose:` (#219), the same invariant the cert
hand-off above depends on (the browser must reach the origin only through the
tunnel, never directly).

### Routing tokens in headers, not URLs (#936)

A routing token is a bearer credential, so the admin hops carry it in the `x-ct-routing-token`
header on a token-less route -- a URL path or query would land in every proxy/LB/access log on the
way. Header forms: edge `POST /admin/revoke`, `GET /admin/tunnel-status`,
`GET /internal/tunnel/history`, `GET /internal/tunnel/receipts` (with `/admin/authorize-host/:host`
since #666); control plane `GET /registry/resolve`, `POST /registry/authorize-host/:host`,
`GET /internal/edges/lookup`. The old URL forms are still accepted and log a deprecation line once
per caller (`DEPRECATED token-in-URL request form <route pattern> from <peer ip>` -- never the
token); once those lines have stopped, the URL forms can be removed.

**Rollout order: edge first, then control plane.** An older control plane keeps working against a new
edge (it uses the URL forms). A new control plane against an older edge falls back to the URL form for
`revoke` and `tunnel-status` (logged once: `falling back to the token-in-URL form`); the history and
receipts cards stay empty (fail open) until the edge is updated, because those routes answer 404 for
"store disabled" too and a 404 cannot be taken for "old edge".

### The client address toward the control plane

Behind the edge's `:443` front door the control plane sees the edge as the peer of every
request, so every per-address limit in it (`CT_CP_UNAUTH_WRITE_PER_MIN`, the agent-key
enrolment limit) is one bucket for the whole internet and one client
can lock out all others. With the two switches below the edge writes the client's source address
as one PROXY protocol v2 frame at the start of its connection to the control plane, authenticated
with a key derived from the admin token the two already share (`CT_EDGE_ADMIN_TOKEN` =
`CT_CP_EDGE_ADMIN_TOKEN`; the MAC key is the HMAC of a label of its own under that token, never the
token itself). The control plane follows a token rotation as its other verifiers do: the current
token and the previous one it holds are both accepted, looked up at every connection, so a
rotation needs no restart of the frame reader. The edge, like all its settings, reads its token at start.
Nothing else changes on the hop: keep-alive, WebSocket upgrades, long polls and the idle timeout
are untouched. A client cannot write the frame (the edge writes it first) and a header it sends
(`X-Forwarded-For`, `Forwarded`, `X-Real-IP`) is not read as an address anywhere.

**What the frame protects against, and what it does not.** The MAC keeps out everything that cannot
read the edge → control-plane hop: a client, a sibling container that merely reaches the port,
loopback. The hop is plain HTTP and the edge's other calls on it carry the admin token as a bearer, so
whoever *can* read it (root on that host or node, a workload with raw-socket rights in that network
namespace, whoever runs the network in between) reads the token, derives the key and can write frames
for any address, not just replay one it saw. Time or connection binding would not change that. The
damage is bounded because the address is only a rate-limit key: such a party can spend another
address's budget or hide among many; it reaches no account and no tunnel. If that party is in your
threat model, carry the hop over TLS or an overlay -- that protects the token too.

**Off means off in the control plane too.** Without `CT_CP_CLIENT_ADDR`, `GET /client-addr/probe` is a
404, and every per-address limit counts the connection's address, at the limit it always had (300 a
minute for `/agent-key/*`). The larger limits apply only to client addresses that arrived in a verified
frame: 1500 a minute per IPv4 address or IPv6 /64, and 16 times that per IPv6 /48 (a /48 holds
65,536 /64s), in bounded tables; when a table is full of sources over their limit, new sources share
one counted bucket rather than pass uncounted.

**Only** the Portal host and the admin console host get it. Never the Keycloak host, the MASQUE
proxy, a tunnel origin, a mesh-relay peer or the relay gate.

**Switch on** (both off by default; order matters only for the first step):

1. Control plane: `CT_CP_CLIENT_ADDR=proxy-v2`, restart. Log: `client address from the edge: ON`.
   It now accepts frames and still serves everything without one exactly as before.
2. Edge: `CT_EDGE_CLIENT_ADDR_TO_CP=proxy-v2`, restart. Log: `client address toward the control
   plane: ON for N control-plane host(s)`, then `confirmed, the upstream reads the frame`.
3. Check: `GET /status` on the control plane shows `client_addr_enabled: true` and
   `client_addr_framed` rising with traffic. `client_addr_ignored` rising while `client_addr_framed`
   stays at zero means the two admin tokens differ.

**Switch off / roll back**: unset the variable and restart, either side, in either order. The
edge does not send blind: every 10 s (and once before it opens `:443`) it sends the control plane
a probe frame for the unspecified address and asks `GET /client-addr/probe` what address it saw.
It writes frames only while the last answer was the one in the frame: not before the first answer,
not while the control plane is unreachable at start. An older control plane, a
rolled-back one, one with the feature off and one with another secret all fail the probe; the edge
then logs `SUSPENDED` and connects exactly as before, and logs `RESUMED` when the probe passes
again. Only an *answer* counts: `400`/`404`, or a `200` that does not carry the address, means "answers
but does not understand". No answer at all (refused, reset, silent close, a `5xx`/`429`) is not
evidence about the frame -- a control plane restarting under load looks exactly like that -- so the
edge keeps the last known state and says so once a minute (`no answer to the probe ... keeping the
last known state`); a restart never switches the feature off. When a control plane is replaced by one
that cannot read the frame, the first connection that gets a `400` makes the edge probe at once (at
most once a second), so only the requests already in flight fail with `400`, not ten seconds of them.

**Who sends through the front door.** Agents reach the control plane at its public name
(`CT_AGENT_CP_URL=https://<zone>`), so their `/agent-key/*` and `/topology/v2/*` requests come
through the front door and carry the frame like a browser's. Only a call that bypasses the front door
(loopback `:8090`, the edge's own calls) arrives without one.

**Signed-topology module** (`CT_CP_TOPOLOGY_V2=1`): `CT_CP_CLIENT_ADDR` counts as the client address it
needs at start. Configured is not working: a request that reaches its per-address budget without a
verified frame is counted in a bucket of its own (`unframed:` plus its connection's address), never
in a framed client's, and shows as `client_addr_unframed` in `/status` and as one log line a minute
(`... WITHOUT a verified client address`). Behind the edge that bucket is shared by everything that
arrives that way, as before the feature; a rising `client_addr_unframed` with `client_addr_framed`
at zero means the edge does not send frames.

**What goes wrong, and how it looks**

| situation | result |
|---|---|
| frame, but the control plane is older / off | probe is answered with 400/404, edge `SUSPENDED`, plain, one bucket as before |
| different admin tokens | probe sees the edge's address, edge `SUSPENDED`; on the control plane `client_addr_ignored` counts and one line a minute says so |
| control plane on, edge off or suspended | connections without a frame are served with the connection's address, as before |
| direct port on loopback, the edge's own calls | no frame, served as before |
| a frame from anything that does not hold the secret | read off the stream and ignored; never refused |

**Preconditions the edge cannot check.** The edge must itself see the real client: behind a
Kubernetes `LoadBalancer` Service use `externalTrafficPolicy: Local`; behind an `ssl-passthrough`
ingress controller (`docker/deploy/k8s-icc`) the edge sees the controller's address, so the
control plane learns that one and nothing is gained. The alternate `control-plane-ingress.yaml`
path reaches the control plane without the edge and is not covered. Keycloak sits behind
`keycloak-proxy` (Caddy), which sets `X-Forwarded-For` from its peer, the edge: Keycloak therefore
sees the edge as the address of every login. Giving it
the real address needs Caddy's `proxy_protocol` listener wrapper restricted to the edge's address
and `trusted_proxies` for it; the edge does not send the frame to that host (Caddy cannot
check the MAC, so any peer that can reach it could claim an address).

**Privacy.** The address is held in memory for the life of the connection and as a key of the
limiters' in-memory tables (IPv6 truncated to its /64, which is also all that is kept). It is
not logged by the control plane (the one place that logs a caller, the deprecation notice for
routing tokens in URLs, still names the transport peer, i.e. the edge), not written to the
database, and not sent to a tunnel origin. Operators should treat it as they treat the edge's own
connection-source audit log: it is personal data.

### Rotate the edge certificate
Restart the edge. It mints a fresh CA leaf under its internal CA on startup;
clients trust the CA root, so no client change is needed.

### Rotate the origin key (zero-downtime, issue #12)
Rotate the origin's static Noise key **without breaking clients that still hold
the old capability**. The routing token is preserved, so old clients keep
rendezvousing; only the origin identity changes, and the agent serves both the
old and new identity during the window.

```bash
# 1. Rotate: re-mint the capability (SAME token, new origin) and retire the old key.
CT_AGENT_ORIGIN_KEY=/shared/origin.key CT_AGENT_CAPABILITY_OUT=/shared/capability.bin \
  CT_AGENT_ORIGIN_KEY_DIR=/shared/retired ct-agent rotate
# 2. Restart the agent WITH the retired-key dir so it serves both identities:
CT_AGENT_ORIGIN_KEY=/shared/origin.key CT_AGENT_ORIGIN_KEY_DIR=/shared/retired \
  CT_AGENT_CAPABILITY_OUT=/shared/capability.bin … ct-agent onboard
# 3. Distribute the new /shared/capability.bin to clients (same token, new origin).
# 4. Close the window: once clients are on the new capability, delete the retired
#    key and restart the agent so only the new identity is served.
rm /shared/retired/retired-*.key
```

During steps 2–3 an old capability (old origin, same token) and the new
capability (new origin, same token) both complete the tunnel. Verify with
`./scripts/rotation-smoke.sh`. Keep the retired key files owner-only.

### Rotate the payment webhook secret
Update it in the provider dashboard and in `CT_PAYMENT_WEBHOOK_SECRET`, then
restart the control plane. Expect brief webhook `401`s until both sides match;
providers retry, and delivery is idempotent, so no credit is lost.

### Rotating the shared secrets without downtime (#862)

`CT_PORTAL_SESSION_KEY` (portal and gate session cookies, portal passes, unlock cookies) and
`CT_EDGE_ADMIN_TOKEN` (the 64-hex edge<->control-plane credential) each have a separate `*_PREVIOUS`
variable. The **current** value is used for everything new: signing cookies, and every token the
control plane or an edge sends. The **previous** value is accepted for *verification only* and is never
used to sign or send. Unset or empty `*_PREVIOUS` (the default) changes nothing; so does a previous value
equal to the current one. A previous value that is malformed (an admin token must be 64 hex characters),
or set while the current value is unset, **refuses startup** instead of being ignored. At startup a line
`... _PREVIOUS is ACTIVE ...` is logged (never the value); treat it as a reminder to clear the variable.

Where each one goes: compose maps `CT_EDGE_ADMIN_TOKEN_PREVIOUS` onto the edge's own variable and the
control plane's `CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS`, like the current token. On Kubernetes the Secret
`ct-edge-admin-token` takes an optional key `previous` (read by edge and control plane) and the SSO
component's Secret `ct-portal-session-key` an optional key `previous`. `masque-proxy` uses its own
`CT_MASQUE_PROXY_TOKEN`, not the admin token, and is unaffected.

**Session key** (only the control plane holds it):

1. Generate the new key (`openssl rand -hex 32`). Set `CT_PORTAL_SESSION_KEY_PREVIOUS=<old>` and
   `CT_PORTAL_SESSION_KEY=<new>`; restart the control plane. Existing sessions stay valid; new ones are
   signed with the new key.
2. Wait at least the longest cookie lifetime (sessions and unlock cookies: 8 hours).
3. Clear `CT_PORTAL_SESSION_KEY_PREVIOUS` and restart the control plane. Anyone still holding a cookie
   from the old key logs in again.

A login that is half-way through (the OIDC `state`/PKCE value) at the moment of a restart fails and has to
be started again; those are tied to the current key only. With more than one control-plane replica, do
step 1 in two rounds like the admin token below, or a replica that has not restarted yet rejects cookies
the others signed with the new key.

**Admin token** (edge and control plane authenticate to each other, in both directions). Rolling the pair
with "previous = old, current = new" in one step leaves a window in which a restarted component sends the
new token to one that does not know it yet. To avoid that, add the new token as *previous* first, so every
component accepts it before anything sends it:

1. Generate the new token (exactly 64 hex characters: `openssl rand -hex 32`). On the control plane and on **every** edge keep `CT_EDGE_ADMIN_TOKEN=<old>` and
   set `CT_EDGE_ADMIN_TOKEN_PREVIOUS=<new>`. Roll them in any order.
2. Swap: `CT_EDGE_ADMIN_TOKEN=<new>`, `CT_EDGE_ADMIN_TOKEN_PREVIOUS=<old>`, on the control plane and every
   edge, again in any order. Everything now sends the new token; the old one is still accepted.
3. Once every edge and the control plane run step 2 (check the `ACTIVE` line and edge heartbeats in the
   control-plane log), clear `CT_EDGE_ADMIN_TOKEN_PREVIOUS` everywhere and roll once more.

For a single-host stack where the control plane and the edge restart together, the one-step form is
enough: `PREVIOUS=<old>`, `CURRENT=<new>`, restart both, clear `PREVIOUS` later. Do not leave a previous
value in place longer than needed: while it is set, whoever holds the old secret is still accepted.

### Back up state
Snapshot the control-plane database (the `cpdata` volume / PVC). It holds
enrollment, the tunnel registry, and the credit ledger. Restores are a file copy.

### Scaling and failover
Redundant agents are availability, not load balancing; sharding by hostname and the
manual active/passive control-plane failover are in
[scaling-and-failover.md](scaling-and-failover.md).

### Audit dependencies
`./scripts/security-audit.sh` — run before each release and on any `Cargo.lock`
change; a non-zero exit means a new advisory affects a pinned crate.

### Verify a deployment end to end (smoke)
`./scripts/e2e-smoke.sh` — the standard one-command cross-host check. It mints a
join token, onboards an agent against the central control plane + edge, runs a
client through the tunnel to a local echo origin, and prints `SMOKE OK via=<quic|tcp>`
(exit 0) or `SMOKE FAIL: <reason>` (exit 1). Run it from the agent host after a
deploy or change:

```bash
CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der ./scripts/e2e-smoke.sh
# force the TCP fallback (UDP blocked):
CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der CT_CLIENT_FORCE_TCP=1 ./scripts/e2e-smoke.sh
```

Requires the built binaries (`docker run --rm -v "$PWD":/work -w /work rust:1-slim
cargo build --workspace`), plus `socat`, `curl`, and `jq`. `EDGE_CERT` is the edge CA
root (public trust material) copied from the central host.

If the control plane has `CT_EDGE_ADMIN_TOKEN`/`CT_CP_EDGE_ADMIN_TOKEN` set (the
front-door overlay requires it, see above), `POST /enroll/issue` is admin-gated
and the script's own token-minting call gets `401`. Mint one yourself with the
admin header and pass it in:

```bash
TOKEN=$(curl -sS -X POST http://127.0.0.1:8090/enroll/issue \
  -H 'content-type: application/json' -H "x-ct-admin-token: $CT_EDGE_ADMIN_TOKEN" \
  -d '{"tenant":"t1"}' | jq -r .token)
CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der CT_JOIN_TOKEN="$TOKEN" ./scripts/e2e-smoke.sh
```

### Demo in 2 minutes (show a human the tunnel works)
Where the smoke above prints a machine verdict for operators, `./scripts/demo.sh`
*shows* a person that real client traffic reaches a **private** origin only through
the tunnel, and how fast. It starts a private echo origin bound to `127.0.0.1`
(unreachable from outside), narrates that contrast, onboards the agent, sends a
recognizable payload through the tunnel, then measures live latency over the same
path. Same prerequisites as the smoke (built binaries, `socat`, `curl`, the edge
CA root):

```bash
BIN=./target/debug CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der ./scripts/demo.sh
# show the TCP fallback path instead of QUIC:
CT_CLIENT_FORCE_TCP=1 BIN=./target/debug CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der ./scripts/demo.sh
# more samples for the latency read:
CT_CLIENT_ITERATIONS=50 BIN=./target/debug CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der ./scripts/demo.sh
```

Example output:

```text
=== CADS-Tunnel demo: reaching a PRIVATE origin through the tunnel ===
▶ Starting a PRIVATE origin on 127.0.0.1:8080 (echo; logs each request)
✓ Origin is up on 127.0.0.1:8080 — bound to loopback, so it is NOT reachable from another host.
▶ Contrast — is the origin reachable directly from outside loopback?
✓ Direct connection to the origin from the public side is refused — it is genuinely private.
▶ Onboarding the agent against the central control plane + edge
✓ Agent onboarded and registered on the edge (<central-host>:4433).
▶ A client sends "private-origin-1752570000" through the tunnel (path: QUIC) …
✓ The client received "private-origin-1752570000" back THROUGH the tunnel — via=quic, round-trip 6 ms.
   ↳ The PRIVATE origin's own log confirms it was reached only via the tunnel:
     [origin] served a request at 14:20:03
▶ Measuring live performance — 20 round-trips through the tunnel (path: QUIC) …
✓ Live latency over the tunnel — 20/20: mean 1.83ms p95 3.10ms.
=== DEMO OK — real client traffic reached the private origin over the tunnel (via=quic) ===
```

Cross-host `via=quic` requires the agent-side keepalive (issue #2, on `main`);
without it the demo can still run locally/loopback.

### Run redundant agents (HA origin, issue #8)
Run **two or more agents for one tunnel** so it survives an agent (or host) dying.
Redundant agents must share **one identity** (same routing token + origin key), so
point them at the same `CT_AGENT_ORIGIN_KEY` + `CT_AGENT_CAPABILITY_OUT` paths on a
shared volume. The **first** agent generates and persists the identity; later
agents load it. Start the primary first so the shared files exist:

```bash
# agent 1 (primary — creates the shared identity):
CT_AGENT_JOIN_TOKEN=<tok> CT_AGENT_ORIGIN_KEY=/shared/origin.key \
  CT_AGENT_CAPABILITY_OUT=/shared/capability.bin CT_AGENT_ORIGIN=127.0.0.1:8081 ct-agent onboard
# agent 2+ (redundant — load the same identity, same origin):
CT_AGENT_JOIN_TOKEN=<tok2> CT_AGENT_ORIGIN_KEY=/shared/origin.key \
  CT_AGENT_CAPABILITY_OUT=/shared/capability.bin CT_AGENT_ORIGIN=127.0.0.1:8081 ct-agent onboard
```

The edge tracks every agent registered for the token and **routes to the most
recent**, failing over to a survivor when one drops — evicting only the dropped
agent's registration, never the others. Verify it end to end with:

```bash
CENTRAL=<central-host> EDGE_CERT=/path/to/edge-cert.der ./scripts/redundancy-smoke.sh
```

which brings up two agents on one origin, establishes a client round-trip, kills
the serving agent, and confirms the client still gets `via=quic` off the survivor
(`REDUNDANCY OK`). With `CT_EDGE_TRACE=1` on the edge you'll see the `agent 2/2`
failover line. Keep the shared `origin.key` owner-only — it's the origin's static
Noise secret.

### Edge data-plane metrics (issue #10)
The edge exposes Prometheus metrics for the relay itself (complementing the
control-plane landing page and the agent `/metrics`). Enable with
`CT_EDGE_METRICS_LISTEN` (off by default) and scrape `GET /metrics`:

```bash
CT_EDGE_METRICS_LISTEN=0.0.0.0:9101 ct-edge   # or set it in the edge container env
curl -s http://<edge-host>:9101/metrics
```

Exposed series (metadata only — the edge stays provider-blind):

| metric | type | meaning |
|--------|------|---------|
| `ct_edge_active_tunnels` | gauge | distinct routing tokens with ≥1 live agent |
| `ct_edge_active_agents` | gauge | live agent registrations (redundant agents #8 counted) |
| `ct_edge_listener_loop_last_seen_seconds{listener=…}` | gauge | last iteration of each TCP accept loop (10s idle tick included, so a quiet edge stays fresh). **No row means the listener was never registered** — i.e. this edge does not run it — which is not the same as healthy. Absence and freshness are different statements |
| `ct_edge_listener_loop_expected_since_seconds{listener=…}` | gauge | when the edge decided to run it. Paired with the row above: expected but never seen = failed to bind |
| `ct_edge_channel_join_penalty_sheds_total` | counter | channel-join connections shed pre-handshake because their source IP burned its definitive-refusal budget (#414/#542/#547). Zero means the penalty has never engaged — which is the normal state, not a fault |
| `ct_edge_channel_join_penalty_tracked_ips` | gauge | distinct source IPs the penalty currently tracks. **Read against the max below, never alone** — see the warning under this table |
| `ct_edge_channel_join_penalty_tracked_ips_max` | gauge | capacity of that table, exported so an alert can use the ratio instead of a hard-coded bound |
| `ct_edge_channel_splice_cuts_total{reason=…}` | counter | live channel splices the edge cut because an authorization ended: `not_member` (member removed, #555), `grant_revoked` (#866), `grant_expired` (the earlier of the two grants expired, ct-agent#308). Every row exists from the first scrape |
| `ct_edge_registrations_total` | counter | agent registrations accepted since start |
| `ct_edge_relays_total` | counter | client relays served |
| `ct_edge_relay_bytes_total` | counter | bytes relayed (both directions) |
| `ct_edge_failovers_total` | counter | relays that failed over to a non-primary agent (#8) |
| `ct_edge_tcp_fallback_deliver_waits_total{outcome=…}` | counter | Clients that found a tunnel's TLS-TCP fallback pool empty and no working QUIC registration, and therefore waited up to `CT_EDGE_TCP_FALLBACK_DELIVER_WAIT_MS` (default 3000 ms) for a parked registration (ct-agent#329). `delivered` = one arrived in time; `timed_out` = none arrived, the Client got an error; `raced` = one arrived but a concurrent Client took it or it was dead, the Client got an error. All three rows exist from the first scrape on |
| `ct_edge_tcp_fallback_deliver_wait_seconds_total{outcome=…}` | counter | seconds those Clients waited, summed per outcome. Divided by the row above it is the mean wait; for `delivered` that is how long a Client was held before it was served |

The compose overlay `docker/docker-compose.metrics.yml` sets it for the testbed
(edge on `:9101`, agent on `:9100`). With redundant agents (#8) up you'll see
`ct_edge_active_agents` exceed `ct_edge_active_tunnels`.

**Alert on the TCP-fallback deliver wait (ct-agent#329).** A Client of an agent that
serves through the TLS-TCP fallback (UDP blocked) is held while the agent's pool is
empty, and gets an error once `CT_EDGE_TCP_FALLBACK_DELIVER_WAIT_MS` runs out. Before
these two rows the edge measured neither: the deliveries counter counts a Client held
for 2.9 s exactly like one served at once, a Client that gave up left at most a generic
error line, and ct-agent#329 had to be found with parallel `curl` runs against the
hostnames. Alert when either condition holds for 30 minutes:

- `increase(ct_edge_tcp_fallback_deliver_waits_total{outcome="timed_out"}[10m]) > 0` —
  Clients fail because no registration came in time;
- the mean `delivered` wait,
  `rate(ct_edge_tcp_fallback_deliver_wait_seconds_total{outcome="delivered"}[10m]) / rate(ct_edge_tcp_fallback_deliver_waits_total{outcome="delivered"}[10m])`,
  stays above half the bound (1.5 s at the default) — Clients are served, but late.
  #589 sized the bound to fit one re-park round trip with margin; the ct-agent#329 waits
  were 2.6–2.9 s.

The rows carry no host label on purpose. The edge log names the host, once per host per
10-minute window, and summarizes the repeats:

```
ct-edge: tcp-fallback: no parked registration for host '<h>' (token <8 hex>) within 3000 ms (last agent activity 2s ago) -- ...
```

Recent agent activity means the pool is alive but does not refill within the bound. That
is ct-agent#329: ct-agent releases since v0.7.33 run the QUIC reprobe (every 30 s) inline
in the pool loop, so with UDP blocked the pool does not refill for up to 5 s. Set
`CT_AGENT_REGISTER_TCP_ONLY=1` on that agent until it runs a release with the fix. Old or
no activity means the agent is gone while its hostname still routes. A rising `raced`
rate means bursts larger than the agent's pool (`CT_AGENT_TCP_FALLBACK_POOL_SIZE`) or dead
parks; `timed_out` and the mean wait remain the primary signals.

**Removing a channel member now ends their live call too (#555).** Membership used to be
checked once, at admission; after that the splice copied bytes and consulted nothing, so
`channel_remove_member` had no effect on a conversation already in progress — the removed
member kept sending and receiving indefinitely (measured). A live splice is now re-checked
every 30 s (one `CACHE_TTL`), and a withdrawn membership tears down that member's legs with

```
ct-edge: cutting N live splice leg(s) for holder <hex> on channel <hex> -- membership was removed (#555)
```

The startup line `channel membership re-check active …` says the loop is running; without
it, removal only affects future joins.

**Only an authoritative refusal cuts.** A control plane that cannot be reached answers the
same `None` as "not a member" on the admission path, because admission fails closed. Reusing
that here would end every conversation on the edge the moment the control plane restarted, so
the cut asks a separate question that only a resolver able to tell the two apart may answer
yes to — and the default answer is no. Cost: one control-plane round trip per distinct
`(channel, holder)` with a live splice per interval, i.e. proportional to concurrent calls,
not to traffic; an edge with no channel traffic makes none.

**A live splice also ends when a grant expires (ct-agent#308).** Admission refuses an expired
grant, but a splice admitted before the expiry used to run for as long as both members stayed
connected — only an agent that checks its own grant ended the session. Every splice leg now
times its own grant, so a splice ends at the **earlier** of its two members' expiries (a
relay-gate splice at its one member's); a grant with `expires_at = u64::MAX` arms nothing. The
time left is counted from the clock the pairing was authorized at, which `:443`, WebSocket and
the relay gate read *before* the arriving member's admission: such a splice can outlive its
grant by that admission time (up to about 30 s on a keepalive `:443` leg, 25 s at the relay
gate, 15 s on WebSocket and plain `:443`, a second on QUIC), and never ends before it. The cut
names the member:

```
ct-edge: cutting a live splice leg for holder <hex> on channel <hex> -- its grant expired at <unix seconds> (ct-agent#308)
```

and the line for that splice ends in `channel splice cut: a member's grant expired
(ct-agent#308)`. A per-grant revocation (#866) now says `channel splice cut: the grant this
member was admitted with was revoked (#866)` instead of the removal text above.
`ct_edge_channel_splice_cuts_total{reason=…}` counts the cut splices by `not_member`,
`grant_revoked` and `grant_expired`. Nothing on the wire changes: the members see the close a
#555 cut has always produced.

**Before rolling this out, check the grant lifetimes of the members on the edge**: a session
whose grant expires mid-session now ends at that moment instead of outliving it. `expires_at`
is the last 8 bytes, little-endian, of the 139-byte grant (`SignedChannelGrant::encode`), e.g.
`python3 -c 'import sys; print(int.from_bytes(bytes.fromhex(sys.argv[1])[131:139], "little"))' "$CT_CHANNEL_GRANT"`.

**Revoking a tunnel now cuts live sessions too (#554).** `POST /admin/revoke/:token` always
dropped the registration and blocked re-registration; it did **not** stop a relay that was
already flowing, so an open WebSocket, transfer, or interactive session on a compromised
tunnel kept being served until one side closed by itself. That gap is closed on the QUIC
data-plane path (`route_and_relay`): a revocation wakes live relays, each re-checks its own
token, and a match tears down both streams with
`relay cut: this tunnel's token was revoked mid-session (#554)` in the log.

**Coverage:** every token-carrying relay in `serve.rs` now goes through the guard — the QUIC
data plane, the Browser-Plane SNI passthrough and Gelb-terminate legs, and all seven
TCP-fallback arms. A test asserts at build time that no relay call site bypasses it, so the
next one added cannot silently miss it. The mesh leg to a peer edge is deliberately exempt:
that tunnel belongs to the peer, which applies its own revocation.

**Scope limit: this does NOT cut `ct-agent`'s direct-connect path (ct-agent#45/#291,
threat-model.md residual risk 8).** `serve_direct` bypasses the Edge. The Agent refuses new
direct handshakes itself once a registration of its token is refused (ct-agent v0.7.26 on), but
a revoke does not trigger one on QUIC: it leaves the Agent's connection open, and the Agent keeps
serving direct clients that present the revoked token until that connection drops. A direct
session that is already open is never re-checked, not even after the Agent has noticed the
revoke. If an incident might involve a client with direct-connect access
(`CT_AGENT_DIRECT_ADVERTISE`), revoking the token is therefore not enough: have the agent
restarted, which also ends its open direct sessions, or rotate the Origin key (ct-agent#12; it
takes effect with a restart, and cuts the old identity once the retired key is removed) so the
old Capability stops working on both paths. A restarted agent still serves direct clients that
present the revoked token until it logs `this tunnel's routing token is REVOKED` (over QUIC
after its first refused registration, over the TLS-TCP fallback after the third), and for as
long as it cannot reach the edge: check for that line before closing the incident. Rotating the
token instead, to cut off one holder and keep the tunnel, protects the direct path only on
agents that require the token (`CT_DIRECT_REQUIRE_TOKEN`, on by default from the ct-agent
release that flips it, ct-agent#291); with the opt-out, or on an older agent, a client that
leaves the token out is still served.

**What `/healthz` actually covers (#498/#539/#553).** The endpoint the container healthcheck
consumes reports 503 when any accept loop the edge *meant* to run has stopped iterating. Since
#553 that is six loops, not two: the QUIC `relay` and `rendezvous` brokers plus the four TCP
accept loops (`:443 front door`, `Browser-Plane SNI listener`, `TCP fallback`, `ws-channel`).
The body names the offending loop, so a 503 is directly actionable.

Two deliberate exclusions, both so the cure stays smaller than the disease:

- The `:80 redirect` loop is **not** health-gated. Losing it costs a convenience redirect;
  restarting the edge would tear down every live tunnel to recover it.
- A listener that was never registered is healthy, not broken — not running one is a
  configuration choice. Only "declared expected, then silent" is a fault.

Each TCP loop stamps its heartbeat on a 10s idle tick, so a completely quiet edge stays
fresh. That tick is load-bearing: without it, "last accept" would measure how busy the edge
is rather than whether it is alive, and a quiet night would restart it in a loop.

**A high `..._tracked_ips` is a warning, not reassurance (#551).** The penalty budgets
definitive join refusals *per source IP* (30/minute), and tracks a bounded number of IPs,
evicting oldest-first at the bound. A storm from one address therefore trips it in about a
second — but a storm spread across **more distinct sources than the bound** pushes each entry
out before any single one reaches its budget, and the penalty never engages at all. The
metric that shows this is the ratio: `tracked_ips` sitting at `tracked_ips_max` means eviction
is in progress and the defence is degraded. Alert on
`ct_edge_channel_join_penalty_tracked_ips / ct_edge_channel_join_penalty_tracked_ips_max > 0.9`
rather than on the shed counter, which stays at zero in exactly that scenario.

`scripts/edge-watch.sh` does that check every 10 minutes and mails on it — the instruction
above used to be prose only, which is a rule nobody enforces. It also alarms when the metric
is ABSENT (an edge older than #551): a check that cannot run is reported as such, never left
to read as a pass.

Reading the two together: `sheds_total > 0` with a low `tracked_ips` is the penalty working
as designed (a few noisy sources, absorbed). `sheds_total == 0` with `tracked_ips` at the
bound is the failure mode above — many sources, none individually over budget, nothing shed.

### Per-listener connection caps

`CT_EDGE_MAX_CONNECTIONS` (8192, documented in the threat model) bounds the edge as a whole.
Four **sub-caps** bound the individual public listeners; each defaults to **half** the global
default (**4096**) so no single listener can consume the whole budget:

| variable | bounds | issue |
|---|---|---|
| `CT_EDGE_MAX_BROWSER_TUNNEL_CONNECTIONS` | Browser-Plane tunnel connections | #254 |
| `CT_EDGE_MAX_TCP_AGENT_CONNECTIONS` | TLS-TCP fallback agent registrations (reachable with a bare token, no PoW) | #410 |
| `CT_EDGE_MAX_WS_CHANNEL_CONNECTIONS` | browser WebSocket channel joins (`:4437`) | #451 |
| `CT_EDGE_MAX_CHANNEL_BROKER_CONNECTIONS` | `:443` front-door channel-broker arm | #450 |
| `CT_EDGE_MAX_UNADMITTED_PER_IP` | connections of one source IP (IPv6: one /64) that are **not yet admitted**, on the QUIC port, `:443` and the TCP fallback. Default 256. Registered agents and established relays do not count, so a site behind one NAT address is not limited by it | -- |
| `CT_EDGE_BROWSER_RELAY_IDLE_SECS` | seconds without a byte in either direction after which a browser-plane relay (SNI passthrough, Gelb-terminated) is ended. Default 86400 (one day, so that an idle SSH session is not cut); any traffic restarts it; `0` = no bound | -- |
| `CT_EDGE_REVOCATION_REQUIRE_LIST` | `1`: a classic (v1) channel join is refused while the control plane's revocation endpoint answers 404/405. A `legacy-forward` (v2) join is always refused in that state. Default off (an older control plane has no such endpoint) | -- |
| `CT_EDGE_UNIFIED_RENDEZVOUS` | `0`: the `:4435` rendezvous loop keeps its own QUIC-native pairer instead of the shared `:443`/WS one. Default on (#1251): a member that reaches the edge only over `:443` and a QUIC member of one channel meet in the rendezvous phase. `CT_EDGE_UNIFIED_PAIRER=0` switches this off too. The startup line `channel rendezvous :4435 ...` says which pairer serves | -- |

Related, not a cap: `CT_EDGE_QUIC_RETRY_ABOVE_PCT` (default `10`) makes the QUIC listeners demand
address validation (one extra round trip for peers without a token from an earlier connection)
once that percentage of `CT_EDGE_MAX_CONNECTIONS` is in use; `0` = always, `off` = never. Metrics:
`ct_edge_unadmitted_connections`, `ct_edge_unadmitted_source_sheds_total{listener}`,
`ct_edge_quic_retries_sent_total`. Shed lines are logged at most once per 10 s.

**`0` does not mean "allow nothing" — it switches the cap OFF.** `0`, `off`, `false` and
`none` all disable the control entirely; that is the deliberate opt-out. An *unset* variable
gives the safe default, and an unparseable value also falls back to the default rather than
disabling protection — a typo must never open the flood gate. Reading `0` as "block
everything" is the misunderstanding this paragraph exists to prevent.

Each cap prints its resolved value at startup (`ct-edge: max N concurrent …`), so the running
configuration is readable from the log rather than inferred from the environment.

### Corroborating a member's advertised address (#546)

`CT_EDGE_REQUIRE_ATTESTED_ENDPOINT=1` (default **off**) refuses a channel join whose
advertised endpoint is not corroborated by the source address the edge observed.

The existing filter (#94/#121/#267) already refuses **internal** targets — loopback, RFC1918,
CGNAT, link-local, cloud metadata, including the IPv4-in-IPv6 forms. It does not refuse an
arbitrary **public** one: without this flag, an admitted member can name any global address
and have its partner dial it once per pairing.

The rule judges **only when the observed source is itself global-unicast**. A member the edge
sees on a private address is behind a NAT or co-located, and its observed address then says
nothing about its public identity. This is not a loophole, it is what the first measurement
forced: 4 mismatches, 0 matches, every one of them an agent behind the Docker bridge
advertising the host's real address. The naive "must be equal" rule would have refused all of
them. A different address family is allowed too (dual-stack: reach the edge over v4, advertise
the v6 listener).

**Read all five counters before arming, not just `mismatch`.** Only three of the classes are
ones the rule can judge at all:

| `ct_edge_channel_endpoint_attestation_total{result=…}` | judgeable? | refused when armed |
|---|---|---|
| `matches` | yes | no |
| `cross_family` | yes (ordinary dual-stack) | no |
| `mismatch` | yes | **yes — the only one** |
| `unobservable` (member seen on a private address) | no | no |
| `no_address` (relay-only member, advertises none) | no | no |

`mismatch = 0` is the safety condition — it says arming refuses nothing that is happening
today. It is **not** evidence that the rule is doing any work. For that, read `matches` and
`cross_family`: if those are zero too, then no join has ever reached a state the rule can
judge, and arming is a door closed ahead of anyone arriving rather than a defence catching
something. Both are legitimate reasons to arm; they are different claims, and only the first
one is about safety. This deployment armed it at `matches=0, cross_family=0, mismatch=0,
unobservable=153, no_address=539` — i.e. deliberately ahead of the first judgeable join.

Arming is per-deployment: the shipped compose leaves `CT_EDGE_REQUIRE_ATTESTED_ENDPOINT`
unset, and an operator sets it in their own `.env`. It takes effect at edge start, and the
edge states which way it is set **in both directions** (#552):

```
ct-edge: endpoint attestation ENFORCED -- ... (CT_EDGE_REQUIRE_ATTESTED_ENDPOINT=1, #546)
ct-edge: endpoint attestation OFF -- mismatches are counted, not refused. Set ... to enforce
```

Read that line after every redeploy. The failure it exists to catch is a redeploy that loses
the `.env` entry: enforcement reverts to off, and without an affirmative "OFF" line the log of
an unprotected edge is identical to that of a protected one. The same line also catches the
quieter mistake — only the literal `1` arms this, so `=true` or `=yes` leaves enforcement off
while the config file reads as though it were on; the line then quotes the value back.

**The go/no-go is one number.** `ct_edge_channel_endpoint_attestation_total{result="mismatch"}`
counts exactly what enforcement refuses — observed on a global address, advertised a different
one of the same family. Members the edge saw on a private address land in `unobservable`
instead, because equality is structurally impossible there and counting them would make the
decisive number unreadable. `cross_family` is ordinary dual-stack. If `mismatch` is 0,
switching on costs nothing.

The log policies differ on purpose: `unobservable` is steady-state noise from co-located
agents and is throttled hard, while every one of the first twenty `mismatch` events is
printed. Sharing one throttle meant a rare actionable case could fall between the powers of
two and never appear at all.

Residual, stated so the flag is not oversold: even enforced, a member can still have its
partner make **one** TCP connect to **one** port on the machine that just proved it holds the
channel key. That is no longer a tool against third parties. Under CGNAT that address is
shared with other subscribers, so it is not strictly zero.

### How much channel traffic actually bypasses the edge (#517 V1)

The offload figure is a **pair of counters**, never a single number:

| metric | meaning |
|---|---|
| `ct_edge_channel_rendezvous_pairs_total` | pairings where the edge handed each side the other's endpoint and left the data path |
| `ct_edge_channel_splices_total` | pairings the edge ended up relaying itself |

| reading | meaning |
|---|---|
| `pairs > 0`, `splices == 0` | the channel plane offloaded completely |
| `pairs > 0`, `splices > 0` | mixed; the ratio is the offload figure over the window |
| **both `0`** | **nothing was measured** — not evidence of successful offload |

The last row is the reason the pair exists. `splices == 0` on its own means both
"everything went direct" and "nothing happened", which are opposite conclusions.

Caveat, stated rather than hidden: a peer whose direct dial fails re-joins over the relay,
so a fallback appears in *both* counters. This is a figure over a window, not a partition.

**Two traps when measuring** (both hit on 2026-08-17):

- **It counts pairings, not runs.** A run over an already-established session pairs nothing,
  and a participant that is served in-process (the sort arena's `reference-sorter`) never
  opens a channel at all. To see the counter move, drive a **remote** participant after a
  fresh session — e.g. `POST /run/<remote-participant>` following an edge restart.
- **Which pairer carries the traffic.** The `:443` front door runs the **stream** completer
  family (`finish_stream_pair_inner`), the QUIC broker ports run the **quic** family
  (`finish_quic_pair_inner`). Since agents are pinned to `CT_CHANNEL_FRONT_DOOR_ONLY=1`
  until #495 unifies the pairers, the QUIC family carries almost nothing in this deployment
  — instrumenting only that side measures a near-empty path, which is exactly what the first
  version of this counter did.

First field measurement (2026-08-17, remote participant `fbsd-0816`): `pairs=1, splices=0` —
that session was paired at the edge and then ran entirely past it.

## Incident response

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| `/readyz` returns 503 | DB unreachable / volume detached | check the `cpdata` volume mount; restart once storage is back |
| All webhooks `401` | wrong/blank `CT_PAYMENT_WEBHOOK_SECRET` | set it to match the provider; restart |
| Portal SSO login `502 sign-in failed` right after a successful Keycloak login | `KC_PORTAL_CLIENT_SECRET` unset, or `.env` change not picked up (#65) | set `KC_PORTAL_CLIENT_SECRET` in `.env`; check `docker compose logs control-plane` for `OIDC code exchange failed`; recreate with `docker compose ... up -d control-plane keycloak` — **not** `docker restart` (it reuses baked-in env and won't re-read `.env`) |
| Clients can't connect after cert change | should not happen (CA-root trust) | confirm clients hold the CA root, not a pinned leaf |
| One account floods issuance | working as designed | per-account rate limit returns `429`; adjust the cap if legitimate |
| Suspected committed secret | credential in a commit | run `./scripts/check-no-secrets.sh`; rotate the exposed secret |
| Channel joins broker-wide stalled/refused; edge log **completely silent** on the broker (no admits, no `channel-join NO`, no handshake errors) while clients keep retrying | wedged broker accept loop (2026-08-13 incident, edge silent 19:12→19:34 UTC). Since **#497/#498** `/healthz` gates on the two QUIC broker-loop heartbeats (beaten every iteration incl. the 10 s idle tick; stale > `BROKER_HEALTH_MAX_AGE_SECS` = 60 s ⇒ 503), so a long-running loop that wedges now turns the container **unhealthy** and Compose restarts it — the "stays healthy forever" mode this row was written for is closed. Documented gap: a loop that wedges **before its first beat**, or never starts (the #103 address-collision non-start), is deliberately still invisible to `/healthz` | mostly self-healing now — Compose restarts the unhealthy edge. If it recurs, or you suspect the before-first-beat gap, or you're on a pre-#498 build: `curl -sf localhost:9600/healthz` (503 names each stale loop + its age), confirm broker silence with `docker logs <edge> --since 10m \| grep -c 'channel'`, recreate the edge, and follow the redeploy-aftermath checklist below |
| Two channel members both look healthy, both park, **never pair**; each reaped after ~30 s; client-side reads as `edge relay refused the channel join` ~32–41 s in | disjoint per-transport pairers — one member came in over `:443`, the other over QUIC. Since #1251 the `:4435` rendezvous loop shares the `:443` pairer, so this now means the edge runs with `CT_EDGE_UNIFIED_RENDEZVOUS=0` or `CT_EDGE_UNIFIED_PAIRER=0` (read the `channel rendezvous :4435` startup line) or without a front-door channel broker | remove the switch, or put **both** halves on `CT_CHANNEL_FRONT_DOOR_ONLY=1`; the reap log names channel+holder of the lone member. Within `:443`, #495 slices 1/2a/2b are live (park queue, phase-marked pairing, rendezvous ack-then-close): clients ≥ v0.4.14 pair phase-deterministically (field-proven 2026-08-14, p=0.013 — unmarked members hit an N×10 s retry staircase on ~5/8 of pairings) |
| `[quic-handshake] handshake not completed` flood right after an edge redeploy | since 2026-08-14 ([#496] fixed) the CA is **byte-stable across redeploys** (cert + notAfter persisted beside the key; field-verified identical `/pki/ca` hash across a deliberate restart) — a post-redeploy handshake flood therefore indicates clients that pinned something other than the CA root, not normal churn | confirm `/pki/ca` is unchanged (`sha256sum` before/after); investigate the flooding clients |
| Fresh channel first contacts stall 45–100 s while held sessions are fast | clients older than **ct-agent v0.4.16**: their rendezvous-ack read waits for an EOF the `:443` edge never sends (CADS-Tunnel#494) | upgrade clients to ≥ v0.4.16 (one fixed side heals each pair); edge-side, #495-2b additionally closes marked rendezvous pairs |
| One IP hammering doomed channel joins (`channel-join NO [not-member]` storm) | stale/orphaned client retrying a dead grant | the per-IP penalty (30 definitive refusals/min, 2026-08-13) sheds it pre-handshake automatically; `grep penalty` in the edge log to confirm engagement |

## Migrate the demo agents to a new ct-agent release

Done on 2026-08-17 for v0.5.4. The procedure below is written in the order that survives,
because doing it in a different order broke it three times in one hour — the services stayed
up only because their previous registrations lingered, which is luck, not a safety net.

**1. Capture the ORIGINAL container's spec before touching anything.**

    docker inspect <agent> --format '{{range .Config.Env}}{{println .}}{{end}}' > env.txt
    docker inspect <agent> --format '{{range .Mounts}}{{.Name}}|{{.Destination}}{{println}}{{end}}'

Once the container is gone, its environment is gone with it — including the routing token. (It
can be recovered from `subject_tunnels.routing_token` for that hostname, but that is a rescue,
not a plan.) **Capture from the original, never from a container you already recreated**: the
second attempt reads back your own placeholder values and you debug your own artefact.

**2. Check for a state volume and mount it.** An agent with `CT_AGENT_STATE_DIR` keeps its
onboarded identity there (#141). Recreating without the volume discards it — the same mistake
that once cost a 409 outage.

**3. Do not inject a join token the original did not have.** Several compose files declare
`CT_AGENT_JOIN_TOKEN=${..:?single-use join token}`, so a plain `compose up` forces one in. An
agent that already holds its identity then tries to onboard and crash-loops on `404`. If the
original env has no `CT_AGENT_JOIN_TOKEN`, recreate with `docker run --env-file` from the
captured file instead of via compose.

**4. Rebuild the right image.** The demos do not share one: `help-site` and `devsystem` use
`help-site-help-agent`, `a2a-demo` and `auction-demo` build their own from their own
`Agent.Dockerfile` with their own `CT_AGENT_REF`. A `compose up` without `--build` silently
reuses the old image, and `ct-agent --version` is the only thing that will tell you.

**5. One agent at a time, verify before the next.** Serialised restarts avoid the hostname-bind
race (14.08.); a `curl` until the expected code is the gate between steps.

**A refused hostname bind after recreation is not an outage.** The edge rehydrates every
hostname authorisation from the control plane at startup (56 of them on 2026-08-17), so
routing lives in `mesh_ownership` and survives both the bind refusal and an edge restart.
Verify with a real request rather than reacting to the log line.

## Key origin of a web application host (ADR-0030)

A ct-wrap web application host `<x>.<zone>` has a key origin `<x>-keys.<zone>`; the
control plane claims, publishes, replays and releases both as one.

- **New host:** create with `wrap_web` (admin provision `"wrap_web":true`, the portal
  form's box, `/me/signup`). 409 means the pair is taken or the label cannot have a key
  origin (`-keys`, over 58 characters); 502 "nothing was kept" means a half failed and
  nothing remains.
- **Existing wrap host without a key origin** (idempotent, repeat to repair):
  `curl -X POST -H "x-ct-admin-token: $ADMIN" "$CP/admin/tunnels/<tunnel-id>/key-host"`
  answers `{"key_host": "..."}`. The owner can do the same from the portal.
- **Existing tunnels already named `…-keys`:** keep working. List them with
  `sqlite3 control-plane.db "SELECT subject, hostname FROM subject_tunnels WHERE hostname LIKE '%-keys.%'"`;
  the control plane also prints a NOTICE at boot.
- **Agent:** deploy the ct-agent that binds the key origin; with per-host ACME it must
  request one certificate naming both names. The wildcard certificate covers both.
- **Edge restart:** nothing to do; rehydrate replays both names. Check with
  `/admin/host-auth-dump`.
- **Disable / enable** (admin console): either name revokes the token at the edge, which ends both;
  enabling re-authorizes both. The edge keeps the revocation in memory, so the agent is served
  again after the next edge restart.
- **Lab:** `scripts/ct-wrap-e2e/key-host-lab/` runs all of this with real processes and Chromium.

## Redeploy the edge — aftermath checklist

Since 2026-08-14, edge redeploys are **self-healing for Browser-Plane tunnels**: hostname
authorizations rehydrate before the listeners open (#503) from durably recorded ownership
(#502), stale dead TCP-fallback parks are drained instead of bricking delivery (#505), and
≥ v0.4.15 agents retry a refused hostname bind. The 2026-08-13-era duties — serialized agent
restarts, re-running `run-demo.sh` for help — are gone. What remains:

1. **Always deploy with the full flag set** — `./scripts/deploy-selfhost.sh --frontdoor --sso
   --skip-cert`. A flagless invocation recreates the stack WITHOUT the `:443` overlay (front
   door gone, every tunnel down — a ~15-minute full outage on 2026-08-14 came from exactly
   this); `--skip-cert` avoids Let's Encrypt rate-limit exposure. `compose.relay.yml` is
   auto-included when `CT_RELAY_NODE_PEER` is set in `.env`; if you deploy manually, pass every
   overlay the deployment normally runs.
2. **Verify, don't repair**: after the stack reports up, curl each public hostname once
   (200/302 expected within ~30 s as agents reconnect). Pre-v0.4.7 agent binaries are the one
   remaining exception — they cache the edge container IP and never recover (ct-agent#16);
   none should remain deployed.
   **Edge restart signal (#1192):** on SIGTERM the edge (1) stops accepting, (2) closes every
   QUIC agent connection that carries no stream at once with QUIC application error code
   **4001** (reason `edge restarting`), (3) lets connections with in-flight requests finish
   within the existing drain deadline (`CT_EDGE_SHUTDOWN_GRACE_SECS`, 30 s) and closes each with
   4001 when its last stream ends, (4) closes whatever is left with 4001 at the deadline.
   Agents that know the code can retry quickly (ct-agent: fixed ~1 s jittered retries for ~2
   minutes, then normal backoff); agents that do not see a closed connection as before.
   In-flight requests are only cut at the deadline. TLS-TCP fallback agents and the channel-broker
   endpoints are not covered by the code.
3. **The CA is byte-stable** across redeploys ([#496] fixed): cert + notAfter persist beside
   the key, `/pki/ca` hashes identically. Announce redeploys to channel operators anyway:
   in-flight sessions drop and their serve loops re-admit (sub-second on ≥ v0.4.16).
4. **Hostname authorization writes go through the control plane** — `POST
   /registry/authorize-host` (#214), never the edge admin API directly: only the CP path
   records the ownership that rehydration replays, and for a hostname owned by a portal
   tunnel the proxy now answers `409` instead of being silently reverted by the Gelb/ACME
   re-authorize loop (#504). The edge's own `/admin/authorize-host` route is the shared
   write primitive underneath — the CP proxy itself calls it, so the edge cannot flag
   direct human use (#513); the guarantees (persistence for rehydration, the #504
   conflict check) exist only on the CP path, which is why humans must never call the
   edge route directly.

[#495]: https://github.com/scimbe/CADS-Tunnel/issues/495
[#496]: https://github.com/scimbe/CADS-Tunnel/issues/496

## Enabling authenticated endpoints

The `/me/*` endpoints (OIDC bearer verification, account derived from the token
subject) are mounted when `CT_OIDC_ISSUER` is set: the control plane fetches the
realm's JWKS at startup and builds the RS256 verifier — no manual key export (#42).
`CT_OIDC_PUBKEY_PATH` (a PEM of the realm's RSA public key) is an optional offline
override and takes precedence when set. With `CT_OIDC_ISSUER` unset the endpoints
are absent (any `/me/*` request → `404`); the unauthenticated billing/webhook flow
works regardless.

### The gate and portal login knobs

Four more variables shape login and the tunnel gate. All were read from the code for this
entry rather than inferred from their names:

| variable | default | meaning |
|---|---|---|
| `CT_OIDC_REALM` | the project's own realm (`ct-demo`) | which Keycloak realm the admin client works against (`keycloak_admin.rs`); an empty value falls back to the default rather than to an empty realm name |
| `CT_GATE_COOKIE_DOMAIN` | unset | the gate's session-cookie domain, set to the zone so **one** login covers every `*.<zone>` subdomain. **Until it is set, every gate handler answers `503`** — the gate is opt-in-until-configured, not silently open |
| `CT_GATE_REDIRECT_URI` | derived | the gate's OIDC redirect target. Unset, it is the portal's `redirect_uri` with `/portal/callback` swapped for `/gate/callback` — correct whenever both live on the same host, so it usually needs no value at all |
| `CT_PORTAL_SOCIAL_PROVIDERS` | unset ⇒ **none shown** | comma-separated allowlist (`google`, `github`) of social-login buttons on the logged-out portal |
| `CT_PORTAL_REQUIRE_VERIFIED_EMAIL` | off | **a distinct variable from `CT_GATE_REQUIRE_VERIFIED_EMAIL`** (see the [threat model](../security/threat-model.md)). Truthy ⇒ the *Portal's* channel-allowlist self-service claim flow additionally requires an `email_verified` id_token claim before an email can claim an allowlist slot. Off by default until a real email-confirmation mechanism exists |
| `CT_INSTALLATIONS_DELEGATE_SHA256` + `CT_INSTALLATIONS_DELEGATE_HOST` | off | Both or neither (one alone refuses to start). Lets the origin on that host call `/me/installations` for a visitor: SHA-256 hex of its delegate token, plus the visitor's `ct_gate_session` for exactly that host. The token alone reads nothing, the cookie alone neither. Rotate by replacing the hash |

Two things worth knowing before touching them:

- **`CT_GATE_COOKIE_DOMAIN` unset means the gate refuses, not that it waves traffic through.**
  A `503` from `/gate/*` on a fresh deployment is that state, not a fault.
- **Listing a social provider does not create it.** The buttons are gated on this variable, but
  each provider must also exist in the Keycloak realm. On 2026-08-02 both buttons led to a raw
  502 because the realm's `google`/`github` entries were absent — the allowlist advertised a
  login path that did not exist. Add the provider in the realm first, then to this list.

### What `/gate/check` tells an origin

On every `200`, `/gate/check` sets both identity headers, so a reverse proxy that copies them always overwrites a
client-supplied value (#433). An origin trusts them only from the gate's own response: either it calls `/gate/check`
itself (CADS-DEMO-wrapper `lib/auth.mjs`), or Caddy's `forward_auth` copies them after stripping the client's copies.

| situation | `X-Gate-Email` | `X-Gate-Sub` |
|---|---|---|
| hostname not gated | empty | empty |
| login session (minted at `/gate/callback`) | the login's email | the id_token's `sub` |
| login session minted before sessions carried the subject | the login's email | empty, until the next login (session TTL) |
| share-link session (#780) | `share:<link id>` | empty: a share link is no account |
| allow-listed bearer service account (M2M) | the token's subject (client id) | empty: no person's login |

`X-Gate-Sub` lets an origin bind an account to the subject rather than to the email alone, so an address re-used or
re-assigned at an identity provider cannot take over the account there (CADS-DEMO-wrapper #137, security review M3).
Nothing changes in Keycloak or in the session format for it: the subject has been part of every login session since
`sign_gate_session_for_subject`.

- **A Caddy origin that wants the subject** must treat it exactly like the email: `request_header -X-Gate-Sub` before
  `forward_auth`, and `copy_headers X-Gate-Email X-Gate-Sub`. Without the strip, a client could send its own
  `X-Gate-Sub` to an origin that reads it. Existing Caddyfiles copy only `X-Gate-Email`, so nothing reaches them.
- **The same subject as an app token** only while no client in the realm has a pairwise subject mapper; with one, the
  gate client and `cads-mobile` see different `sub` values for the same person and an origin that compares them refuses
  the app. Check (read-only, `kcadm.sh` as in the identity runbooks):
  `$K get clients -r ct-demo --fields clientId,protocolMappers | grep -c oidc-sha256-pairwise-sub-mapper` → `0`.
- **Deploying this** changes the control plane on core: separate approval, the usual warning to the sessions using
  the gate, never during a lab session.

### The remaining edge/mesh knobs

| variable | default | meaning |
|---|---|---|
| `CT_EDGE_ID` | `primary` | stable per-deployment identifier in the multi-edge ownership registry (which edge owns which token/hostname). The default keeps a single-edge deployment consistent rather than keyed on an empty string; it only starts to matter once a **second** edge reports in |
| `CT_EDGE_PUBLIC_ADDR` | `unknown` | the address this edge reports for itself in that registry. A single-edge deployment needs no value — rehydration after a restart works off the default id |
| `CT_EDGE_KA_PARK_TTL_SECS` | `30` (= `CHANNEL_PARK_TTL_SECS`) | park TTL for a **keepalive-negotiated** `:443` leg. See the warning below before raising it |
| `CT_EDGE_MESH_RELAY_ENABLED` | **off** | ADR-0021 Part 1: on a hostname this edge has no local route for, ask the registry which edge owns it and relay the raw bytes there. Off by default and a no-op until a **second** edge actually exists. See the failure modes below before turning it on |
| `CT_DNS_STORE_PATH` | — | zone store for the standalone `ct-dns` service (not deployed here; `ct-dns` runs no container in this stack) |
| `CT_AGENT_SETUP_URL` / `CT_AGENT_SETUP_PS1_URL` | upstream raw URL | where `/install` redirects for the shell and PowerShell setup scripts. Exists so a self-hosting operator can point at their own mirror instead of a single chokepoint on `raw.githubusercontent.com` — the product's own audience should not need to patch the crate for that (#448) |
| `CT_EDGE_AUDIT_LOG_PATH` | — (off) | #603: enables the durable, host-only connection-source audit log (`crates/edge/src/audit_log.rs`) at the given SQLite file path — e.g. `/shared/conn-audit.sqlite3`, inside the already-persisted `shared` volume. Purely evidentiary (timestamp, source IP, transport, routing token/channel — see privacy policy §9), not a network-reachable interface. Unset (the shipped default) leaves every accept path's audit-log call a true no-op |
| `CT_EDGE_AUDIT_LOG_RETENTION_SECS` | `604800` (7 days) | how long `CT_EDGE_AUDIT_LOG_PATH` rows are kept before the hourly retention sweep deletes them. Only meaningful when the path above is set |

### Edge identity key: rotate and lost-key recovery (#934, #948)

**No token, no mesh routes (#934).** `/internal/edges/{heartbeat,lookup,rehydrate,:id/rebind}` are mounted only when
`CT_CP_EDGE_ADMIN_TOKEN` is set. Without it they answer 404 and the control plane logs
`ct-cp: ERROR #934: CT_CP_EDGE_ADMIN_TOKEN is NOT SET -- the edge-mesh routes ... are NOT MOUNTED`. There is no
"allow open" switch: before this change the same omission exposed every routing token (`rehydrate`) and let anyone
redirect an edge's `peer_addr`. A single-edge deployment without the token never used these routes (the edge's mesh
client needs the same token). **Check before rolling out:** the control plane must have the same 64-hex value as the
edges' `CT_EDGE_ADMIN_TOKEN` (`docker/deploy/.env`, the k8s `ct-edge-admin-token` Secret); in compose.selfhost the
control plane receives it from `CT_EDGE_ADMIN_TOKEN`, which defaults to empty.

**The shared token no longer unbinds an identity (#948).** Every edge holds the shared token, so it cannot also be the
authority over *which key speaks for which edge id*.

* Pruning (`prune_stale_edges`, 7 days) keeps rows that have a bound key; only unbound stale rows are deleted. A
  returning edge must present the same key. (Stale bound rows are inert: lookups and the assignment pool filter by
  `last_seen`.)
* **Key rotation** (the edge still has its old key): `POST /internal/edges/<id>/rebind` with the shared token **and** a
  JSON body `{"new_pubkey":<64 hex>,"ts":<unix s>,"sig_old":<128 hex>,"sig_new":<128 hex>}`. Both signatures are
  ed25519 over `ct_common::edge_heartbeat::signing_bytes_rotate(id, old_pubkey, new_pubkey, ts)` (domain
  `ct-edge-mesh-rotate-v1`), one by the currently bound key (authority), one by the new key (proof it exists). `ts` must
  be within `CT_CP_EDGE_HEARTBEAT_SKEW_SECS`. The heartbeat sequence is kept, so rotating neither resets replay
  protection nor re-enables v1. Answers: 200 rotated, 403 token alone or bad/stale proof, 404 unknown id, 409 id has no
  bound key / same key. The control plane logs `NOTICE edge identity key ... ROTATED`.
* **Lost key** (fresh volume, restored host): not possible over the network. On the control-plane host:

  ```sh
  docker compose exec control-plane ct-control-plane edge-unbind <edge-id>      # compose
  kubectl exec deploy/control-plane -- ct-control-plane edge-unbind <edge-id>   # k8s
  ```

  It clears the bound key and sequence of that id directly in the database (`CT_CONTROL_PLANE_DB`, safe while the
  control plane runs) and logs `NOTICE ... CLEARED by the host operator`. The edge's next signed heartbeat binds its new
  key. Exit status 1 = unknown id. Decommissioning an edge for good: run `edge-unbind`, then the normal 7-day pruning
  removes the row.
* The pre-#948 call `POST .../rebind` with no body (token only) now answers 403 and changes nothing.

### Signed edge heartbeat with freshness (#983)

The mesh heartbeat (`POST /internal/edges/heartbeat`, every 30 s) can carry an ed25519 proof. Until #983 that proof
(`v1`) signed only `id` and `peer_addr`, so a captured body stayed valid forever: it could refresh `last_seen` of a dead
edge (defeating the #285 liveness gate) or put a relocated edge's old `peer_addr` back. `v2` signs a timestamp and a
sequence number as well, under a new domain tag (`ct-edge-mesh-heartbeat-v2`). The control plane accepts a `v2`
heartbeat only if `|ts - now| <= skew` **and** `seq` is greater than the last accepted `seq` of that edge id.

| variable | side | default | meaning |
|---|---|---|---|
| `CT_EDGE_HEARTBEAT_SIGN` | edge | `off` | `off` = the unsigned heartbeat every edge sent before (byte-identical). `dual` = `v2` proof **plus** the legacy `v1` pair in one body. `v2` = `v2` proof only. Anything else logs and stays unsigned |
| `CT_EDGE_HEARTBEAT_KEY_FILE` | edge | — | required for `dual`/`v2`: a **persistent** file holding the 32-byte ed25519 seed as 64 hex; created `0600` on first start. Keep it on a volume that survives a container recreate: the control plane binds the first key it sees to the edge id, so a lost key locks that id out until an operator runs `edge-unbind` on the control-plane host (see *Edge identity key: rotate and lost-key recovery*, #948) |
| `CT_CP_EDGE_HEARTBEAT_SKEW_SECS` | control plane | `120` | freshness window for `v2`, inclusive, clamped to 1–3600. Edge and control plane clocks must agree within it (NTP) |
| `CT_CP_EDGE_HEARTBEAT_REFUSE_V1` | control plane | off | `1` refuses **signed v1** heartbeats (HTTP 403). Unsigned heartbeats of ids with no bound key are not affected (every edge without `CT_EDGE_HEARTBEAT_SIGN` and the control plane's own boot self-heartbeat send exactly those) |

Rules that hold regardless of the switches: once an id has completed one `v2` heartbeat, `v1` for that id is refused
(no downgrade, a captured old `v1` body cannot roll back state set by a newer `v2`). The bound key is changed only by a
signed rotation or by the host operator, never by the shared admin token alone (#948, below).

**Rollout (order does not matter, because the default accepts everything old):**

1. Deploy the edge and the control plane with the new binaries, signing still `off`. Nothing changes on the wire.
2. Control plane first or edge first, either works with `dual`: an old control plane ignores the unknown `proof_v2`
   field and verifies the `v1` pair; a new one verifies `v2` and ignores the `v1` pair. Set `CT_EDGE_HEARTBEAT_KEY_FILE` +
   `CT_EDGE_HEARTBEAT_SIGN=dual` per edge. A `v2`-only edge against a not-yet-upgraded control plane is accepted but
   **unprotected** (the old control plane reads it as unsigned and binds nothing).
3. Check the control plane log: `v1` heartbeats are logged as `deprecated v1 proof`. When none remain, optionally set
   `CT_CP_EDGE_HEARTBEAT_REFUSE_V1=1`, and switch edges to `v2` once no control plane that sees them can be rolled back.

**Rollback:** the bound key lives in `mesh_edges.pubkey`, which an old control plane also reads. A `dual` edge keeps
working against it (it verifies the `v1` pair). A `v2`-only edge does not: set `CT_EDGE_HEARTBEAT_SIGN=off` **and** run
`edge-unbind` for that id (below), or go back to `dual`. The new column `mesh_edges.hb_seq` is additive and ignored by old binaries.

**Symptoms.** `ct-edge: signed mesh heartbeat refused by the control plane (403): ... freshness window` = clock skew
between edge and control plane (fix NTP; the edge's `last_seen` goes stale meanwhile, so lookups stop resolving to it).
`... sequence is not newer` after an edge host's clock was **set back** past its last heartbeat = `edge-unbind` that id (below).

**Reading a mesh-relay failure (#549).** Once `CT_EDGE_MESH_RELAY_ENABLED` is on, a browser
request for a peer-owned hostname can fail in two ways that look identical from the browser
(both are a 000) but have opposite causes. The edge log distinguishes them, and each is bounded
at 10 s — neither can hold the connection open indefinitely any more:

| log line contains | what it means | where to look |
|---|---|---|
| `did not complete the dial+TLS handshake` | the peer edge is **not reachable** — no TCP, or TCP but no TLS | network path, firewall, or a stale `peer_addr` in the ownership registry (the peer edge's `CT_EDGE_PUBLIC_ADDR`) |
| `sent no acknowledgement` | the peer edge **is reachable but is not answering the mesh-relay role** | the peer edge process itself: hung, or not configured with the same shared admin token |

A *wrong* admin token is a third, distinct case: it is refused immediately with
`peer edge refused mesh-relay`, not a timeout. Silence and refusal are different symptoms —
do not treat a timeout as an authorization problem.

**Corpse detection is keepalive-only for a clean exit.** A parked `:443` leg whose client
dies **hard** (RST) is flagged on any client version. A leg whose client exits **cleanly** is
flagged only when it negotiated the keepalive ALPN — on a plain leg the same EOF is
indistinguishable from a legacy half-close, so the edge deliberately tolerates it rather than
tear down a healthy old client. Such a park then lives until its TTL and can still be paired
in that window.

The `keepalive="no"` row above is therefore also the size of the population this does not
cover. It is not a fault to fix here: without the ALPN the two cases are the same bytes on
the wire.

**Read `ct_edge_channel_park_legs_total` before you raise it (#558).** The longer TTL and
#500's keepalive ticks both apply *only* to a leg whose client negotiated the
`ct-edge-channel-ka` ALPN. The counter splits admitted `:443` legs by exactly that flag:

```
ct_edge_channel_park_legs_total{keepalive="yes"} …   <- the long TTL applies to these
ct_edge_channel_park_legs_total{keepalive="no"}  …   <- these keep the 30s default
```

With `yes` at zero, raising the value changes nothing however high you set it, and the
absence of any effect would otherwise be indistinguishable from the setting not being picked
up — opposite problems with opposite fixes. `no` is not a fault: a browser member on `:4437`
cannot choose an ALPN at all.

**After you raise it, stop reading the ratio as adoption.** These are ADMISSIONS, not members.
A longer TTL makes each keepalive leg re-park far less often while plain legs keep their 30 s
cycle, so the `yes` share falls by construction. Measured on 2026-08-18: 82 % before the raise,
60 % after, with no client change at all. Use it to answer "does the setting apply to anyone"
before the change; afterwards the number that shows the effect is the reap rate
(`ct_edge_channel_park_reaped_total`, 11.1/min → 2.3/min in the same experiment).

**Park churn has two causes, and they need opposite responses.** A parked leg disappears
either because its TTL ran out with no partner, or because the *same holder* re-joined past
the per-member park-queue cap and superseded its own oldest park. On the wire the two are
deliberately identical — both send the park-expiry signal so a live client re-parks instead
of misreading the close as a refusal — so only the counters tell them apart:

```
ct_edge_channel_park_reaped_total      …   <- nobody is coming: idle parks aging out
ct_edge_channel_park_superseded_total  …   <- one holder keeps re-joining: a retry storm
```

A rising *reap* rate points at the TTL (see `CT_EDGE_KA_PARK_TTL_SECS` below). A rising
*supersede* rate points at a client, and is the failure the join backoff (#231/#250) exists
for — chasing it with a longer TTL makes it worse, not better. Before the supersede counter
existed this second case incremented nothing at all: legs vanished, the reap counter stayed
flat, and parks-minus-reaps drifted upward looking like healthy live parks.

No alert threshold is stated here on purpose. A supersede has never been observed in this
deployment, so any number written down now would be invented rather than measured; the
counter comes first, the rule after a baseline exists.

**`CT_EDGE_KA_PARK_TTL_SECS` has a rollout order, not just a value.** A KA-negotiated park is
observed (10 s NUL ticks, corpse detection ≤10 s), so a longer TTL is no resource risk and
ends the idle re-park cycle. But raising it before the deployed agents carry the tick-based
wait contract (**ct-agent ≥ v0.5.0**) makes an older client's 45 s admission bound fire
first: the pair then cycles at 45 s with stale parks holding cap permits. Roll the fleet
first, then raise this — the reverse order buys the cycling it was meant to end.

### A listener that was configured but never bound

`/healthz` fails 60 s after the edge decides to run a listener that then does not start.
This covers a bind that fails outright (port taken, address not assignable, no permission)
and an address the operator mistyped — both are listeners that were asked for and not
delivered. The body names the one that is missing:

```
channel broker loop(s) not serving: :443 front door (never started, expected 72s ago)
```

**This restarts the container**, because the container healthcheck probes `/healthz`. For the
common real case — the previous container has not released the port yet — that heals by
itself. For a permanent conflict it produces a visible restart loop instead of an edge that
runs, answers 200, and serves nothing. That is deliberate: before it, a failed `:443` bind
reached only a single stderr line while every tunnel was dead.

Health-gating (a failed bind restarts the container): `CT_FRONT_DOOR`,
`CT_EDGE_BROWSER_LISTEN`, `CT_EDGE_CHANNEL_LISTEN`, the channel relay, `ws-channel`.

`CT_EDGE_HTTP_REDIRECT` is **advisory**: watched and reported, never fatal. Restarting every
live tunnel to recover a plain-http redirect would do more damage than the fault, so its
death must not fail `/healthz` — but it must not be invisible either, which is what it was
while "fatal" and "unregistered" were the only two options. Read which is which:

```
ct_edge_listener_loop_health_gating{listener=":443 front door"} 1   <- its death restarts the edge
ct_edge_listener_loop_health_gating{listener=":80 redirect"}    0   <- reported only
```

Because nothing restarts on an advisory failure, **nothing heals it either**: the
`edge-watch.sh` mail is the only notice a dead `:80` redirect ever produces. It fires on
"expected but never seen", which is precisely a failed bind.

### The control plane's opt-in switches

The loops below and the topology switch are **off unless switched on**, and they are switched on by the literal `1`:

| variable | default | meaning |
|---|---|---|
| `CT_CP_ACME_BROKER_ENABLED` | off | the Rot/Gelb/Grün certificate-admission broker. A deployment that never sets it simply never promotes a tunnel past Rot — turning the feature on is a deliberate operator action, not a side effect of upgrading |
| `CT_CP_ACME_BROKER_TICK_SECS` | `60` | how often that broker runs |
| `CT_CP_DIRECT_PROBE` | off | the direct-serving reachability probe (#517 V3, slice 3). It **only probes and records** the hysteresis state — no DNS is touched, so enabling it changes no live routing; it makes the probe decisions observable before a later slice wires them to records |
| `CT_CP_DIRECT_PROBE_TICK_SECS` | `30` | how often that probe runs |
| `CT_CP_TOPOLOGY_V2` | off | the control plane's part of the signed topology (`ct-topology/2`, ADR-0029): routes under `/topology/v2` and `/me/topology/v2` and their `topo2*` tables. Only a build with the feature `ct-wrap` has it at all, and even that build mounts nothing and creates no table until this is the literal `1`. Switching it off again removes the routes but leaves every stored row in place; switching it on again picks them up. Sealed intakes verify the sealing header against a key that does not come from the request. A deletion asked for with the login alone waits 7 days (the owner key deletes at once). **Keep the switch off until the control plane is given the real client address**: behind a proxy the address of the connection is the proxy's, so the module's per-address budget is one budget for everybody, and the module refuses to start switched on unless `CT_CP_TOPOLOGY_V2_PEER_ADDR=1` is set, which is for test setups only. **Before rolling back to a build without the module, erase the topologies that should go.** An account that is deleted while such a build runs (self-service or by an administrator) keeps its `topo2*` rows and the channel rows owned by `topo2:<id>`: that build does not know the tables, and the next build with the module cannot tell the rows from a live topology. To remove them, run the administrator's account deletion for that subject again from a build that has the module (the admin page, repeatable; it erases the topologies whether the switch is on or not). The page that asks before an account is deleted lists the signed topologies that go with it; the deletion of an account with the login alone is immediate, because it ends everything the account has (the 7-day wait is for deleting one topology). A checkpoint or a call-off of a deletion that sends `x-ct-body-sha256` (the SHA-256 of its body, covered by the signature) and is signed with the owner key is served from a lane of its own when the shared pools are full. Needs a restart |

### Per-CA ACME EAB credentials

The broker's `pick_ca` step attaches External Account Binding credentials to any assigned CA
that requires them — one fixed `(kid, hmac)` pair per CA, same trust tier as a `directory_url`
itself. Unset for a given CA ⇒ that CA is simply never assigned (no EAB, no issuance). Let's
Encrypt needs none of these.

| variable | CA |
|---|---|
| `CT_CP_ACME_EAB_ZEROSSL_KID` / `CT_CP_ACME_EAB_ZEROSSL_HMAC` | ZeroSSL |
| `CT_CP_ACME_EAB_GTS_KID` / `CT_CP_ACME_EAB_GTS_HMAC` | Google Trust Services |
| `CT_CP_ACME_EAB_SSLCOM_KID` / `CT_CP_ACME_EAB_SSLCOM_HMAC` | SSL.com |

**Only the exact string `1` counts.** `true`, `yes` and `on` leave the loop off, silently — the
vocabulary differs from the flood-control limits, which do accept `off`/`false`/`none` as an
opt-out. Do not assume one convention covers both.

Because a mistyped value fails quietly, **confirm from the log rather than from the
environment**: each loop prints one line at startup when it is on
(`ct-cp: acme_broker …`, `ct-cp: direct-serving reachability probe loop ON (…s, CT_CP_DIRECT_PROBE)`).
No line means off — whether that was intended or a typo.

Current deployment (checked 2026-08-17): broker **on** at the 60 s default, direct probe
**off**.

## Escalation & scope

Availability against a **funded** abuser and censorship/lawful-process handling
are operational/jurisdictional, not covered by the software — see
[SPEC §9](../SPEC.md) and the [threat model](../security/threat-model.md).

## Edge-Wächter (`scripts/edge-watch.sh`)

Läuft per Cron alle 10 Minuten und meldet sich nur bei einer Störung — geprüft wird der
**laufende** Edge, nicht die Konfiguration:

| Signal | Anlass |
|---|---|
| Container weg / nicht laufend / Neustartzähler gestiegen | verlässliches Down-Signal |
| `/healthz` antwortet nicht oder meldet Fehler | hängender Prozess; seit #539 auch „vorgesehener Broker-Loop nie angelaufen" |
| Park-Gauge > 80 | #522: Leichen sammeln sich, TCP-Park-Reaper arbeitet nicht mehr |
| `refused-111`-Signatur im Log (15-Minuten-Fenster) | #522: Auslieferung an einen toten Park |
| Broker-Loop-Schlag älter als 60 s | Channel-Joins über diesen Transport bleiben stehen |
| Restlaufzeit der Edge-Leaf-Zertifikate < 14 Tage (`CT_EDGE_CERT_MIN_DAYS`) oder abgelaufen | #1041: die 90-Tage-Leafs werden nur beim Start ausgestellt und im Prozess nicht rotiert; Gauge `ct_edge_leaf_cert_seconds_left` (negativ = abgelaufen). Abhilfe: Edge neu starten bzw. ausrollen — danach wieder ca. 90 Tage |
| Ein kanonischer Hostname liefert nicht seinen erwarteten Code | verlorener Hostname-Anspruch (#502), Agent mit veralteter Edge-IP, fehlgeschlagene Rehydrierung |
| Portal (`bunsenbrenner.org/`) oder Keycloak-**Realm** (`auth…/realms/ct-demo`) antwortet falsch | die beiden Kernadressen; der Realm-Pfad ist bewusst gewählt (siehe unten) |

Zwei Entwurfsentscheidungen, beide aus Fehlschlägen gelernt:

- **Ein fehlgeschlagenes `docker exec` ist kein Down-Signal.** Der Vorgänger hat damit
  zweimal bei gesundem Edge fehlgefeuert; maßgeblich ist `State.Running` bzw. der
  Neustartzähler.
- **Antwortet die Sonde nicht, obwohl der Container läuft, ist das ein Befund** und kein
  Grund zu schweigen. Eine Prüfung, die nicht laufen konnte, darf nicht wie eine bestandene
  aussehen.

Die Dienstprüfung ist bewusst der wichtigste Punkt der Liste: Die Zeilen darüber prüfen den
**Prozess**, und jeder reale Ausfall dieses Betriebs hat den Edge gesund gelassen und die
Tunnel totgelegt. Zwei Vorkehrungen gegen Falschalarme, beide aus Fehlern gelernt:

- **Kein Urteil im Rehydrations-Fenster.** Lief der Edge weniger als 90 s, wird nicht
  geprüft — und das wird ausdrücklich gesagt („das ist kein Freispruch"), statt still
  übersprungen zu werden.
- **Zwei Durchgänge mit 30 s Abstand statt einer Salve.** Nur was beide Male fällt, ist ein
  Alarm; dichtes Nachfassen hat am 15.08. einen 70-Prozent-Ausfall vollständig verdeckt.

**Warum die Realm-URL und nicht die Keycloak-Startseite:** gemessen am 17.08. antwortet
`auth.bunsenbrenner.org/` mit 302, `…/realms/ct-demo` mit 200 und ein nicht existierender
Realm mit 404. Nur der Realm-Pfad unterscheidet also den Fall, der hier tatsächlich eingetreten
ist — am 16.08. lag die Auth-Ebene ~6 Minuten, weil die Realm-Importdatei den Start verhinderte.
Eine Sonde auf die Startseite hätte dabei geschwiegen.

**Der Hinweistext richtet sich auch nach der ART des Fehlschlags**, nicht nur nach der
Adresse — der Unterschied entscheidet, wo man sucht:

| beobachtet | Bedeutung | wo suchen |
|---|---|---|
| `000` | keine Antwort | Transportebene: Hostname-Anspruch, Agent mit veralteter Edge-IP, fehlgeschlagene Rehydrierung |
| `5xx` | der Tunnel hat **zugestellt**, der Origin meldet einen Fehler | beim Dienst hinter dem Agenten — der gehört oft einem Peer, nicht diesem Host |
| sonstige Abweichung | weder Transport noch Origin | meist geänderte Weiterleitung oder Login-Gate; erwarteten Wert prüfen |

Am 17.08. um 06:00 schlug der Wächter zum ersten Mal echt an: `llm-34a13a96` lieferte zweimal
im Abstand von 30 s eine `500`. Der damalige Hinweis riet zu Tunnel-Ursachen — die erzeugen
aber eine `000` und niemals eine `500`. Wer daraufhin am Tunnel gesucht hätte, hätte an der
falschen Stelle gesucht; daher die Aufschlüsselung oben.

**Der Hinweistext richtet sich außerdem nach der Klasse der Adresse.** Fällt eine Kernadresse, verweist die Meldung
auf Keycloak-Start und Realm-Import; fällt ein Demo-Tunnel, auf Hostname-Anspruch, Agent-IP und
Rehydrierung. Ein Hinweis, der bei einem Keycloak-Ausfall nach dem Hostname-Anspruch suchen
lässt, schickt in die falsche Richtung und ist schlechter als gar keiner.

Ein sinkender Neustartzähler gilt als Deploy (der Container wurde neu erzeugt) und setzt nur
den Bezugspunkt neu. Gleiche Meldungen werden für 6 Stunden nicht erneut gemailt; Logzeile
und Exit-Code bleiben davon unberührt.

    tail /var/tmp/cads-edge-watch/cron.log     # Verlauf
    ./scripts/edge-watch.sh                    # von Hand, Exit 0 = still

## Restore and host-local compose overlays

`scripts/restore-selfhost.sh` and `scripts/deploy-selfhost.sh` build the compose file set from one
place (`scripts/lib-compose.sh`): the base file, `--frontdoor`/`--sso`, and the overlays the
deployment's `.env` opts into (relay, masque, admin). Files that live **outside** the repository
(a site file with fixed container IPs, an image pin) cannot be found that way. List them in the
host's `docker/deploy/.env` (it is part of the backup snapshot):

```
CT_COMPOSE_SITE_OVERLAYS=/home/ops/site.compose.yml:~/db-pin.compose.yml
```

Colon-separated, absolute paths (a leading `~/` is `$HOME`), appended after the repo overlays in
that order. A relative path or a file that does not exist aborts the script with the path named,
before anything is stopped or started. Before a restore or redeploy, print the resolved list and
compare it with what is running (read-only):

```bash
scripts/compose-files.sh --frontdoor --sso            # or: scripts/restore-selfhost.sh --print-compose-files
docker inspect <edge-container> --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}'
```

The site files themselves are not in the snapshot: copy them to the new host before restoring.

### After a restore: agent keys (scimbe/ct-agent#524)

A restore puts the control plane's database back to the time of the snapshot. Whatever happened to
agent keys after that time is not in it: a key that was bound for the first time, one the owner
reset, a tunnel handed to another account. Left alone, that would let whoever knows a tunnel's
routing token bind a key of their own first -- and let a key the owner had reset away renew.

The control plane signs what it hands the edges -- per tunnel (every bound tunnel, the first bind
included) the floor, a change number and the random id of the last change, and for the database a
random id and a change counter -- and the edges keep and report exactly that, in memory and in
`CT_EDGE_AGENT_KEY_STATE_FILE`, at every poll (30 s). The notes are signed with a key pair of their
own that lives in the database (so a restore brings it back and a changed issuer key does not
matter); its public half comes to the edges with the state. An edge verifies the notes when it loads
its state file and drops what does not verify, against the note key it **pinned on its first contact
with a control plane** (a file `<state file>.pin` next to the state file, which holds the database id
and note key; the key a state file carries itself is never what checks that file). So a state file
without its `.pin` is not believed until the control plane has answered once (an edge from before the
pin takes its floors from the control plane's next answer). The control plane believes only
its own signatures for its own database id; anything else (made up, another installation, a staging
edge pointed here) is ignored and counted. So an edge can prove a restore but not invent one. A
control plane that finds an edge holding a note it never issued puts the tunnels it cannot vouch for
under the owner's reset code, logs `agent-key: database behind an edge: N tunnel(s) changed after the
restored copy, M without a key row ...` and writes the audit entry `agent_key_restore_detected`:

* a tunnel the edge holds a note for whose change id the database never made (bound, reset, rotated
  or transferred after the snapshot -- whatever the counters say, so a restored database that has
  meanwhile made many first binds is found too): its bound key is burned, no key is bound without
  the owner's code;
* a tunnel that has no key row in the snapshot: no key is bound for it without the owner's code
  (it may have been bound after the snapshot -- it is not left to the first comer). Tunnels created
  afterwards are first-key-wins as before.

After every start of the control plane, first keys wait (HTTP 503, the agent retries; the log says
`a first key for tunnel ... waits -- no edge has reported`) until one edge has reported to that
process. There is no time limit: a tunnel cannot register without an edge anyway. Renewals and
registrations never wait. `CT_CP_AGENT_BINDING_WAIT_FOR_EDGE=0` turns the wait off.

**A control plane that was rebuilt on purpose** (another database id or another note key): an edge
holding the pin of the previous one does NOT take the new one silently. It keeps the floors it holds,
counts `ct_edge_agent_key_authority_refused_total` and logs `WARNING -- agent-key: ... its notes are
refused and the floors held stay`. To accept the new database, name it on the edge:
`CT_EDGE_AGENT_KEY_ACCEPT_DB=<database id>:<note key>` (hex, 32 and 64 characters; the warning prints
exactly this value -- compare it with what the rebuilt control plane should be before you set it,
that comparison is the confirmation) and restart the edge; it then
drops the old database's floors, takes the new ones and moves the pin. A restore of the same
database (same id and key) needs nothing. Taking the variable out again afterwards is fine; leaving it
changes nothing as long as the control plane stays the one it names.

A restore burns the tunnels it finds changed **as of the moment it is found**, not as of the
floor the edge held: a binding the first comer got in the window is cut off at the edges at once, not
after its 14 days.

When an owner resets a key (or a restore burns one), the edge also ends that key's parked TCP-fallback
connections (and those that proved nothing); the agent registers again at once, a parked connection
proven with the new key stays.

**A clock that jumped.** No floor further in the future than 5 minutes is ever signed or accepted. If
a reset happened while the control plane's clock was far ahead, the tunnel's floor is in the future,
is not handed out, and no usable binding can be issued for it. On the control-plane host run
`ct-control-plane agent-key-lower-floor <tunnel-id> <unix-seconds>` (`CT_CONTROL_PLANE_DB` selects the
database; audited as `agent_key_floor_set`): the floor is signed again under a newer number, which
the edges take over the one they hold. The command refuses a value below a floor that is not in the
future (that would let through bindings an owner's reset cut off); `--force` does it anyway and the
audit entry says so.

Nothing stops a running tunnel at that moment: bindings that are out verify at the edge until they
expire (14 days by default). **What the owner does**, per tunnel, on the tunnel's "Agent key" page:
press *Reset the agent key*, copy the one-time code (shown once, valid 24 hours), then on the
agent's machine `ct-agent agent-key init --force` and `ct-agent agent-key enrol --reset-code-file
<file>` (a container: mount the file and set `CT_AGENT_KEY_RESET_CODE_FILE`). Say so in the
restore announcement; the audit entries name the tunnels.

Do this after a restore, in this order: restore, start the control plane, **keep at least one edge
running with its state file** (do not delete `CT_EDGE_AGENT_KEY_STATE_FILE` on the edges), wait one
poll (30 s) and look for the log line above. Limits: an edge that was off, or whose state file is
gone, holds nothing to prove with; if every edge lost its state at the same time, nothing is
detectable and the wait above is all there is. A change the edges did not yet see (the last 30 s
before the loss) is not detectable either.
