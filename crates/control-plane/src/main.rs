//! CADS Tunnel Control-Plane service (M13.3, durable since M18.4d).
//!
//! Serves the enrollment + registry/rendezvous + billing HTTP API over TCP,
//! backed by a durable SQLite database so state survives a restart. Thin and
//! stateless-of-secrets (ADR-0017): holds no Agent private key or payload.
//!
//! Configuration: `CT_CONTROL_PLANE_LISTEN` (default `0.0.0.0:8090`),
//! `CT_CONTROL_PLANE_DB` (default `control-plane.db`),
//! `CT_PAYMENT_WEBHOOK_SECRET` (the payment provider's webhook signing secret;
//! if unset, a random secret is used so the webhook accepts nothing — payment is
//! effectively disabled until a real secret is configured), `CT_PORTAL_SESSION_KEY`
//! (#294: the portal session cookie's HMAC key — a **distinct** secret from the
//! webhook one, since that one is shared with an external payment provider; if
//! unset, a random key is used, so sessions just don't survive a restart until
//! it's set), and `CT_OIDC_ISSUER` + `CT_OIDC_PUBKEY_PATH` (the Keycloak realm
//! issuer and a PEM file with the realm's RSA public key; when both are set the
//! authenticated `/me/*` endpoints are mounted, otherwise they are absent), and
//! `CT_ADMIN_SUPER_EMAIL` (ADR-0025 — the one Google account allowed to reach
//! the admin console and manage other admins; **required**, no default: this
//! process refuses to start without it, same fail-closed posture as
//! `CT_EDGE_ADMIN_TOKEN`), and `CT_BRIDGE_HOLDER_KEY` + `CT_BRIDGE_NOISE_KEY`
//! (Agent-bridges-v2 — the shared identity this deployment dials the
//! platform's own channel broker with, on a tunnel owner's behalf, from the
//! portal's "Agent bridges" page; 64 hex chars each, **optional** -- unlike
//! `CT_ADMIN_SUPER_EMAIL`/`CT_EDGE_ADMIN_TOKEN`, this degrades gracefully
//! (same posture as `edge_admin`/`CT_CP_EDGE_ADMIN_URL`): if unset or
//! malformed, the dialer is simply disabled and the two Agent-bridges portal
//! routes 503 clearly, rather than the whole process refusing to boot for a
//! brand-new, non-essential feature) plus the optional `CT_CHANNEL_BROKER`
//! (host:port of that broker; defaults to this deployment's own production
//! broker address if unset -- not a secret either).

use std::net::SocketAddr;
use std::sync::Arc;

use ct_control_plane::oidc::{verifier_from_jwks, verifier_from_jwks_with_retry, OidcVerifier, OidcVerifierHandle};
use ct_control_plane::service::persistent_control_plane_router;

/// Fetch a realm JWKS document over HTTP(S) for the startup verifier (#42 KC2-c).
/// Best-effort: any transport/status/parse failure yields `None`, so a missing or
/// not-yet-ready IdP leaves the /me/* endpoints disabled rather than aborting boot.
///
/// #295: a bare `reqwest::Client::new()` has no timeout, so a hanging IdP (or a
/// MITM on an `http://` `CT_OIDC_ISSUER` that accepts the connection but never
/// answers) blocked `main()` forever — the control plane never finished booting
/// and never started serving anything, not even the unauthenticated routes. The
/// portal's own OIDC back-channel already guards this (#96, `oidc_http_client`),
/// but that's a private helper of the `portal` module, unreachable from this bin
/// crate; this mirrors its bound (10s total + 5s connect) rather than sharing it.
/// A timeout here just becomes another `None` — fail-fast into "/me/* disabled",
/// never a hang.
fn jwks_fetch_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn fetch_jwks(url: String) -> Option<serde_json::Value> {
    let resp = jwks_fetch_client().get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        eprintln!("ct-control-plane: JWKS fetch {url} -> HTTP {}", resp.status());
        return None;
    }
    resp.json::<serde_json::Value>().await.ok()
}

/// #82 SEC82b: apply the opt-in bearer-token audience requirement, if configured.
fn apply_access_aud(v: OidcVerifier, access_aud: Option<&str>, client_aud: &[(String, String)]) -> Arc<OidcVerifier> {
    let v = v.require_client_audiences(client_aud.to_vec());
    match access_aud {
        Some(aud) => Arc::new(v.require_audience(aud)),
        None => Arc::new(v),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // #948: host-local lost-key recovery for an edge identity binding. Deliberately a
    // command on the host (it needs the database file) and not an endpoint: the shared admin
    // token every edge holds must not be able to clear a binding. Runs before anything
    // else is initialised and exits.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("edge-unbind") {
        let Some(id) = args.next() else {
            eprintln!("usage: ct-control-plane edge-unbind <edge-id>   (CT_CONTROL_PLANE_DB selects the database)");
            std::process::exit(2);
        };
        let db = std::env::var("CT_CONTROL_PLANE_DB").unwrap_or_else(|_| "control-plane.db".to_string());
        return match ct_control_plane::edge_mesh::unbind_on_host(&db, &id) {
            Ok(msg) => {
                println!("{msg}");
                Ok(())
            }
            Err(e) => {
                eprintln!("edge-unbind: {e}");
                std::process::exit(1);
            }
        };
    }
    // scimbe/ct-agent#524: host-local repair of a binding floor that a clock jump pushed into the
    // future. A command on the host, not an endpoint, like edge-unbind.
    if std::env::args().nth(1).as_deref() == Some("agent-key-lower-floor") {
        let (id, floor) = (std::env::args().nth(2), std::env::args().nth(3).and_then(|v| v.parse::<u64>().ok()));
        let force = std::env::args().skip(4).any(|a| a == "--force");
        let (Some(id), Some(floor)) = (id, floor) else {
            eprintln!("usage: ct-control-plane agent-key-lower-floor <tunnel-id> <unix-seconds> [--force]   (CT_CONTROL_PLANE_DB selects the database)");
            std::process::exit(2);
        };
        let db = std::env::var("CT_CONTROL_PLANE_DB").unwrap_or_else(|_| "control-plane.db".to_string());
        return match ct_control_plane::agent_key_issuer::lower_floor_on_host(&db, &id, floor, force) {
            Ok(msg) => {
                println!("{msg}");
                Ok(())
            }
            Err(e) => {
                eprintln!("agent-key-lower-floor: {e}");
                std::process::exit(1);
            }
        };
    }
    // Post-quantum hybrid TLS key exchange for every rustls/quinn config of this process
    // (CT_TLS_PQ_ONLY=1 drops the classical fallback); see ct_common::tls_provider.
    ct_common::tls_provider::install_default();
    eprintln!("ct-control-plane: {}", ct_common::tls_provider::describe());
    let listen: SocketAddr = std::env::var("CT_CONTROL_PLANE_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:8090".to_string())
        .parse()?;
    let db = std::env::var("CT_CONTROL_PLANE_DB").unwrap_or_else(|_| "control-plane.db".to_string());

    // ADR-0025 Decision 2: the admin console's super-admin is a startup-configured
    // invariant, not just "whoever happens to be first in the `admins` table" --
    // fail-closed, same posture as `CT_EDGE_ADMIN_TOKEN` (crates/edge/src/serve.rs):
    // this process refuses to come up at all rather than silently booting an admin
    // surface with no super-admin asserted (or, worse, one no session could ever
    // satisfy). Every other admin-identity check in later phases traces back to
    // this one value.
    let super_admin_email = ct_control_plane::admin_identity::super_admin_email_from_env()?;
    ct_control_plane::service::edge_admin_token_from_env()?;
    // #862 item 4: a previous admin token, accepted for verification only while the edges
    // are rolled onto the new one. Malformed, or set without a valid current token, refuses
    // to start (fail closed) -- it is never silently ignored.
    if let Some(prev) = ct_control_plane::key_rotation::admin_token_previous_from_env()? {
        ct_control_plane::key_rotation::install_previous_admin_token(prev);
        eprintln!(
            "ct-control-plane: CT_CP_EDGE_ADMIN_TOKEN_PREVIOUS is ACTIVE -- the previous admin token is \
             still accepted for verification (never sent); remove it once every edge uses the new one"
        );
    }
    let admin_store = Arc::new(ct_control_plane::storage::SqliteAdminStore::open(&db)?);
    let admin_identity = Arc::new(ct_control_plane::admin_identity::AdminIdentity::new(
        admin_store,
        super_admin_email.clone(),
    ));
    // Idempotent (INSERT OR IGNORE under the hood) -- safe, and necessary, on
    // every boot: a fresh DB has no `admins` row at all yet, and a pre-existing
    // one must not gain a duplicate or a refreshed `added_at` just from
    // restarting. Best-effort like every other DB-backed startup self-heal in
    // this file (e.g. the edge_mesh backfill in `persistent_control_plane_router`)
    // -- a transient DB hiccup here logs loudly and retries next boot rather than
    // aborting a process whose *configuration* (the env var above) was valid.
    if let Err(e) = admin_identity.ensure_super_admin_seeded() {
        eprintln!(
            "ct-control-plane: WARNING -- failed to seed super-admin row for {super_admin_email}: {e} \
             (will retry next boot)"
        );
    }
    eprintln!("ct-control-plane: admin console identity enabled (super-admin={super_admin_email})");

    // The webhook signing secret must match the payment provider's. If it is
    // unconfigured, fall back to an unguessable random secret so no attacker can
    // forge a "payment succeeded" event — payment is simply inert until set.
    let webhook_secret = match std::env::var("CT_PAYMENT_WEBHOOK_SECRET") {
        Ok(s) if !s.is_empty() => s.into_bytes(),
        _ => {
            eprintln!(
                "ct-control-plane: CT_PAYMENT_WEBHOOK_SECRET unset — payment webhook disabled"
            );
            let mut buf = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut buf);
            buf.to_vec()
        }
    };

    // Mount the authenticated /me/* endpoints when OIDC is configured. Preferred
    // (#42 KC2-c): CT_OIDC_ISSUER alone — the realm's RS256 signing key is fetched
    // from its JWKS (<issuer>/protocol/openid-connect/certs) at startup, no manual
    // key export. CT_OIDC_PUBKEY_PATH remains an explicit offline override (the
    // realm's RSA public key in PEM), taking precedence when set.
    // #328: track the issuer separately so a JWKS-path failure (the only retryable
    // case — a bad/missing CT_OIDC_PUBKEY_PATH aborts boot outright via `?` above,
    // and an unset CT_OIDC_ISSUER has nothing to retry) can be picked up by a
    // background self-heal task below, instead of permanently disabling `/me/*`
    // for the rest of this process's life. Recurred live twice in one session
    // before this fix (a transient Keycloak/network blip at exactly boot time).
    // #430: tracked whenever JWKS mode is in play (not just on a failed boot fetch,
    // unlike the old `retry_issuer` this replaces) -- a realm's signing key can
    // rotate at any time after a *successful* boot too, so the background task
    // below must keep running in the healthy case as well, not just self-heal a
    // bad boot.
    let mut jwks_issuer: Option<String> = None;
    let mut jwks_boot_failed = false;
    let oidc = match std::env::var("CT_OIDC_ISSUER") {
        Ok(issuer) if !issuer.is_empty() => match std::env::var("CT_OIDC_PUBKEY_PATH") {
            Ok(path) if !path.is_empty() => {
                let pem = std::fs::read(&path)?;
                let verifier = OidcVerifier::from_rsa_pem(&pem, &issuer)
                    .map_err(|e| format!("invalid OIDC realm key at {path}: {e}"))?;
                eprintln!("ct-control-plane: OIDC enabled (issuer={issuer}, key=PEM {path})");
                Some(verifier)
            }
            // #271: retry with a short backoff instead of one shot — a realm still
            // warming up, a rotated key not yet propagated, or a momentary network
            // blip at exactly this moment must not permanently disable /me/* for the
            // rest of this process's life. ~15.5s worst case across 6 attempts.
            _ => {
                jwks_issuer = Some(issuer.clone());
                match verifier_from_jwks_with_retry(
                    &issuer,
                    fetch_jwks,
                    &[0, 500, 1000, 2000, 4000, 8000],
                    |ms| tokio::time::sleep(std::time::Duration::from_millis(ms)),
                )
                .await
                {
                    Some(v) => {
                        eprintln!("ct-control-plane: OIDC enabled (issuer={issuer}, key=JWKS)");
                        Some(v)
                    }
                    None => {
                        eprintln!(
                            "ct-control-plane: CT_OIDC_ISSUER set but the realm JWKS had no usable RS256 key after retrying — /me/* disabled; retrying in the background (#328)"
                        );
                        jwks_boot_failed = true;
                        None
                    }
                }
            }
        },
        _ => {
            eprintln!("ct-control-plane: CT_OIDC_ISSUER unset — /me/* endpoints disabled");
            None
        }
    };
    // #82 SEC82b: opt-in bearer-token audience enforcement for /me/*. Keycloak
    // access-token audiences vary by client, so this stays off unless the operator
    // supplies their realm's field-checked access-token `aud` via CT_OIDC_ACCESS_AUD.
    // Read once and reused by both the boot-time verifier below and #328's
    // background retry task, so a self-healed verifier enforces the exact same
    // audience requirement a boot-time success would have.
    let access_aud = std::env::var("CT_OIDC_ACCESS_AUD").ok().filter(|s| !s.is_empty());
    if let Some(aud) = &access_aud {
        eprintln!("ct-control-plane: /me/* access-token audience enforced (aud={aud})");
    }
    // Per-client audience rules (on by default for the mobile app's client, `cads-mobile=ct-api`): the app holds
    // one access token per resource server, and a token minted for another service (e.g. the My Daily Idea
    // wrapper's `mydailyidea-api`) is refused here. `CT_OIDC_CLIENT_AUD=off` disables; a malformed value stops boot.
    let client_aud = ct_control_plane::oidc::parse_client_aud(
        &std::env::var("CT_OIDC_CLIENT_AUD").unwrap_or_else(|_| ct_control_plane::oidc::DEFAULT_CLIENT_AUD.to_string()),
    )?;
    for (c, a) in &client_aud {
        eprintln!("ct-control-plane: /me/* tokens of client {c} must carry aud={a}");
    }
    let oidc_handle = OidcVerifierHandle::new(oidc.map(|v| apply_access_aud(v, access_aud.as_deref(), &client_aud)));

    // #328/#430: self-heals a failed boot-time JWKS fetch (permanently disabled
    // /me/* used to need an operator restart to recover) AND periodically re-fetches
    // once healthy, so a realm signing-key rotation -- a routine Keycloak operation
    // -- doesn't turn into an outage for the rest of this process's life either. The
    // old version returned after its first success, which self-healed a bad boot but
    // never refreshed again in the (far more common) case where boot succeeded in
    // the first place. Runs whenever JWKS mode is configured, boot success or not.
    // `/status`'s `oidc_enabled` field (already shipped) reflects this handle live,
    // so a self-heal is observable the moment it happens, not just in process logs.
    if let Some(issuer) = jwks_issuer {
        let handle = oidc_handle.clone();
        let access_aud = access_aud.clone();
        let client_aud = client_aud.clone();
        tokio::spawn(async move {
            const PERIODIC_REFRESH: std::time::Duration = std::time::Duration::from_secs(600);
            const MAX_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(300);
            // A failed boot starts retrying soon (self-heal); a healthy boot already
            // has a fresh verifier, so its first re-fetch waits the full period.
            let mut delay = if jwks_boot_failed {
                std::time::Duration::from_secs(30)
            } else {
                PERIODIC_REFRESH
            };
            loop {
                tokio::time::sleep(delay).await;
                match verifier_from_jwks(&issuer, fetch_jwks).await {
                    Some(v) => {
                        eprintln!(
                            "ct-control-plane: OIDC verifier refreshed (issuer={issuer}, key=JWKS) — /me/* available (#328/#430)"
                        );
                        handle.set(apply_access_aud(v, access_aud.as_deref(), &client_aud));
                        delay = PERIODIC_REFRESH;
                    }
                    None => {
                        eprintln!(
                            "ct-control-plane: OIDC background refresh failed (issuer={issuer}) — retrying in {}s (#328/#430)",
                            delay.as_secs()
                        );
                        delay = std::cmp::min(delay * 2, MAX_RETRY_DELAY);
                    }
                }
            }
        });
    }

    // #535 / #536: check that Keycloak actually enforces the two promises this
    // process makes but cannot keep itself. #535: if the Browser-Plane gate
    // requires a verified email, the realm must really ask for the confirmation
    // instead of the gate trusting the claim blind. #536: if this control plane
    // can provision accounts, the `"temporary": true` password it hands out must
    // really have to be changed. On 2026-08-16 neither held -- both required-action
    // providers (`VERIFY_EMAIL`, `UPDATE_PASSWORD`) were unregistered, so the realm
    // flag was inert and one-time passwords were permanent, and nothing in the
    // system said a word. Pure diagnosis on stderr -- it never blocks or aborts
    // boot, and runs in the background so an unreachable Keycloak can't push four
    // admin round trips into this process's time-to-serving.
    ct_control_plane::keycloak_admin::spawn_startup_keycloak_enforcement_check();

    // #68: the customer-facing install one-liner (/portal/tunnels/{id}/install)
    // embeds this base URL. If it's unset it silently falls back to
    // https://localhost — useless for a real customer — so warn loudly at startup.
    if std::env::var("CT_PORTAL_BASE_URL").map(|s| s.is_empty()).unwrap_or(true) {
        eprintln!(
            "ct-control-plane: CT_PORTAL_BASE_URL unset — customer install one-liners will point at https://localhost; set it to your public portal URL (e.g. https://<zone>)"
        );
    }

    // #294: the portal session cookie's HMAC key MUST NOT be the payment webhook
    // secret — that secret is shared by definition with an external payment
    // provider, so reusing it as a session-signing key let anyone who learns it
    // forge a `ct_portal_session` for any subject (SESSION_CTX is a public label,
    // not a secret). A dedicated CT_PORTAL_SESSION_KEY; unset falls back to an
    // unguessable random key (same pattern as the webhook secret above) — the
    // portal simply forces a fresh login after every restart until it's set,
    // never a shared/guessable key.
    // #862 item 4: validate the previous key BEFORE the current one is defaulted, so a previous
    // key without a configured current key (which would otherwise become a random one) and an
    // invalid previous value both refuse to start.
    if let Some(prev) = ct_control_plane::key_rotation::session_key_previous_from_env()? {
        ct_control_plane::key_rotation::install_previous_session_key(prev);
        eprintln!(
            "ct-control-plane: CT_PORTAL_SESSION_KEY_PREVIOUS is ACTIVE -- session cookies signed with the \
             previous key are still accepted for verification (never used to sign); remove it once the \
             session lifetime has passed since the rollout"
        );
    }
    let session_key = match std::env::var("CT_PORTAL_SESSION_KEY") {
        Ok(s) if !s.is_empty() => s.into_bytes(),
        _ => {
            eprintln!(
                "ct-control-plane: CT_PORTAL_SESSION_KEY unset — using a random key \
                 (portal sessions won't survive a restart until it's set)"
            );
            let mut buf = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut buf);
            buf.to_vec()
        }
    };

    // Agent-bridges-v2: the shared bridge identity this deployment dials the
    // platform's own channel broker with, on a tunnel owner's behalf, from the
    // portal's "Agent bridges" page (`ct_common::channel_dial::dial_and_call`).
    // Graceful, NOT fail-closed -- same posture as `edge_admin` (`service.rs`'s
    // `CT_CP_EDGE_ADMIN_URL`/`CT_CP_EDGE_ADMIN_TOKEN`), not `CT_ADMIN_SUPER_EMAIL`'s.
    // The distinction that matters: `CT_ADMIN_SUPER_EMAIL` gates a privileged surface
    // whose *absence of a hard invariant* is itself the security concern (an admin
    // console with no asserted super-admin). Agent-bridges is a brand-new, optional,
    // non-essential feature -- crashing tunnels/channels/billing/every other route on
    // every future restart just because this one feature's keys haven't been
    // generated yet would be a disproportionate availability risk (see this
    // workspace's own standing "service stability first" priority) and would also be
    // internally inconsistent with `ApiState.bridge`'s own `Option<...>` type, which
    // already implies graceful absence. So: missing or malformed keys log a loud
    // warning and leave the bridge dialer disabled (`None`) -- the two new portal
    // routes already 503 clearly in that case -- rather than aborting boot.
    let bridge_identity = match resolve_bridge_keys(std::env::var("CT_BRIDGE_HOLDER_KEY").ok(), std::env::var("CT_BRIDGE_NOISE_KEY").ok()) {
        Some((bridge_holder_key, noise_bytes)) => {
            // The broker is the operator's own rendezvous address (the value ct-agent operators
            // set as their own CT_CHANNEL_BROKER). There is deliberately no default: a
            // default would send this deployment's bridge traffic to whoever wrote it. Same
            // graceful posture as the keys above -- name the missing value, disable the dialer.
            match bridge_broker_from(std::env::var("CT_CHANNEL_BROKER").ok()) {
                Err(msg) => {
                    eprintln!("ct-control-plane: WARNING -- {msg} -- Agent bridges dialer disabled");
                    None
                }
                Ok(bridge_broker_host) => {
                    match resolve_channel_addr("CT_CHANNEL_BROKER", &bridge_broker_host).await {
                        Ok(bridge_broker_addr) => {
                            // #745: the dial is TWO hops -- rendezvous on the broker, then the
                            // session on the relay port. Operators already configure the relay
                            // for ct-agent as `CT_CHANNEL_RELAY=host:port` (the CP installer
                            // emits it), so honor the same variable here; when unset, derive it
                            // the way the edge itself does (same host, `CT_CP_CHANNEL_RELAY_PORT`
                            // or 4436 -- `NetworkInfoResp` is the CP's own model of that port).
                            let bridge_relay_host = std::env::var("CT_CHANNEL_RELAY")
                                .ok()
                                .filter(|s| !s.trim().is_empty());
                            let relay = match &bridge_relay_host {
                                Some(host) => resolve_channel_addr("CT_CHANNEL_RELAY", host).await,
                                None => Ok(default_bridge_relay_addr(
                                    bridge_broker_addr,
                                    ct_control_plane::service::NetworkInfoResp::from_env().channel_relay_port,
                                )),
                            };
                            match relay {
                                Ok(bridge_relay_addr) => {
                                    eprintln!(
                                        "ct-control-plane: Agent bridges dialer enabled (holder={}, broker={bridge_broker_host}, relay={} ({}))",
                                        hex_encode_32(&bridge_holder_key.verifying_key().to_bytes()),
                                        bridge_relay_addr,
                                        bridge_relay_host.as_deref().unwrap_or("derived from the broker host")
                                    );
                                    Some((bridge_holder_key, noise_bytes, bridge_broker_addr, bridge_relay_addr))
                                }
                                Err(e) => {
                                    eprintln!(
                                        "ct-control-plane: WARNING -- CT_CHANNEL_RELAY={} did not resolve ({e}) \
                                         -- Agent bridges dialer disabled",
                                        bridge_relay_host.as_deref().unwrap_or("")
                                    );
                                    None
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "ct-control-plane: WARNING -- CT_CHANNEL_BROKER={bridge_broker_host} \
                                 did not resolve ({e}) -- Agent bridges dialer disabled"
                            );
                            None
                        }
                    }
                }
            }
        }
        None => None,
    };

    let app = persistent_control_plane_router(
        &db,
        &webhook_secret,
        &session_key,
        oidc_handle,
        admin_identity,
        bridge_identity,
    )?;

    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("ct-control-plane: listening on {listen}, db={db}");
    let client_addr = ct_control_plane::client_addr::setup(
        std::env::var("CT_CP_CLIENT_ADDR").ok().as_deref(),
        ct_control_plane::service::edge_admin_token_from_env().ok().flatten(),
        ct_control_plane::key_rotation::previous_admin_token_copy(),
    );
    eprintln!("{}", client_addr.startup_line());
    // Serve with connection info so the per-IP unauthenticated-writer rate limit
    // (#87 SEC87b-rl) can key on the client address.
    //
    // #400 (follow-up to #350/#376): #350 wired `.with_graceful_shutdown` but left the
    // drain UNBOUNDED -- "bounded by axum's own default per-connection idle limits and
    // server operators' own pod termination grace period", i.e. not actually bounded by
    // this process at all. `shutdown_fired` is a second, independently-observable copy of
    // the same shutdown event (the `shutdown_signal()` future itself can only be awaited
    // once, by `with_graceful_shutdown`) so `serve_with_bounded_grace` can start its own
    // grace clock at the exact moment shutdown was requested, not at process start.
    let (shutdown_tx, shutdown_fired) = tokio::sync::watch::channel(false);
    // #777: the dead-man alert loop (`ct_control_plane::alerts`) -- evaluates every
    // enabled tunnel alert against the edge once a minute and delivers signed webhooks.
    // Raced against the same shutdown event the server drains on, so a SIGTERM stops the
    // loop instead of leaving a tick's retries running past the grace period.
    tokio::spawn(ct_control_plane::alerts::run_alert_loop(
        ct_control_plane::alerts::AlertLoopConfig {
            db_path: db.clone(),
            edge_admin: ct_control_plane::alerts::edge_admin_from_env(),
        },
        shutdown_fired.clone(),
    ));
    // Failed pushes to the edge (a revoke, an access window) are recorded and retried here until
    // the edge confirms them.
    tokio::spawn(ct_control_plane::edge_push::run_edge_push_loop(
        ct_control_plane::edge_push::EdgePushLoopConfig {
            db_path: db.clone(),
            edge_admin: ct_control_plane::alerts::edge_admin_from_env(),
        },
        shutdown_fired.clone(),
    ));
    // #775 item 2: several housekeeping prune functions (join tokens, batch-issuance
    // idempotency records, bootstrap tokens, stale edge-mesh rows) existed with real,
    // tested implementations but no scheduled caller -- each table grew forever in a
    // real long-running deployment. Same shutdown wiring as the alert loop above.
    tokio::spawn(ct_control_plane::retention::run_retention_loop(
        ct_control_plane::retention::RetentionLoopConfig { db_path: db.clone() },
        shutdown_fired.clone(),
    ));
    // The client's address from the edge's front door (`CT_CP_CLIENT_ADDR`, off by default):
    // when on, the accept loop reads the PROXY v2 frame the edge writes first; when off, the
    // serve below is the one this process always had.
    let serve_fut: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>> = match client_addr {
        ct_control_plane::client_addr::Setup::On { .. } => Box::pin(ct_control_plane::client_addr::serve(
            listener,
            app,
            // `Setup::On` exists only with a valid current token; the previous one is looked up at
            // every connection, as the other places that verify the admin token do.
            ct_control_plane::client_addr::KeySource::following_rotation(
                ct_control_plane::service::edge_admin_token_from_env().ok().flatten().unwrap_or([0u8; 32]),
            ),
            async move {
                shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            },
        )),
        ct_control_plane::client_addr::Setup::Off { .. } => {
            let with_shutdown = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            // axum 0.7's `Serve`/`WithGracefulShutdown` only implement `IntoFuture`, not `Future`
            // directly (their `IntoFuture::IntoFuture` associated type is a crate-private,
            // unnameable wrapper) -- so a raw value can't be passed generically as `impl Future`
            // without first driving it through a real `.await` point. Wrapping it in this async
            // block does exactly that: the block itself is a genuine, nameable-as-`impl Future` type.
            Box::pin(async move { with_shutdown.await })
        }
    };
    serve_with_bounded_grace(serve_fut, shutdown_fired, shutdown_grace()).await?;
    Ok(())
}

/// #350: without this, a SIGTERM (a k8s rollout/restart is the real-world trigger) makes
/// `axum::serve` abort immediately -- dropping every in-flight request, including ones
/// that already kicked off a side effect elsewhere (an OIDC token exchange already sent
/// to the IdP, an edge revoke already in flight after the DB row is gone, a payment
/// webhook that already credited the ledger but hasn't finished responding). Waiting on
/// this future before `axum::serve` returns makes it drain in-flight connections instead
/// of cutting them off. #400: the wait is now explicitly bounded by
/// `serve_with_bounded_grace`, not left to axum's own defaults / the operator's own pod
/// termination grace period.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            std::future::pending::<()>().await;
            unreachable!();
        };
        sig.recv().await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    eprintln!("ct-control-plane: shutdown signal received, draining in-flight requests");
}

/// Default bound (#400) on how long the drain in `serve_with_bounded_grace` is given
/// once shutdown is requested before it forces an exit regardless of what's still in
/// flight. 30s: generous for a real in-flight request (even one with a side-channel HTTP
/// call to an IdP/payment provider) to finish, short enough to stay under common
/// container/pod termination grace periods (e.g. Kubernetes' 30s default
/// `terminationGracePeriodSeconds`) so this process exits on its own rather than being
/// SIGKILLed by the orchestrator.
const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 30;

/// Resolve `CT_CP_SHUTDOWN_GRACE_SECS` (#400): unset or unparseable falls back to
/// [`DEFAULT_SHUTDOWN_GRACE_SECS`] (fail-safe -- a typo must not silently produce an
/// unbounded or zero-length drain).
fn shutdown_grace() -> std::time::Duration {
    let secs = match std::env::var("CT_CP_SHUTDOWN_GRACE_SECS") {
        Err(_) => DEFAULT_SHUTDOWN_GRACE_SECS,
        Ok(s) => match s.trim().parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                eprintln!(
                    "ct-control-plane: invalid CT_CP_SHUTDOWN_GRACE_SECS '{s}' -- using default {DEFAULT_SHUTDOWN_GRACE_SECS}s"
                );
                DEFAULT_SHUTDOWN_GRACE_SECS
            }
        },
    };
    std::time::Duration::from_secs(secs)
}

/// Drives `serve_fut` (an already-constructed `axum::serve(...).with_graceful_shutdown(..)`,
/// or anything with the same `Future<Output = io::Result<()>>` shape) to completion, but
/// never waits more than `grace` PAST THE MOMENT shutdown was actually requested (observed
/// via `shutdown_fired`, a `watch` receiver that turns `true` at the exact instant the
/// signal future given to `with_graceful_shutdown` resolves) -- #400's bounded half of
/// #350's graceful-shutdown wiring, so a request that never finishes (a hung downstream
/// call, a slow/stalled client) can't hang shutdown forever. Before shutdown is requested,
/// the grace timer has not started, so normal request-serving is never itself bounded by
/// `grace`. Returns whichever of "served/drained cleanly" or "grace elapsed" happens
/// first; the caller (`main`) returning either way lets the process exit, which force-closes
/// anything `serve_fut` hadn't finished draining.
async fn serve_with_bounded_grace<F>(
    serve_fut: F,
    mut shutdown_fired: tokio::sync::watch::Receiver<bool>,
    grace: std::time::Duration,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    tokio::pin!(serve_fut);
    tokio::select! {
        biased;
        res = &mut serve_fut => res,
        _ = async {
            if !*shutdown_fired.borrow() {
                let _ = shutdown_fired.changed().await;
            }
            tokio::time::sleep(grace).await;
        } => {
            eprintln!(
                "ct-control-plane: shutdown grace period ({}s) elapsed with requests still in \
                 flight -- forcing exit (#400, CT_CP_SHUTDOWN_GRACE_SECS)",
                grace.as_secs()
            );
            Ok(())
        }
    }
}

/// The channel broker the bridge dialer connects through (`CT_CHANNEL_BROKER`, `host:port`). It names
/// an operator's infrastructure, so it has no default: unset or blank is an error that names the
/// variable (the caller disables the dialer and says so, it does not abort boot).
fn bridge_broker_from(value: Option<String>) -> Result<String, String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "CT_CHANNEL_BROKER is not set (host:port of this deployment's channel broker; there is no default)".to_string())
}

/// Parse a 64-hex-char environment variable's value into 32 raw bytes.
///
/// #606-safe (same hazard class as this crate's other hex parsers, e.g.
/// `client.rs::hex_decode_32`, `edge_mesh.rs::hex_decode_32`): `s.len()` is BYTE
/// length, so a malformed value containing a multi-byte UTF-8 character could pass
/// a naive length guard while a raw `&s[i*2..i*2+2]` slice lands mid-character and
/// panics. Chunks the ASCII bytes instead of slicing the `str`.
fn parse_hex_32_env(name: &str, s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{name} must be exactly 64 hex characters (32 raw bytes), got {} chars",
            s.chars().count()
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).expect("ascii-checked above"), 16)
            .map_err(|_| format!("{name} contains invalid hex"))?;
    }
    Ok(out)
}

fn hex_encode_32(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Resolve a channel-address variable's `host:port` (`CT_CHANNEL_BROKER` or, #745,
/// `CT_CHANNEL_RELAY`; a DNS name, not necessarily a literal IP -- e.g.
/// `broker.example:4435`) into a concrete [`SocketAddr`] once at startup, the way
/// `ct_common::channel_dial::dial_and_call` needs it. A plain `SocketAddr::from_str`
/// can't do this (it only accepts a literal IP:port, not a hostname);
/// `tokio::net::lookup_host` does the DNS lookup and this picks its first answer, same
/// "first result wins" posture as a typical resolver client. `var` is only used to name
/// the variable in the error text.
async fn resolve_channel_addr(var: &str, host_port: &str) -> Result<SocketAddr, String> {
    tokio::net::lookup_host(host_port)
        .await
        .map_err(|e| format!("{var} {host_port:?} could not be resolved: {e}"))?
        .next()
        .ok_or_else(|| format!("{var} {host_port:?} resolved to no addresses"))
}

/// #745: the relay address when `CT_CHANNEL_RELAY` is unset -- the broker's own host on
/// `relay_port` (`NetworkInfoResp::channel_relay_port`: `CT_CP_CHANNEL_RELAY_PORT` or
/// 4436), mirroring the edge's own default of "relay = rendezvous port + 1 on the same
/// listener host" (`ct_edge::serve::resolve_channel_relay_addr`). Pure, so it is
/// unit-testable without touching the process environment.
fn default_bridge_relay_addr(broker_addr: SocketAddr, relay_port: u16) -> SocketAddr {
    SocketAddr::new(broker_addr.ip(), relay_port)
}

/// The graceful (not fail-closed) half of `CT_BRIDGE_HOLDER_KEY`/`CT_BRIDGE_NOISE_KEY`
/// resolution -- pulled out of `main()`'s async body so it's directly unit-testable
/// without a Tokio runtime. `None` from either var, an empty value, or a malformed
/// hex value all take the same path: log a warning and disable the dialer, never
/// abort boot. See this crate's `main()` doc comment (top of file) for why this
/// posture was deliberately chosen over `CT_ADMIN_SUPER_EMAIL`'s fail-closed one.
fn resolve_bridge_keys(holder_hex: Option<String>, noise_hex: Option<String>) -> Option<(ed25519_dalek::SigningKey, [u8; 32])> {
    let (holder_hex, noise_hex) = match (holder_hex, noise_hex) {
        (Some(h), Some(n)) if !h.is_empty() && !n.is_empty() => (h, n),
        _ => {
            eprintln!(
                "ct-control-plane: CT_BRIDGE_HOLDER_KEY/CT_BRIDGE_NOISE_KEY unset -- Agent bridges \
                 dialer disabled (the portal's Agent bridges page will 503 on any call until both \
                 are configured)"
            );
            return None;
        }
    };
    match (parse_hex_32_env("CT_BRIDGE_HOLDER_KEY", &holder_hex), parse_hex_32_env("CT_BRIDGE_NOISE_KEY", &noise_hex)) {
        (Ok(holder_bytes), Ok(noise_bytes)) => Some((ed25519_dalek::SigningKey::from_bytes(&holder_bytes), noise_bytes)),
        (holder_res, noise_res) => {
            eprintln!(
                "ct-control-plane: WARNING -- CT_BRIDGE_HOLDER_KEY/CT_BRIDGE_NOISE_KEY set but \
                 malformed ({:?}) -- Agent bridges dialer disabled",
                holder_res.err().or(noise_res.err())
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn graceful_shutdown_lets_an_in_flight_request_finish_instead_of_dropping_it_350() {
        // #350: the real property this fix buys -- a shutdown signal that arrives WHILE a
        // request is in flight (an OIDC callback mid-token-exchange, an edge-revoke mid-
        // delete_tunnel) must not cut that request off; the server must finish serving it
        // before it actually stops. This proves the exact axum `.with_graceful_shutdown`
        // wiring `shutdown_signal()` feeds into. It does NOT test OS-signal delivery itself
        // (sending a real SIGTERM/SIGINT to the test process would risk killing the test
        // binary, not something to do in a hermetic unit test) -- the signal SOURCE is
        // swapped for a manually-triggerable oneshot here; everything downstream of it is
        // the real axum shutdown path `main()` actually runs.
        use axum::routing::get;
        use axum::Router;

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                "ok"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        // Start the slow request, then -- while it's still sleeping -- fire the shutdown
        // signal. Without with_graceful_shutdown wired up there is no such hook to test at
        // all; this proves the wired-up hook actually lets the in-flight request finish
        // rather than being cut off the instant shutdown is requested.
        let url = format!("http://{addr}/slow");
        let req = tokio::spawn(async move { reqwest::get(&url).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tx.send(()).unwrap();

        let resp = req.await.unwrap().unwrap();
        assert_eq!(
            resp.status(),
            200,
            "an in-flight request must complete, not be dropped, when shutdown fires mid-request"
        );
        assert_eq!(resp.text().await.unwrap(), "ok");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_with_bounded_grace_lets_a_request_finish_within_the_grace_window_400() {
        // #400 property (b): a request that completes WITHIN the grace window must be
        // served normally -- the bounded wrapper must not cut it short just because a
        // grace bound exists at all.
        use axum::routing::get;
        use axum::Router;

        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                "ok"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_fired) = tokio::sync::watch::channel(false);
        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<()>();
        let with_shutdown = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = sig_rx.await;
            let _ = shutdown_tx.send(true);
        });
        // See main()'s own comment: `WithGracefulShutdown` only implements `IntoFuture`,
        // not `Future` -- wrap it in an async block so it can be passed generically.
        let serve_fut = async move { with_shutdown.await };

        // Generous grace -- well longer than the 150ms the request actually takes, so a
        // pass here proves the request wasn't force-closed, not just that the grace window
        // happened to outlast it by luck.
        let server = tokio::spawn(super::serve_with_bounded_grace(
            serve_fut,
            shutdown_fired,
            std::time::Duration::from_secs(5),
        ));

        let url = format!("http://{addr}/slow");
        let req = tokio::spawn(async move { reqwest::get(&url).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        sig_tx.send(()).unwrap();

        let resp = req.await.unwrap().unwrap();
        assert_eq!(
            resp.status(),
            200,
            "a request finishing within the grace window must be served normally, not force-closed"
        );
        assert_eq!(resp.text().await.unwrap(), "ok");

        // serve_with_bounded_grace itself must return promptly once drained -- not wait out
        // the whole (generous) grace window it was given.
        tokio::time::timeout(std::time::Duration::from_secs(1), server)
            .await
            .expect("returns promptly once the drain is actually complete")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn serve_with_bounded_grace_forces_exit_when_a_request_outlives_the_grace_window_400() {
        // #400 property (c): a request that does NOT finish within the grace window must
        // not hang shutdown forever -- serve_with_bounded_grace must return once the grace
        // bound elapses, regardless of what's still in flight, so the caller (main) can
        // proceed to exit and force-close it.
        use axum::routing::get;
        use axum::Router;

        let app = Router::new().route(
            "/hangs",
            get(|| async {
                // Far longer than the grace window below -- this handler is never allowed
                // to finish naturally within the test's bound.
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                "ok"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_fired) = tokio::sync::watch::channel(false);
        let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<()>();
        let with_shutdown = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = sig_rx.await;
            let _ = shutdown_tx.send(true);
        });
        // See main()'s own comment: `WithGracefulShutdown` only implements `IntoFuture`,
        // not `Future` -- wrap it in an async block so it can be passed generically.
        let serve_fut = async move { with_shutdown.await };

        let grace = std::time::Duration::from_millis(150);
        let server = tokio::spawn(super::serve_with_bounded_grace(serve_fut, shutdown_fired, grace));

        let url = format!("http://{addr}/hangs");
        let _req = tokio::spawn(async move { reqwest::get(&url).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let start = tokio::time::Instant::now();
        sig_tx.send(()).unwrap();

        // Must return close to `grace` after the signal fires -- NOT after the request's
        // own 10s duration. The 2s bound below is generous slack above `grace` (150ms)
        // while staying far short of the 10s the stuck request would otherwise force.
        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .expect("serve_with_bounded_grace must return within a bounded time, not hang on the stuck request")
            .unwrap()
            .unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "must not wait anywhere near the stuck request's own duration: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn the_bridge_broker_has_no_default_and_the_error_names_the_variable() {
        assert_eq!(super::bridge_broker_from(Some(" broker.example:4435 ".into())).unwrap(), "broker.example:4435");
        for v in [None, Some(String::new()), Some("  ".into())] {
            let e = super::bridge_broker_from(v).unwrap_err();
            assert!(e.contains("CT_CHANNEL_BROKER"), "{e}");
        }
    }

    #[test]
    fn resolve_bridge_keys_disables_gracefully_rather_than_erroring_when_unset_or_malformed() {
        // Neither var set.
        assert!(super::resolve_bridge_keys(None, None).is_none());
        // Only one set.
        assert!(super::resolve_bridge_keys(Some("a".repeat(64)), None).is_none());
        assert!(super::resolve_bridge_keys(None, Some("a".repeat(64))).is_none());
        // Both set but empty (the shape an env var explicitly set to "" takes).
        assert!(super::resolve_bridge_keys(Some(String::new()), Some(String::new())).is_none());
        // Both set but not valid 64-hex-char values.
        assert!(super::resolve_bridge_keys(Some("not-hex".to_string()), Some("a".repeat(64))).is_none());
        assert!(super::resolve_bridge_keys(Some("a".repeat(63)), Some("a".repeat(64))).is_none());
        // A malformed multi-byte-UTF8 value must not panic (#606 hazard class) --
        // it's simply rejected as not 64 ASCII hex chars.
        assert!(super::resolve_bridge_keys(Some("ü".repeat(64)), Some("a".repeat(64))).is_none());
    }

    #[test]
    fn resolve_bridge_keys_accepts_well_formed_hex_and_recovers_the_exact_bytes() {
        let holder_hex = "11".repeat(32);
        let noise_hex = "22".repeat(32);
        let (holder_key, noise_bytes) = super::resolve_bridge_keys(Some(holder_hex), Some(noise_hex)).expect("both well-formed");
        assert_eq!(holder_key.to_bytes(), [0x11u8; 32]);
        assert_eq!(noise_bytes, [0x22u8; 32]);
    }

    #[test]
    fn default_bridge_relay_addr_is_the_broker_host_on_the_relay_port_745() {
        // #745: with `CT_CHANNEL_RELAY` unset the relay hop must target the SAME host the
        // broker resolved to, on the CP's own relay-port model (4436 by default) -- the
        // edge's own "relay = rendezvous + 1 on the same host" default, so an operator
        // who only ever set CT_CHANNEL_BROKER gets a working two-hop dial.
        let broker: std::net::SocketAddr = "203.0.113.7:4435".parse().unwrap();
        assert_eq!(
            super::default_bridge_relay_addr(broker, 4436),
            "203.0.113.7:4436".parse::<std::net::SocketAddr>().unwrap()
        );
        // The port is whatever the CP's model says, not hardcoded; IPv6 hosts survive.
        let broker6: std::net::SocketAddr = "[2001:db8::1]:4435".parse().unwrap();
        assert_eq!(
            super::default_bridge_relay_addr(broker6, 5555),
            "[2001:db8::1]:5555".parse::<std::net::SocketAddr>().unwrap()
        );
    }
}
