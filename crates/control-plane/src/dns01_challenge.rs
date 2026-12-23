//! ACME DNS-01 challenge-publish endpoint (ADR-0003 follow-up): the operator's
//! actual "assist" in agent-held-certificate issuance. An agent proves it owns
//! a hostname by presenting the routing token this deployment already recorded
//! as bound to it ([`crate::edge_mesh::SqliteEdgeMesh::token_owns_hostname`]) —
//! reusing the ownership registry rather than a separate credential — and the
//! control plane publishes/clears the `_acme-challenge` TXT record on its
//! behalf via the operator's own DNS provider. The zone-wide DNS credential
//! (`DESEC_TOKEN`) never leaves the control plane; the agent never sees it,
//! and this endpoint can only ever touch `_acme-challenge.<hostname-it-owns>`,
//! never any other record.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use ct_dns::provider::Dns01Provider;
use serde::Deserialize;

use crate::edge_mesh::SqliteEdgeMesh;
use crate::storage::SqliteTunnelStore;

#[derive(Clone)]
struct Dns01State {
    edge_mesh: Arc<SqliteEdgeMesh>,
    provider: Arc<Dns01Provider>,
    /// The admission broker's ledger (#233 follow-up): [`publish`] refuses to
    /// place a challenge record for a hostname the broker hasn't currently
    /// admitted, even for its legitimate owner. Without this, a customer
    /// could bypass `ct-agent`'s admission poll entirely — run their own
    /// ACME client, hit this endpoint directly with their own (genuinely
    /// valid) routing token, and obtain a real certificate outside the
    /// queue, whenever they like, consuming the operator's shared per-CA
    /// rate-limit budget unpaced.
    tunnels: Arc<SqliteTunnelStore>,
    /// #301: coalesces concurrent [`publish`] calls for the same record/value into
    /// one shared deSEC convergence poll instead of each independently hammering
    /// all 12 unicast nodes.
    convergence: Arc<ct_dns::convergence::ConvergenceCoalescer>,
}

/// Build the DNS-01 challenge router. `None` when no DNS-01 backend is
/// configured (nothing to proxy to) — mirrors every other optional-config
/// router in this crate (e.g. [`crate::service::edge_authorize_host_router`]).
pub fn dns01_challenge_router(
    edge_mesh: Arc<SqliteEdgeMesh>,
    tunnels: Arc<SqliteTunnelStore>,
    provider: Option<Dns01Provider>,
) -> Router {
    match provider {
        Some(provider) => Router::new()
            .route("/agent/dns01-challenge", post(publish))
            .route("/agent/dns01-challenge/clear", post(clear))
            .with_state(Dns01State {
                edge_mesh,
                provider: Arc::new(provider),
                tunnels,
                convergence: Arc::new(ct_dns::convergence::ConvergenceCoalescer::new()),
            }),
        None => Router::new(),
    }
}

/// The DNS-01 backend this control plane publishes challenge records to (AP-34).
///
/// `deSEC` is one operator's managed DNS; a deployment that wants no third-party service answers
/// the CA's `_acme-challenge` TXT queries itself: with `CT_CP_DNS01_SELFHOSTED_LISTEN` set
/// (`host:port`, e.g. `0.0.0.0:53`) the control plane serves them over UDP and TCP from its own
/// [`AcmeDnsStore`], and [`Dns01Provider::SelfHosted`] publishes there. The zone's NS record (or a
/// CNAME of `_acme-challenge.<host>` into a zone served here) must point at that address; this
/// code does not and cannot do that for the operator. Records survive a restart when
/// `CT_CP_DNS01_STORE_PATH` is set (a CA's multi-perspective validation may still need one).
///
/// Explicitly configuring the self-hosted responder wins over deSEC, so an installation that
/// still carries a `DESEC_TOKEN` can be moved over by setting the one variable.
pub const SELFHOSTED_LISTEN_VAR: &str = "CT_CP_DNS01_SELFHOSTED_LISTEN";
/// Optional path of the persisted challenge store of the self-hosted responder.
pub const SELFHOSTED_STORE_VAR: &str = "CT_CP_DNS01_STORE_PATH";

/// What the environment asks for: the responder's address and the store path, or `None` when the
/// self-hosted backend is not configured. An address that does not parse is an error naming the
/// variable, not a silent fall back to another backend.
pub fn selfhosted_config_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<(std::net::SocketAddr, Option<String>)>, String> {
    let Some(listen) = get(SELFHOSTED_LISTEN_VAR).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|e| format!("{SELFHOSTED_LISTEN_VAR}={listen:?} is not a host:port address ({e})"))?;
    let store_path = get(SELFHOSTED_STORE_VAR).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    Ok(Some((addr, store_path)))
}

/// Bind the self-hosted responder (UDP and TCP on `addr`) and start serving. Both sockets are bound
/// here, before this returns, so a port that is taken or needs a privilege is an error the caller
/// reports, not a provider that publishes into a DNS server that never started. Must be called
/// inside a tokio runtime.
pub fn start_selfhosted(addr: std::net::SocketAddr, store_path: Option<&str>) -> Result<Dns01Provider, String> {
    let store = match store_path {
        Some(path) => ct_dns::store::AcmeDnsStore::open(path).map_err(|e| format!("opening {path}: {e}"))?,
        None => ct_dns::store::AcmeDnsStore::new(),
    };
    let store = Arc::new(store);
    let udp = std::net::UdpSocket::bind(addr).map_err(|e| format!("binding udp {addr}: {e}"))?;
    let tcp = std::net::TcpListener::bind(addr).map_err(|e| format!("binding tcp {addr}: {e}"))?;
    udp.set_nonblocking(true).map_err(|e| e.to_string())?;
    tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
    let udp = tokio::net::UdpSocket::from_std(udp).map_err(|e| e.to_string())?;
    let tcp = tokio::net::TcpListener::from_std(tcp).map_err(|e| e.to_string())?;
    let (s1, s2) = (store.clone(), store.clone());
    tokio::spawn(async move {
        if let Err(e) = ct_dns::server::udp_loop(s1, udp).await {
            eprintln!("ct-cp: dns01 self-hosted responder (udp) stopped: {e}");
        }
    });
    tokio::spawn(async move {
        if let Err(e) = ct_dns::server::tcp_loop(s2, tcp).await {
            eprintln!("ct-cp: dns01 self-hosted responder (tcp) stopped: {e}");
        }
    });
    eprintln!(
        "ct-cp: dns01: self-hosted responder on {addr} (udp+tcp){}",
        store_path.map(|p| format!(", store {p}")).unwrap_or_default()
    );
    Ok(Dns01Provider::SelfHosted(store))
}

/// The provider the control plane runs with: the self-hosted responder when configured, else deSEC
/// when its token and zone are, else none (the challenge routes then do not exist).
pub fn dns01_provider_from_env() -> Option<Dns01Provider> {
    match selfhosted_config_from(|k| std::env::var(k).ok()) {
        Ok(Some((addr, path))) => match start_selfhosted(addr, path.as_deref()) {
            Ok(p) => return Some(p),
            Err(e) => {
                eprintln!("ct-cp: dns01: self-hosted responder not started ({e}) -- DNS-01 publishing is DISABLED");
                return None;
            }
        },
        Ok(None) => {}
        Err(e) => {
            eprintln!("ct-cp: dns01: {e} -- DNS-01 publishing is DISABLED");
            return None;
        }
    }
    ct_dns::provider::DesecClient::from_env().map(Dns01Provider::Desec)
}

#[derive(Deserialize)]
struct ChallengeReq {
    /// The tunnel's routing token, hex — proof of ownership (#153: checked
    /// against the same registry every hostname authorization already feeds).
    token: String,
    hostname: String,
    /// The DNS-01 TXT value to publish. Absent/ignored for the clear route.
    #[serde(default)]
    value: String,
}

/// The record name a DNS-01 TXT challenge is published at (RFC 8555 §8.4).
/// Trivial and duplicated (not shared via a cross-crate import) rather than
/// restructured across the agent/control-plane boundary for one format!— see
/// `ct-agent`'s `acme::dns01_record_name`, which this must always match.
fn dns01_record_name(hostname: &str) -> String {
    format!("_acme-challenge.{}", hostname.trim_end_matches('.'))
}

async fn authorize(state: &Dns01State, token: &str, hostname: &str) -> Result<(), (StatusCode, String)> {
    // ADR-0030: the key origin of a web application host is served by the same tunnel and token.
    let hostname = &state
        .tunnels
        .tunnel_host_of_name(hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // #286: `mesh_ownership` is best-effort bookkeeping (`EdgeMeshHandle::forget`
    // swallows a DELETE failure on revoke), so a stale row there must never be
    // sufficient on its own; also require the DURABLE `subject_tunnels` record to
    // currently agree this token owns this hostname. A revoked tunnel's row is gone
    // (transactional delete, #327), so this closes the gap regardless of whether the
    // best-effort mesh_ownership cleanup succeeded -- otherwise a former agent could
    // still obtain a real certificate for a hostname its customer no longer controls.
    let mesh_owns = state
        .edge_mesh
        .token_owns_hostname(token, hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let durable_owns = state
        .tunnels
        .routing_token_for_hostname(hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .as_deref()
        == Some(token);
    if mesh_owns && durable_owns {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "this token is not the recorded owner of this hostname".to_string()))
    }
}

/// What is left of the convergence budget `total` once `elapsed` of it went into earlier steps of
/// the same request (#995); `None` when less than [`ct_dns::convergence::MIN_POLL_BUDGET`] is
/// left -- too little to start a poll with, which is reported as a timeout rather than handed to
/// a wait that would read it as "no node reachable".
fn remaining_budget(total: std::time::Duration, elapsed: std::time::Duration) -> Option<std::time::Duration> {
    total.checked_sub(elapsed).filter(|left| *left >= ct_dns::convergence::MIN_POLL_BUDGET)
}

async fn publish(
    State(state): State<Dns01State>,
    Json(req): Json<ChallengeReq>,
) -> Result<StatusCode, (StatusCode, String)> {
    let entered = std::time::Instant::now();
    authorize(&state, &req.token, &req.hostname).await?;
    // #233: ownership alone is not enough -- the admission broker must have
    // actually admitted this hostname (an open claim offer, or already
    // permanently `gruen`) before its challenge record gets published at
    // all. This is what makes the queue/pacing actually binding rather than
    // advisory: the only way to get Let's Encrypt (or any CA) to see a valid
    // `_acme-challenge` record for this hostname is through this endpoint,
    // and this endpoint now refuses outside an admitted window.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    // ADR-0030: the key origin is admitted with its application host (one slot per tunnel).
    let slot_host = state.tunnels.tunnel_host_of_name(&req.hostname).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match state.tunnels.cert_admission_for_hostname(&slot_host) {
        Ok(Some(admission)) if admission.may_issue_now(now) => {}
        Ok(Some(admission)) => {
            return Err((
                StatusCode::TOO_EARLY,
                format!("{} is not currently admitted to issue (status={})", req.hostname, admission.status),
            ))
        }
        Ok(None) => return Err((StatusCode::NOT_FOUND, "no tunnel with this hostname".to_string())),
        Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
    let record_name = dns01_record_name(&req.hostname);
    state.provider.set_txt(&record_name, &req.value).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    // deSEC-specific (#229): `set_txt` returning success only means deSEC's
    // API accepted the write, not that its anycast fleet serves it yet --
    // measured up to 152s to fully converge, and the single nearest node
    // behind ns1.desec.io/ns2.desec.org can each individually claim success
    // while a third of the fleet (reachable by Let's Encrypt's own remote
    // validation perspectives) still does not have the record. Wait here,
    // on the control plane, so the agent needs no DNS capability of its own
    // (this is also what makes the check work on a host with outbound
    // UDP/53 blocked entirely, unlike doing this client-side) and so a 200
    // response means what it says: this is actually live.
    if let Dns01Provider::Desec(client) = state.provider.as_ref() {
        use ct_dns::convergence::{Convergence, DEFAULT_TIMEOUT, DESEC_NODES};
        // #301: coalesced by (zone, record, value) -- a burst of concurrent publishes
        // for the exact same record+value share one poll instead of each hammering
        // all 12 deSEC nodes independently.
        let key = format!("{}/{}/{}", client.domain(), record_name, req.value);
        // #995: the remote agent's request timeout is DEFAULT_TIMEOUT plus a small margin and
        // covers this whole request, including the deSEC write above (whose throttle retries can
        // take minutes). The wait gets what is left of that budget, not a fresh DEFAULT_TIMEOUT.
        let Some(budget) = remaining_budget(DEFAULT_TIMEOUT, entered.elapsed()) else {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                format!("published, but the deSEC write used the whole {DEFAULT_TIMEOUT:?} convergence budget"),
            ));
        };
        match state
            .convergence
            .wait_for_convergence(&key, DESEC_NODES, client.domain(), &record_name, &req.value, budget)
            .await
        {
            // #955: a node can be unreachable from this control plane specifically
            // (firewall rule, routing black hole) without that being a reason to
            // keep waiting -- see Convergence::Converged's own doc. Still surfaced
            // here, not silently dropped, same as TimedOut's unreachable list below.
            Convergence::Converged { unreachable, .. } => {
                if !unreachable.is_empty() {
                    eprintln!(
                        "ct-cp: dns01-challenge: converged for {record_name}, but could not reach \
                         {} node(s) from this control plane to confirm them specifically (check \
                         network/firewall to these nodes, not deSEC's own propagation): {}",
                        unreachable.len(),
                        unreachable.join(", ")
                    );
                }
            }
            // We could not reach any node ourselves -- a fact about the
            // control plane's own network, not about deSEC. The write did
            // succeed per deSEC's own API; don't fail an otherwise-good
            // publish over our own inability to double-check it.
            Convergence::NoNodesReachable => {
                eprintln!("ct-cp: dns01-challenge: could not reach any deSEC node to confirm convergence for {record_name}; proceeding anyway");
            }
            // #488: `lagging` (resolved and answered, just doesn't have the value
            // yet -- ordinary deSEC replication delay) and `unreachable`
            // (resolved but never answered anything at all -- a reachability
            // fault specific to THIS control plane, e.g. a firewall rule or
            // routing black hole) used to be one conflated list, reading as "the
            // DNS provider is slow to converge" even when the real fault was one
            // specific path being unreachable from here -- a materially
            // different thing for an operator to go fix. Report both, clearly
            // separated, so the message actually points at the right cause.
            Convergence::TimedOut { lagging, unreachable } => {
                let mut detail = format!("published, but not yet converged across all deSEC nodes after {budget:?}");
                if !lagging.is_empty() {
                    detail.push_str(&format!(" -- still lagging (resolved and reachable, not yet updated): {}", lagging.join(", ")));
                }
                if !unreachable.is_empty() {
                    detail.push_str(&format!(
                        " -- unreachable from this control plane (resolved but never answered at all -- check network/firewall to these nodes specifically, not deSEC's own propagation): {}",
                        unreachable.join(", ")
                    ));
                }
                return Err((StatusCode::GATEWAY_TIMEOUT, detail));
            }
            // #265: distinct from TimedOut -- this control plane, not deSEC, is the
            // bottleneck (too many distinct hostnames publishing concurrently). The
            // TXT write above already succeeded; the agent's ACME client should
            // retry the publish shortly rather than treat this as a permanent failure.
            Convergence::Saturated => {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("published, but too many concurrent DNS-01 convergence checks in flight for {record_name} -- retry shortly"),
                ));
            }
        }
    }
    Ok(StatusCode::OK)
}

async fn clear(
    State(state): State<Dns01State>,
    Json(req): Json<ChallengeReq>,
) -> Result<StatusCode, (StatusCode, String)> {
    authorize(&state, &req.token, &req.hostname).await?;
    state
        .provider
        .clear_txt(&dns01_record_name(&req.hostname))
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use crate::storage::SubjectTunnel;
    use ct_dns::store::AcmeDnsStore;
    use tower::ServiceExt;

    fn store() -> Arc<SqliteEdgeMesh> {
        Arc::new(SqliteEdgeMesh::open_in_memory().unwrap())
    }

    fn tunnels() -> Arc<SqliteTunnelStore> {
        Arc::new(SqliteTunnelStore::open_in_memory().unwrap())
    }

    /// #995: the convergence wait only gets what the deSEC write left of the request budget.
    #[test]
    fn remaining_budget_is_what_the_write_left_over_995() {
        use std::time::Duration;
        assert_eq!(super::remaining_budget(Duration::from_secs(300), Duration::from_secs(40)), Some(Duration::from_secs(260)));
        assert_eq!(super::remaining_budget(Duration::from_secs(300), Duration::ZERO), Some(Duration::from_secs(300)));
        assert_eq!(super::remaining_budget(Duration::from_secs(300), Duration::from_secs(300)), None);
        assert_eq!(super::remaining_budget(Duration::from_secs(300), Duration::from_secs(295)), None, "below the poll floor");
        assert_eq!(super::remaining_budget(Duration::from_secs(300), Duration::from_secs(900)), None);
    }

    /// Create a tunnel row for `hostname` and admit it straight to `gruen` --
    /// the shortest path to "the admission broker says yes" for tests whose
    /// point is ownership authorization, not admission status itself. Returns
    /// the full tunnel record (#286: `authorize` now also requires the
    /// durable routing token to match, not just mesh_ownership's record; some
    /// tests also need `.id` to revoke it).
    fn admit(tunnels: &SqliteTunnelStore, hostname: &str) -> SubjectTunnel {
        let t = tunnels.create("subject", hostname, Some(hostname)).unwrap().created().expect("hostname is free in this test");
        tunnels.enter_gelb_queue(hostname, 0).unwrap();
        tunnels.offer_claim(hostname, "letsencrypt", 0, 1).unwrap();
        tunnels.record_issuance_complete(hostname, "example.com", 0).unwrap();
        t
    }

    #[tokio::test]
    async fn publish_and_clear_require_the_owning_token_and_touch_only_that_hostname() {
        let edge_mesh = store();
        let tunnels = tunnels();
        let app_tunnel = admit(&tunnels, "app.example.com");
        let other_tunnel = admit(&tunnels, "other.example.com");
        let app_token = app_tunnel.routing_token.clone();
        let other_token = other_tunnel.routing_token.clone();
        edge_mesh.record_ownership(&app_token, Some("app.example.com"), "edge-1", 0).unwrap();
        edge_mesh.record_ownership(&other_token, Some("other.example.com"), "edge-1", 0).unwrap();
        let dns_store = Arc::new(AcmeDnsStore::new());
        let app = dns01_challenge_router(
            edge_mesh,
            tunnels,
            Some(Dns01Provider::SelfHosted(dns_store.clone())),
        );

        let post = |path: &str, body: serde_json::Value| {
            app.clone().oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
        };

        // The owning token publishes successfully.
        let resp = post(
            "/agent/dns01-challenge",
            serde_json::json!({"token": app_token, "hostname": "app.example.com", "value": "tok-123"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(dns_store.txt("_acme-challenge.app.example.com"), vec!["tok-123".to_string()]);

        // A DIFFERENT owned hostname's token cannot touch this one.
        let resp = post(
            "/agent/dns01-challenge",
            serde_json::json!({"token": other_token, "hostname": "app.example.com", "value": "evil"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            dns_store.txt("_acme-challenge.app.example.com"),
            vec!["tok-123".to_string()],
            "the forbidden request never touched the record"
        );

        // An unknown token is refused too.
        let resp = post(
            "/agent/dns01-challenge",
            serde_json::json!({"token": "unknown", "hostname": "app.example.com", "value": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // The owning token clears its own record.
        let resp = post(
            "/agent/dns01-challenge/clear",
            serde_json::json!({"token": app_token, "hostname": "app.example.com"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(dns_store.txt("_acme-challenge.app.example.com").is_empty());
    }

    #[tokio::test]
    async fn the_key_host_of_a_web_application_host_is_published_for_by_the_same_token_and_follows_its_admission() {
        // ADR-0030: ACME per host needs both names; one tunnel has one certificate slot.
        let edge_mesh = store();
        let tunnels = tunnels();
        let wrap = tunnels.create_wrap_host("subject", "app", "app.example.com", None).unwrap().created().unwrap();
        let plain = admit(&tunnels, "plain.example.com");
        edge_mesh.record_ownership(&wrap.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        edge_mesh.record_ownership(&plain.routing_token, Some("plain.example.com"), "edge-1", 0).unwrap();
        let dns_store = Arc::new(AcmeDnsStore::new());
        let app = dns01_challenge_router(edge_mesh, tunnels.clone(), Some(Dns01Provider::SelfHosted(dns_store.clone())));
        let post = |path: &str, token: &str, host: &str| {
            app.clone().oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::json!({"token": token, "hostname": host, "value": "tok-1"}).to_string()))
                    .unwrap(),
            )
        };
        // Not admitted yet (Rot): both names wait, with the application host's own status.
        let resp = post("/agent/dns01-challenge", &wrap.routing_token, "app-keys.example.com").await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_EARLY);
        tunnels.enter_gelb_queue("app.example.com", 0).unwrap();
        tunnels.offer_claim("app.example.com", "letsencrypt", 0, i64::MAX / 2).unwrap();
        for host in ["app.example.com", "app-keys.example.com"] {
            let resp = post("/agent/dns01-challenge", &wrap.routing_token, host).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}");
            assert_eq!(dns_store.txt(&format!("_acme-challenge.{host}")), vec!["tok-1".to_string()]);
        }
        // Another tunnel's token cannot touch the key host, and a name that is no key host of
        // the tunnel (nothing was registered for it) is nobody's.
        let resp = post("/agent/dns01-challenge", &plain.routing_token, "app-keys.example.com").await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp = post("/agent/dns01-challenge", &plain.routing_token, "plain-keys.example.com").await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no key host registered for it");
        let resp = post("/agent/dns01-challenge/clear", &wrap.routing_token, "app-keys.example.com").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(dns_store.txt("_acme-challenge.app-keys.example.com").is_empty());
        assert_eq!(dns_store.txt("_acme-challenge.app.example.com"), vec!["tok-1".to_string()], "the application host's record stays");
    }

    #[tokio::test]
    async fn publish_is_refused_once_mesh_ownership_is_stale_relative_to_the_durable_tunnel_286() {
        // #286: mesh_ownership is best-effort (a revoke's forget() can fail and
        // leave a stale row). Proves the actual bug this closes for the DNS-01
        // publish endpoint specifically: a stale mesh_ownership row alone must
        // never be enough to publish a real ACME challenge record -- the
        // durable subject_tunnels record has to agree too.
        let edge_mesh = store();
        let tunnels = tunnels();
        let t = admit(&tunnels, "app.example.com");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        // Revoke at the durable layer without touching mesh_ownership.
        tunnels.revoke("subject", &t.id, 1_000).unwrap();

        let dns_store = Arc::new(AcmeDnsStore::new());
        let app = dns01_challenge_router(edge_mesh, tunnels, Some(Dns01Provider::SelfHosted(dns_store.clone())));
        let resp = app
            .oneshot(
                Request::post("/agent/dns01-challenge")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"token": t.routing_token, "hostname": "app.example.com", "value": "v"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "revoked at the durable layer -> refused despite the stale mesh row");
        assert!(dns_store.txt("_acme-challenge.app.example.com").is_empty(), "no challenge record ever published");
    }

    #[tokio::test]
    async fn router_is_absent_with_no_provider_configured() {
        let app = dns01_challenge_router(store(), tunnels(), None);
        let resp = app
            .oneshot(
                Request::post("/agent/dns01-challenge")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"token": "x", "hostname": "y", "value": "z"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "no route mounted when nothing is configured");
        let _ = to_bytes(resp.into_body(), usize::MAX).await;
    }

    #[tokio::test]
    async fn publish_refuses_a_legitimately_owned_hostname_that_isnt_admitted_yet() {
        // #233: proves the fix for "a customer runs their own ACME client
        // straight against this endpoint, bypassing ct-agent's admission poll
        // entirely" -- ownership alone (a real, correctly-recorded token) must
        // NOT be enough once the broker exists; the hostname must actually be
        // in an admitted window (or already gruen).
        let edge_mesh = store();
        let tunnels = tunnels();
        let t = tunnels.create("subject", "app.example.com", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        // Deliberately left `rot` -- never entered the Gelb queue, never offered.
        let dns_store = Arc::new(AcmeDnsStore::new());
        let app =
            dns01_challenge_router(edge_mesh, tunnels, Some(Dns01Provider::SelfHosted(dns_store.clone())));

        let resp = app
            .oneshot(
                Request::post("/agent/dns01-challenge")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"token": t.routing_token, "hostname": "app.example.com", "value": "v"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_EARLY, "owning the hostname is not enough without admission");
        assert!(
            dns_store.txt("_acme-challenge.app.example.com").is_empty(),
            "the challenge record must never be published for a not-yet-admitted hostname"
        );
    }

    // --- AP-34: the control plane's own DNS responder -------------------------------------------

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    #[test]
    fn the_selfhosted_backend_is_off_unless_asked_for_and_a_bad_address_names_its_variable() {
        assert_eq!(selfhosted_config_from(lookup(&[])), Ok(None));
        assert_eq!(selfhosted_config_from(lookup(&[(SELFHOSTED_LISTEN_VAR, "  ")])), Ok(None));
        let (addr, path) =
            selfhosted_config_from(lookup(&[(SELFHOSTED_LISTEN_VAR, "127.0.0.1:5353"), (SELFHOSTED_STORE_VAR, "/var/lib/x")]))
                .unwrap()
                .unwrap();
        assert_eq!(addr.port(), 5353);
        assert_eq!(path.as_deref(), Some("/var/lib/x"));
        let err = selfhosted_config_from(lookup(&[(SELFHOSTED_LISTEN_VAR, "not-an-address")])).unwrap_err();
        assert!(err.contains(SELFHOSTED_LISTEN_VAR), "{err}");
    }

    /// The whole path without any third-party service: the owner's token publishes through the
    /// router, and a DNS query over real UDP -- what a CA's validator sends -- gets the value back;
    /// clearing removes it; the same over TCP.
    #[tokio::test]
    async fn a_published_challenge_is_answered_over_dns_by_the_control_plane_itself() {
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let provider = start_selfhosted(free, None).unwrap();
        let edge_mesh = store();
        let tunnels = tunnels();
        let t = admit(&tunnels, "app.example.com");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        let app = dns01_challenge_router(edge_mesh, tunnels, Some(provider));
        let post = |path: &str, body: serde_json::Value| {
            app.clone().oneshot(
                Request::post(path).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
            )
        };
        let resp = post(
            "/agent/dns01-challenge",
            serde_json::json!({"token": t.routing_token, "hostname": "app.example.com", "value": "validation-value"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let ns = free.to_string();
        let got = ct_dns::client::query_txt(&ns, "_acme-challenge.app.example.com").await.unwrap();
        assert_eq!(got, vec!["validation-value".to_string()], "answered by this process over TCP");
        // And over UDP, the transport a CA's validator tries first.
        let udp_txt = || async {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sock.send_to(&ct_dns::message::build_query(7, "_acme-challenge.app.example.com", 16), free).await.unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv_from(&mut buf)).await.unwrap().unwrap();
            ct_dns::message::parse_txt_answers(&buf[..n])
        };
        assert_eq!(udp_txt().await, vec!["validation-value".to_string()], "answered by this process over UDP");

        let resp = post(
            "/agent/dns01-challenge/clear",
            serde_json::json!({"token": t.routing_token, "hostname": "app.example.com"}),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let gone = ct_dns::client::query_txt(&ns, "_acme-challenge.app.example.com").await.unwrap();
        assert!(gone.is_empty(), "{gone:?}");
        assert!(udp_txt().await.is_empty());
    }

    #[tokio::test]
    async fn an_address_already_in_use_is_an_error_not_a_provider_without_a_server() {
        let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let err = start_selfhosted(addr, None).err().expect("the udp port is taken");
        assert!(err.contains("udp"), "{err}");
    }

    /// Lab proof for AP-34 (needs docker and the images; run the test BINARY on a host with docker):
    ///
    ///   CT_LAB_INTERNAL_ACME=1 CT_LAB_IMAGE=<an image the binary runs in, e.g. rust:1-slim> \
    ///     <ct_control_plane test binary> --ignored internal_acme_issuance
    ///
    /// A real ACME client (certbot) obtains a certificate from a real ACME server (Pebble). The
    /// challenge is published through this router into the control plane's own DNS responder, and
    /// Pebble validates by querying that responder. All three run in a docker network with no route
    /// out (`--internal`): nothing public is reachable, and the issuance completes. The control-plane
    /// side runs as this same test binary in server mode (`internal_acme_cp_side`) inside that network.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "lab: needs docker, ghcr.io/letsencrypt/pebble and certbot/certbot images"]
    async fn internal_acme_issuance_without_internet() {
        use std::process::Command;
        if std::env::var("CT_LAB_INTERNAL_ACME").is_err() {
            return;
        }
        let image = std::env::var("CT_LAB_IMAGE").unwrap_or_else(|_| "rust:1-slim".to_string());
        let sh = |args: &[&str]| -> (bool, String) {
            let o = Command::new("docker").args(args).output().expect("docker");
            (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
        };
        let tag = format!("ctlab{}", std::process::id());
        let net = format!("{tag}-net");
        struct Cleanup(Vec<String>, String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for c in &self.0 {
                    let _ = Command::new("docker").args(["rm", "-f", c]).output();
                }
                let _ = Command::new("docker").args(["network", "rm", &self.1]).output();
            }
        }
        let mut cleanup = Cleanup(vec![], net.clone());
        let (ok, out) = sh(&["network", "create", "--internal", &net]);
        assert!(ok, "{out}");

        // The control-plane side: this binary in server mode, alias "cp" on the internal network.
        let exe = std::env::current_exe().unwrap();
        let cp = format!("{tag}-cp");
        cleanup.0.push(cp.clone());
        let (ok, out) = sh(&[
            "run", "-d", "--name", &cp, "--network", &net, "--network-alias", "cp",
            "-e", "CT_LAB_INTERNAL_ACME=1", "-v", &format!("{}:/t:ro", exe.display()),
            &image, "/t", "--ignored", "--exact", "dns01_challenge::tests::internal_acme_cp_side", "--nocapture",
        ]);
        assert!(ok, "{out}");
        let mut token = String::new();
        for _ in 0..60 {
            let (_, logs) = sh(&["logs", &cp]);
            if let Some(l) = logs.lines().find(|l| l.starts_with("LAB-TOKEN=")) {
                token = l.trim_start_matches("LAB-TOKEN=").to_string();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(!token.is_empty(), "the control-plane side did not come up: {}", sh(&["logs", &cp]).1);
        let (_, cp_ip) =
            sh(&["inspect", "-f", &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"), &cp]);
        let cp_ip = cp_ip.trim().to_string();
        let host = "app.lab.test";

        // Files for the containers.
        let dir = std::env::temp_dir().join(format!("{tag}-files"));
        std::fs::create_dir_all(dir.join("le")).unwrap();
        std::fs::write(
            dir.join("pebble.json"),
            r#"{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000","certificate":"test/certs/localhost/cert.pem","privateKey":"test/certs/localhost/key.pem","httpPort":5002,"tlsPort":5001,"ocspResponderURL":"","externalAccountBindingRequired":false}}"#,
        )
        .unwrap();
        let hook = |what: &str, path: &str| {
            format!(
                "import json, os, urllib.request\nbody = {{'token': '{token}', 'hostname': os.environ['CERTBOT_DOMAIN'], 'value': os.environ.get('CERTBOT_VALIDATION', '')}}\n\
                 r = urllib.request.Request('http://cp:{LAB_HTTP_PORT}{path}', data=json.dumps(body).encode(), headers={{'content-type': 'application/json'}})\n\
                 print('{what}', urllib.request.urlopen(r, timeout=30).status)\n"
            )
        };
        std::fs::write(dir.join("auth.py"), hook("publish", "/agent/dns01-challenge")).unwrap();
        std::fs::write(dir.join("clean.py"), hook("clear", "/agent/dns01-challenge/clear")).unwrap();
        let dir_s = dir.to_string_lossy().to_string();

        let pebble = format!("{tag}-pebble");
        cleanup.0.push(pebble.clone());
        let (ok, out) = sh(&[
            "run", "-d", "--name", &pebble, "--network", &net, "--network-alias", "pebble",
            "-e", "PEBBLE_VA_NOSLEEP=1", "-v", &format!("{dir_s}:/cfg:ro"),
            "ghcr.io/letsencrypt/pebble:latest", "-config", "/cfg/pebble.json", "-dnsserver", &format!("{cp_ip}:{LAB_DNS_PORT}"),
        ]);
        assert!(ok, "{out}");
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        let certbot = format!("{tag}-certbot");
        cleanup.0.push(certbot.clone());
        let (ok, out) = sh(&[
            "run", "--name", &certbot, "--network", &net,
            "-v", &format!("{dir_s}:/cfg:ro"), "-v", &format!("{dir_s}/le:/etc/letsencrypt"),
            "certbot/certbot:latest", "certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
            "--server", "https://pebble:14000/dir", "--no-verify-ssl", "--manual", "--preferred-challenges", "dns",
            "--manual-auth-hook", "python3 /cfg/auth.py", "--manual-cleanup-hook", "python3 /cfg/clean.py", "-d", host,
        ]);
        let (_, pebble_log) = sh(&["logs", &pebble]);
        let (_, cp_log) = sh(&["logs", &cp]);
        assert!(ok, "certbot failed:\n{out}\npebble:\n{pebble_log}\ncp:\n{cp_log}");
        // The files belong to root inside the container: read them through it.
        let (ok, listed) = sh(&["run", "--rm", "-v", &format!("{dir_s}/le:/etc/letsencrypt"), "certbot/certbot:latest", "certificates"]);
        assert!(ok && listed.contains(&format!("Identifiers: {host}")) && listed.contains("VALID"), "{listed}");
        assert!(out.contains("Successfully received certificate"), "{out}");
        // The internal network has no way out: prove it from a container on it.
        let (reached, _) = sh(&["run", "--rm", "--network", &net, "busybox", "wget", "-q", "-T", "3", "-O", "-", "http://1.1.1.1/"]);
        assert!(!reached, "the lab network must not reach the internet");
        let _ = sh(&["run", "--rm", "-v", &format!("{dir_s}:/d"), "busybox", "rm", "-rf", "/d/le"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const LAB_DNS_PORT: u16 = 5353;
    const LAB_HTTP_PORT: u16 = 8080;

    /// The control-plane side of the lab proof above, run as a server inside the lab network: the real
    /// router, the real self-hosted DNS responder, one admitted hostname. Prints its routing token and
    /// serves until the container is removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "lab server, started by internal_acme_issuance_without_internet"]
    async fn internal_acme_cp_side() {
        if std::env::var("CT_LAB_INTERNAL_ACME").is_err() {
            return;
        }
        let provider = start_selfhosted(format!("0.0.0.0:{LAB_DNS_PORT}").parse().unwrap(), None).unwrap();
        let (edge_mesh, tunnels) = (store(), tunnels());
        let t = admit(&tunnels, "app.lab.test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.lab.test"), "edge-1", 0).unwrap();
        let app = dns01_challenge_router(edge_mesh, tunnels, Some(provider));
        let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{LAB_HTTP_PORT}")).await.unwrap();
        println!("LAB-TOKEN={}", t.routing_token);
        axum::serve(listener, app).await.unwrap();
    }
}
