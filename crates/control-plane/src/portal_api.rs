//! Authenticated customer-portal API (#26–#29) — the logged-in surface behind
//! the SSO session (#25). Every endpoint resolves the caller's subject from the
//! signed session cookie via [`crate::portal::session_subject_for`]; without a
//! valid session the visitor is bounced to the portal shell. All pages are
//! server-rendered, self-contained, CSP-safe HTML, and every subject only ever
//! sees or changes their own data.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};


use crate::accounts::{AccountId, LedgerError};
use crate::edge_mesh::EdgeMeshHandle;
use crate::portal::{escape, session_claims_for, session_subject_for};
use crate::storage::{
    GrantError, LedgerOpError, SqliteBootstrap, SqliteEnrollment, SqliteLedger, SqliteTunnelStore, SubjectTunnel,
};
use ct_common::TenantId;
use ct_dns::provider::DesecClient;

/// #778/#783: per-tunnel uptime page + public badge, account usage page + CSV -- a
/// child module so it can use this file's private state and helpers; see its own doc.
mod uptime;
/// #781: the fleet view (`GET /portal/fleet`) -- see `portal_api/fleet.rs`.
mod fleet;
/// #779: access windows / auto-expiring exposure -- the "Access window" card block,
/// its two owner-scoped routes, and the best-effort push to the edge.
mod access;
/// #780: time-boxed share links for login-gated hostnames -- see `portal_api/share.rs`.
mod share;
/// #782: signed forensic receipts -- the owner-scoped `receipts.jsonl` export, fetched
/// from the edge and verifiable offline; see `portal_api/receipts.rs`.
mod receipts;
/// #859: `GET /portal/agents` -- display and re-fetch of the account's agent identities and grants.
mod agents;

/// #297: map a storage/DB error to a generic 500 instead of leaking `e`'s `Display`
/// (SQLite internals — constraint/table/column names, schema state) to the caller.
/// The real error still reaches the operator, just server-side in the log, tagged
/// with `context` (the handler/call site) so it's still diagnosable.
fn internal_error(context: &str, e: impl std::fmt::Display) -> (StatusCode, String) {
    eprintln!("ct-cp portal: {context}: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string())
}

use ct_common::hex::encode as hex_encode;

use ct_common::hex::decode as hex_decode;

/// Shared HTTP client for the edge admin API calls (#112): a hung edge admin
/// endpoint must not block the portal's authenticated request path (create /
/// delete tunnel). Mirrors the timeout guard already on the OIDC client
/// (`portal.rs`, #96) and the `/status` scrape (`service.rs`). Split so a test
/// can inject a short timeout.
fn edge_admin_http_client_with(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// The edge admin client with the production timeout — a hung edge must not wedge
/// the portal request. `pub(crate)`: also reused by `acme_broker`'s
/// channel-tier-push calls (#233), the same shared secret and endpoint shape as here.
/// #349: same reasoning as `portal::oidc_http_client` -- built once (lazily) and cloned
/// (a cheap `Arc` bump) instead of paying a fresh TLS handshake + DNS lookup to the edge
/// admin API on every create/delete_tunnel/authorize_hostname call.
pub(crate) fn edge_admin_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| edge_admin_http_client_with(std::time::Duration::from_secs(5))).clone()
}

/// #435: the same `OnceLock`-cached-client shape as [`edge_admin_http_client`] and
/// `portal::oidc_http_client`, for the Keycloak admin-provisioning call in the
/// allow-list-add handler below -- was a fresh `reqwest::Client::new()` per call
/// (no pooling, no timeout, so a hung Keycloak blocked the handler indefinitely).
fn keycloak_admin_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| edge_admin_http_client_with(std::time::Duration::from_secs(5)))
        .clone()
}

/// Automatic DNS-record management for tunnel hostnames (#38 DL2): create the A
/// record on hostname-set, delete it on revoke, pointing at the edge's public IP.
#[derive(Clone)]
struct DnsAutopilot {
    client: DesecClient,
    edge_ip: Arc<str>,
}

/// Where to reach the edge's admin revoke API (#27 RB4), if configured.
#[derive(Clone)]
struct EdgeAdmin {
    url: Arc<str>,
    token: Arc<str>,
}

/// Agent-bridges-v2: this deployment's own shared identity for dialing the
/// platform's own channel broker on a tunnel owner's behalf
/// (`ct_common::channel_dial::dial_and_call`). Absent unless BOTH
/// `CT_BRIDGE_HOLDER_KEY`/`CT_BRIDGE_NOISE_KEY` are set and well-formed --
/// `main.rs` degrades to `None` gracefully otherwise (this feature is optional,
/// unlike e.g. `CT_ADMIN_SUPER_EMAIL`), same "absent unless configured"
/// convention as [`EdgeAdmin`]/`DnsAutopilot`. `None` is therefore a normal
/// production case, not just a test convenience: every route that reads
/// `st.bridge` must handle it (503), never assume it's present.
#[derive(Clone)]
struct BridgeDialer {
    holder: Arc<ed25519_dalek::SigningKey>,
    noise_private: [u8; 32],
    /// The rendezvous port (`CT_CHANNEL_BROKER`, `:4435`) -- hop 1 of the dial.
    broker_addr: std::net::SocketAddr,
    /// The relay port (`CT_CHANNEL_RELAY`, or broker host + `:4436`) -- hop 2, where
    /// the session actually runs (#745; see `ct_common::channel_dial`'s module doc).
    relay_addr: std::net::SocketAddr,
}

/// Shared state for the authed portal API.
#[derive(Clone)]
struct ApiState {
    session_key: Arc<[u8]>,
    ledger: Arc<SqliteLedger>,
    tunnels: Arc<SqliteTunnelStore>,
    enrollment: Arc<SqliteEnrollment>,
    /// Bootstrap-token store (#90/#97 SEC90b): the install page's one-liner used
    /// this to mint a short-lived token over the `{join, routing}` bundle so the
    /// shown one-liner carried no secret. Temporarily unused -- the one-liner
    /// itself is hidden until `/install.sh`/`/install.ps1` actually ship (#75) --
    /// kept (not removed) so re-enabling it doesn't need to re-thread this field
    /// through `portal_api_router`'s signature and every test call site again.
    #[allow(dead_code)]
    bootstrap: Arc<SqliteBootstrap>,
    /// Public portal origin (e.g. `https://portal.example`) baked into installers.
    portal_base: Arc<str>,
    /// Edge admin revoke endpoint (#27 RB4b); `None` disables edge propagation.
    edge_admin: Option<EdgeAdmin>,
    /// Automatic DNS for tunnel hostnames (#38 DL2); `None` disables it.
    dns: Option<DnsAutopilot>,
    /// Keycloak's own Account Console (password change, sessions, self-service
    /// account deletion) — `None` when OIDC isn't configured, in which case the
    /// account page simply omits the link rather than pointing at nothing.
    account_console_url: Option<Arc<str>>,
    /// The realm's own OIDC issuer URL (`CT_OIDC_ISSUER`), e.g.
    /// `https://auth.example/realms/ct-demo` -- `None` when OIDC isn't configured.
    /// Baked directly into the Install page's `ct-agent login` copy block so a user
    /// never has to know or type this value themselves (#113-ui-issuer).
    oidc_issuer: Option<Arc<str>>,
    /// Records which edge owns a tunnel's (token, hostname) once it's authorized —
    /// the multi-edge ownership registry's first hook point (edge_mesh Phase 0).
    /// Always present (no config gate): purely additive bookkeeping alongside the
    /// edge-authorize call, never blocking tunnel creation on its own.
    edge_mesh: EdgeMeshHandle,
    /// Shared admin secret gating [`admin_provision_tunnel`] -- the operator-only
    /// escape hatch for a custom/vanity hostname (today's Standard tier only ever
    /// auto-assigns one). `None` disables the route entirely (404s), matching
    /// this crate's "absent unless configured" convention.
    admin_token: Option<[u8; 32]>,
    /// OIDC verifier for `/me/signup`'s Bearer-token auth (`ct-agent signup`, the
    /// CLI-driven counterpart to the portal browser's session-cookie `create_tunnel`).
    /// `None` when OIDC isn't configured -- matches this crate's "absent unless
    /// configured" convention (#543): [`portal_api_router`] (the original, still-used-
    /// by-every-existing-caller entry point) passes `None`, so nothing that doesn't
    /// know about this new path needs to change; [`portal_api_router_with_verifier`]
    /// is the one real callers should use to actually get `/me/signup` live.
    verifier: Option<crate::oidc::OidcVerifierHandle>,
    /// Security-hardening pass: new-tunnel-enrollment visibility for admins
    /// (steady-state-abuse-detection precursor -- this alone isn't detection,
    /// just the signal a future anomaly pass would feed on). `None` when this
    /// router was built via the original [`portal_api_router`] entry point
    /// (every existing test), matching the `verifier` field's own "absent
    /// unless configured" convention right above.
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
    /// Agent-bridges-v2's dialer identity -- see [`BridgeDialer`]'s own doc.
    /// `None` disables `POST .../agent-bridge/call` (503, matching this crate's
    /// "absent unless configured" convention), same posture as `edge_admin`/`dns`.
    bridge: Option<BridgeDialer>,
    /// Agent-bridges-v2: needed by [`set_tunnel_bridge_grant`] to actually admit the
    /// bridge as a channel member (`add_member`) when a grant is pasted -- see that
    /// handler's own doc for why this was missing before and what it fixes. Always
    /// present (unlike `bridge` itself): harmless/unused when `bridge` is `None`,
    /// since that route 503s before ever touching it.
    channels: Arc<crate::storage::SqliteChannelStore>,
}

/// Build the authenticated portal API router (#26 account, #27 tunnels, #28 install).
/// `edge_admin` is `(base_url, admin_token)` for the edge revoke API (#27 RB4b).
///
/// This is the original entry point every existing caller (production wiring, every
/// test in this file) already uses -- kept with its original signature so none of them
/// need to change. It always passes `verifier: None` to
/// [`portal_api_router_with_verifier`], which means `/me/signup` (`ct-agent signup`'s
/// anti-abuse-capped CLI entry point) is simply absent (404) on a router built this way,
/// same "absent unless configured" posture as `dns`/`edge_admin` above. Real production
/// wiring that wants `/me/signup` live should call
/// [`portal_api_router_with_verifier`] directly instead.
pub fn portal_api_router(
    session_key: &[u8],
    ledger: Arc<SqliteLedger>,
    tunnels: Arc<SqliteTunnelStore>,
    enrollment: Arc<SqliteEnrollment>,
    bootstrap: Arc<SqliteBootstrap>,
    portal_base: &str,
    edge_admin: Option<(String, String)>,
    dns: Option<(DesecClient, String)>,
    account_console_url: Option<String>,
    oidc_issuer: Option<String>,
    edge_mesh: EdgeMeshHandle,
    admin_token: Option<[u8; 32]>,
) -> Router {
    portal_api_router_with_verifier(
        session_key,
        ledger,
        tunnels,
        enrollment,
        bootstrap,
        portal_base,
        edge_admin,
        dns,
        account_console_url,
        oidc_issuer,
        edge_mesh,
        admin_token,
        None,
        None,
        None,
        // No caller of this wrapper ever configures a real bridge identity (the
        // `bridge_identity: None` above), so `set_tunnel_bridge_grant` 503s before
        // this store is ever touched -- a throwaway in-memory one satisfies the
        // type without threading a real channel store through every existing
        // caller of this function.
        Arc::new(
            crate::storage::SqliteChannelStore::open_in_memory()
                .expect("in-memory sqlite store never fails to open"),
        ),
    )
}

/// Like [`portal_api_router`], plus an optional OIDC verifier that -- when `Some` --
/// additionally mounts `POST /me/signup` and `GET /device-limit-reached`
/// (`ct-agent signup`'s Bearer-authenticated, device-cap-checked counterpart to the
/// portal browser's session-cookie `create_tunnel`). `verifier: None` behaves exactly
/// like [`portal_api_router`] (those two routes absent, 404).
#[allow(clippy::too_many_arguments)]
pub fn portal_api_router_with_verifier(
    session_key: &[u8],
    ledger: Arc<SqliteLedger>,
    tunnels: Arc<SqliteTunnelStore>,
    enrollment: Arc<SqliteEnrollment>,
    bootstrap: Arc<SqliteBootstrap>,
    portal_base: &str,
    edge_admin: Option<(String, String)>,
    dns: Option<(DesecClient, String)>,
    account_console_url: Option<String>,
    oidc_issuer: Option<String>,
    edge_mesh: EdgeMeshHandle,
    admin_token: Option<[u8; 32]>,
    verifier: Option<crate::oidc::OidcVerifierHandle>,
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
    // Agent-bridges-v2: `(holder_signing_key, noise_private_key, broker_addr, relay_addr)`,
    // `Some` only once `main.rs` finds both `CT_BRIDGE_HOLDER_KEY`/
    // `CT_BRIDGE_NOISE_KEY` set and well-formed -- see [`BridgeDialer`]'s own doc.
    bridge_identity: Option<(ed25519_dalek::SigningKey, [u8; 32], std::net::SocketAddr, std::net::SocketAddr)>,
    // Agent-bridges-v2: so `set_tunnel_bridge_grant` can actually admit the bridge as
    // a channel member -- see that handler's own doc and [`ApiState::channels`].
    channels: Arc<crate::storage::SqliteChannelStore>,
) -> Router {
    let state = ApiState {
        session_key: Arc::from(session_key.to_vec()),
        ledger,
        tunnels,
        enrollment,
        bootstrap,
        portal_base: Arc::from(portal_base),
        edge_admin: edge_admin.map(|(url, token)| EdgeAdmin {
            url: Arc::from(url),
            token: Arc::from(token),
        }),
        dns: dns.map(|(client, edge_ip)| DnsAutopilot {
            client,
            edge_ip: Arc::from(edge_ip),
        }),
        account_console_url: account_console_url.map(Arc::from),
        oidc_issuer: oidc_issuer.map(Arc::from),
        edge_mesh,
        admin_token,
        verifier: verifier.clone(),
        audit,
        bridge: bridge_identity.map(|(holder, noise_private, broker_addr, relay_addr)| BridgeDialer {
            holder: Arc::new(holder),
            noise_private,
            broker_addr,
            relay_addr,
        }),
        channels,
    };
    let mut router = Router::new()
        .route("/portal/account", get(account_page))
        .route("/portal/account/credits", post(buy_credits))
        .route("/portal/tunnels", get(tunnels_page).post(create_tunnel))
        .route("/portal/tunnels/:id/rename", post(rename_tunnel))
        // ===== #777 dead-man alerts (begin) =====
        .route("/portal/tunnels/:id/alert", post(set_tunnel_alert))
        .route("/portal/tunnels/:id/alert/test", post(test_tunnel_alert))
        .route("/portal/tunnels/:id/alert/delete", post(delete_tunnel_alert))
        // ===== #777 dead-man alerts (end) =====
        .route("/portal/tunnels/:id/agent-bridge", post(set_tunnel_rest_bridge))
        .route("/portal/tunnels/:id/agent-bridge/grant", post(set_tunnel_bridge_grant))
        .route("/portal/tunnels/:id/agent-bridge/call", post(call_tunnel_bridge_tool))
        .route("/portal/tunnels/:id/agent-bridge/manifest/install", post(install_bridge_manifest))
        .route("/portal/agent-bridges", get(rest_bridges_page))
        .route("/portal/tunnels/:id/delete", post(delete_tunnel))
        .route("/portal/tunnels/:id/key-host", post(add_tunnel_key_host))
        .route("/portal/tunnels/:id/reclaim-cert-slot", post(reclaim_cert_slot))
        .route("/portal/tunnels/:id/cert-claim-opt-out", post(set_cert_claim_opt_out))
        .route("/portal/tunnels/:id/install", get(install_page))
        .route("/portal/tunnels/:id/grants", get(grants_page).post(add_grant))
        .route("/portal/tunnels/:id/grants/:grantee/delete", post(delete_grant))
        .route("/admin/provision-tunnel", post(admin_provision_tunnel))
        .route("/admin/accounts/:subject/max-tunnels", post(admin_set_max_tunnels))
        .route("/admin/accounts/:subject/max-channels", post(admin_set_max_channels))
        .route("/admin/tunnels/:id/transfer", post(admin_transfer_tunnel))
        .route("/admin/tunnels/:id/key-host", post(admin_add_key_host))
        .route("/admin/channels/:channel/transfer", post(admin_transfer_channel))
        // #778/#783: uptime page, badge routes, usage page + CSV (see `uptime.rs`).
        .merge(uptime::routes())
        .merge(fleet::routes())
        .merge(access::routes())
        .merge(share::routes())
        .merge(receipts::routes());
    if verifier.is_some() {
        router = router
            .route("/me/signup", post(me_signup))
            .route("/device-limit-reached", get(device_limit_reached_page));
    }
    router.with_state(state)
}

// ===== #777 dead-man alerts (begin) =====
// Thin session-resolving shims: validation, storage, delivery and the secret-once
// page all live in `crate::alerts` (its module doc carries the webhook contract).

/// `POST /portal/tunnels/:id/alert` (#777): create/replace the tunnel's dead-man
/// alert. Owner-scoped 404, 400 on a bad URL/threshold, and -- on a fresh create --
/// the secret-once page instead of a redirect.
async fn set_tunnel_alert(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<crate::alerts::AlertForm>,
) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    crate::alerts::set_alert(&st.tunnels, st.audit.as_deref(), &claims, &id, form)
}

/// `POST /portal/tunnels/:id/alert/test` (#777): one immediate signed `tunnel.test`.
async fn test_tunnel_alert(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    crate::alerts::test_alert(&st.tunnels, st.audit.as_deref(), &claims, &id).await
}

/// `POST /portal/tunnels/:id/alert/delete` (#777).
async fn delete_tunnel_alert(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    crate::alerts::delete_alert(&st.tunnels, st.audit.as_deref(), &claims, &id)
}
// ===== #777 dead-man alerts (end) =====

#[derive(Deserialize)]
struct ProvisionTunnelReq {
    subject: String,
    name: String,
    hostname: String,
    /// ADR-0030: the hostname is a ct-wrap web application host; its key origin is claimed
    /// with it, or nothing is.
    #[serde(default)]
    wrap_web: bool,
}

#[derive(Serialize)]
struct ProvisionTunnelResp {
    routing_token: String,
    hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_host: Option<String>,
}

/// `POST /admin/provision-tunnel` (operator-only, `x-ct-admin-token`): create a
/// tunnel with an explicit, chosen hostname rather than the Standard tier's
/// auto-assigned one -- e.g. a vanity subdomain for a known project/maintainer.
/// Runs the SAME edge-authorize + DNS-A-record side effects
/// ([`authorize_hostname`]) as the self-service path, so the resulting tunnel
/// is a real `subject_tunnels` row that participates in the Rot/Gelb/Grün
/// admission broker exactly like any other -- the recipient can run
/// `ct-agent certificate` against it like any Standard-tier customer.
/// The one `x-ct-admin-token` check every `/admin/*` route in this file needs:
/// `404` when no admin token is configured at all (the route doesn't exist),
/// `401` on a missing/malformed/wrong header, constant-time comparison against
/// the real token either way. Factored out so `admin_set_max_tunnels` doesn't
/// duplicate [`admin_provision_tunnel`]'s own copy of this.
fn admin_authed(headers: &HeaderMap, admin_token: Option<[u8; 32]>) -> Result<(), StatusCode> {
    let Some(expected) = admin_token else {
        return Err(StatusCode::NOT_FOUND);
    };
    let authed = headers
        .get("x-ct-admin-token")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            // #606: chunk bytes rather than slicing `s` by index -- `HeaderValue::to_str()`
            // above already rejects any non-ASCII byte, so this specific site can never
            // actually receive a multi-byte char (confirmed, same header-vs-path-segment
            // distinction as #595's admin.rs), but the pattern is fixed here too for
            // consistency with every other hex-decode in this codebase.
            if s.len() != 64 {
                return None;
            }
            let mut out = [0u8; 32];
            for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
                out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            }
            Some(out)
        })
        .is_some_and(|got| ct_common::ct::eq(&got, &expected));
    if authed {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

/// Parse an admin route's JSON body. Called only AFTER [`admin_authed`], so an
/// unauthenticated caller always sees 401/404 and never a body-extractor 415/422.
fn parse_admin_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")).into_response())
}

async fn admin_provision_tunnel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    let req: ProvisionTunnelReq = match parse_admin_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(hostname) = ct_common::normalize_hostname(&req.hostname) else {
        return (StatusCode::BAD_REQUEST, "invalid hostname").into_response();
    };
    let name = req.name.trim();
    if name.is_empty() || req.subject.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "subject and name are required").into_response();
    }
    let created = if req.wrap_web {
        st.tunnels.create_wrap_host(req.subject.trim(), name, &hostname, None)
    } else {
        st.tunnels.create(req.subject.trim(), name, Some(&hostname))
    };
    let tunnel = match created {
        Ok(crate::storage::CreateTunnelOutcome::Created(t)) => t,
        Ok(crate::storage::CreateTunnelOutcome::HostnameRefused(why)) => return (StatusCode::CONFLICT, why).into_response(),
        // #545: a taken hostname is a conflict the operator can act on, not an internal
        // error. It used to arrive as the unique index's failure and surface as a 500,
        // which says only "something broke" -- the same poor diagnosis reported for the
        // self-service path on 15.08. Name the hostname so the collision is readable.
        Ok(crate::storage::CreateTunnelOutcome::HostnameTaken) => {
            return (StatusCode::CONFLICT, format!("hostname already taken: {hostname}")).into_response()
        }
        Ok(crate::storage::CreateTunnelOutcome::OverLimit) => {
            // Unreachable here: this path deliberately bypasses the per-account limit
            // (that is what makes it the operator escape hatch). Answered explicitly
            // rather than with a catch-all, so a future change to `create` cannot make
            // this arm silently mean something else.
            return internal_error("admin_provision_tunnel/create", "unexpected OverLimit").into_response()
        }
        Err(e) => return internal_error("admin_provision_tunnel/create", e).into_response(),
    };
    if req.wrap_web {
        if let Err(e) = claim_names(&st, req.subject.trim(), &tunnel).await {
            return (StatusCode::BAD_GATEWAY, e).into_response();
        }
    } else {
        authorize_hostname(&st, &tunnel).await;
    }
    let key_host = if req.wrap_web { st.tunnels.key_host_of(&tunnel.id).ok().flatten() } else { None };
    Json(ProvisionTunnelResp { routing_token: tunnel.routing_token.clone(), hostname, key_host }).into_response()
}

#[derive(Deserialize)]
struct SetMaxTunnelsReq {
    max: u32,
}

/// `POST /admin/accounts/:subject/max-tunnels {max}` (operator-only, #214):
/// raise (or lower) how many tunnels ONE SPECIFIC account may own at once,
/// above the Standard tier's default of 1 -- unlocks self-service creation of
/// additional subdomains (`POST /portal/tunnels`, the same customer-facing
/// route every Standard-tier account already uses) for a trusted account
/// instead of the operator running [`admin_provision_tunnel`] by hand for
/// every additional hostname that account wants. `:subject` is the OIDC
/// subject, resolved the exact same way every other self-service action here
/// resolves an account ([`crate::storage::SqliteLedger::account_for_subject`]),
/// so this always targets exactly the account that subject's own portal login
/// reaches -- never any other account.
async fn admin_set_max_tunnels(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    let req: SetMaxTunnelsReq = match parse_admin_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_set_max_tunnels/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.set_max_tunnels(&account, req.max) {
        return internal_error("admin_set_max_tunnels/set", e).into_response();
    }
    StatusCode::OK.into_response()
}

#[derive(Deserialize)]
struct SetMaxChannelsReq {
    max: u32,
}

/// `POST /admin/accounts/:subject/max-channels {max}` (operator-only, #113-ui-limits):
/// same shape as [`admin_set_max_tunnels`], for the Agent-Fabric channel-count limit
/// (`POST /portal/channels/new` and `POST /me/channels` both read it).
async fn admin_set_max_channels(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    let req: SetMaxChannelsReq = match parse_admin_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_set_max_channels/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.set_max_channels(&account, req.max) {
        return internal_error("admin_set_max_channels/set", e).into_response();
    }
    StatusCode::OK.into_response()
}

#[derive(Deserialize)]
struct TransferTunnelReq {
    /// The owner the operator expects right now. Required: the transfer is refused
    /// (409) unless it matches, so a stale tunnel id can never move the wrong tunnel.
    from_subject: String,
    /// The new owner's OIDC `sub`. Must already have an account in the ledger (i.e. have
    /// logged in to the portal once).
    #[serde(default)]
    to_subject: Option<String>,
    /// Not supported: there is no email -> subject lookup in this crate (only
    /// `keycloak_admin::get_user_email`, the other direction). Answered with a 400 that
    /// says so, instead of being silently ignored.
    #[serde(default)]
    to_email: Option<String>,
    /// Optional operator note (<= 200 chars), written to the audit entries.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
struct TransferTunnelResp {
    tunnel_id: String,
    hostname: Option<String>,
    from_subject: String,
    to_subject: String,
    /// `true` when the tunnel already belonged to `to_subject` (idempotent re-run).
    already_transferred: bool,
    /// Topology link that was cleared (the topology stays with the old owner).
    cleared_topology_id: Option<String>,
    /// Tunnels `to_subject` owns afterwards (its limit is not enforced here).
    target_owned_after: Option<u32>,
}

/// `POST /admin/tunnels/:id/transfer {from_subject, to_subject}` (operator-only, same
/// `x-ct-admin-token` gate as every `/admin/*` route here): move one tunnel to another
/// account without touching its hostname, routing token or edge registration, so the
/// running agent keeps serving. See [`SqliteTunnelStore::transfer_tunnel`] for the
/// per-table decisions. 401 bad token, 404 unknown tunnel, 409 `from_subject` is not the
/// current owner, 400 malformed/`to_email`, 422 target subject has no account yet.
/// Repeating a completed transfer answers 200 with `already_transferred: true`.
/// Audited as `tunnel_transferred` once per subject (actor `admin-token`: this route
/// carries no admin identity).
async fn admin_transfer_tunnel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    let req: TransferTunnelReq = match parse_admin_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.to_email.is_some() {
        return (StatusCode::BAD_REQUEST, "to_email is not supported; pass to_subject (the OIDC sub)").into_response();
    }
    let from = req.from_subject.trim();
    let Some(to) = req.to_subject.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "to_subject is required").into_response();
    };
    if from.is_empty() || from == to {
        return (StatusCode::BAD_REQUEST, "from_subject must be set and differ from to_subject").into_response();
    }
    use crate::storage::TransferTunnelOutcome as Out;
    let reason = req.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > 200) {
        return (StatusCode::BAD_REQUEST, "reason must be at most 200 characters").into_response();
    }
    let ledger = st.ledger.clone();
    let target_exists = || {
        ledger
            .account_if_exists(to)
            .map(|a| a.is_some())
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(e.to_string()))))
    };
    let (tunnel, already, cleared, owned_after) = match st.tunnels.transfer_tunnel(&id, from, to, target_exists) {
        Ok(Out::Transferred(r)) => (r.tunnel, false, r.cleared_topology_id, Some(r.target_owned_after)),
        Ok(Out::AlreadyOwnedByTarget(t)) => (t, true, None, None),
        Ok(Out::NotFound) => return (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Ok(Out::OwnerMismatch) => {
            return (StatusCode::CONFLICT, "from_subject is not the current owner of this tunnel").into_response()
        }
        Ok(Out::TargetMissing) => {
            return (StatusCode::UNPROCESSABLE_ENTITY, "to_subject has no account yet (it must log in to the portal once)")
                .into_response()
        }
        Ok(Out::PairConflict) => {
            return (
                StatusCode::CONFLICT,
                "the move would split a web application host from its key origin (or a name from its -keys partner) between two accounts",
            )
                .into_response()
        }
        Err(e) => return internal_error("admin_transfer_tunnel/transfer", e).into_response(),
    };
    if !already {
        let host = tunnel.hostname.as_deref().unwrap_or("-");
        let cleared_note = cleared.as_deref().unwrap_or("-");
        let reason_note = reason.map(|r| format!(" reason={r:?}")).unwrap_or_default();
        eprintln!("ct-cp: admin transfer tunnel {id} ({host}) {from} -> {to}{reason_note}");
        if let Some(audit) = &st.audit {
            let entries = [
                (from, format!("tunnel={id} host={host} direction=out to={to} cleared_topology={cleared_note}{reason_note}")),
                (to, format!("tunnel={id} host={host} direction=in from={from}{reason_note}")),
            ];
            for (target, detail) in entries {
                if let Err(e) = audit.record("admin-token", "tunnel_transferred", Some(target), Some(&detail)) {
                    eprintln!("ct-cp: WARNING -- audit write for tunnel_transferred (tunnel {id}, target {target}) failed: {e}; the transfer itself was applied");
                }
            }
        } else {
            eprintln!("ct-cp: WARNING -- no audit log configured; tunnel_transferred for {id} was not recorded");
        }
    }
    Json(TransferTunnelResp {
        tunnel_id: tunnel.id,
        hostname: tunnel.hostname,
        from_subject: from.to_string(),
        to_subject: to.to_string(),
        already_transferred: already,
        cleared_topology_id: cleared,
        target_owned_after: owned_after,
    })
    .into_response()
}

#[derive(Deserialize)]
struct TransferChannelReq {
    /// The owner the operator expects right now. Required: refused (409) unless it
    /// matches, so a stale channel id can never move the wrong channel.
    from_subject: String,
    /// The new owner's OIDC `sub`. Must already have an account in the ledger.
    to_subject: String,
    /// Optional operator note (<= 200 chars), written to the audit entries.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
struct TransferChannelResp {
    channel: String,
    from_subject: String,
    to_subject: String,
    /// `true` when the channel already belonged to `to_subject` (idempotent re-run).
    already_transferred: bool,
    /// Members of the channel, untouched by the transfer.
    member_count: Option<u32>,
    /// Channels `to_subject` owns afterwards (its limit is not enforced here).
    target_owned_after: Option<u32>,
}

/// `POST /admin/channels/:channel/transfer {from_subject, to_subject, reason?}`
/// (operator-only, same `x-ct-admin-token` gate and semantics as
/// [`admin_transfer_tunnel`]): move an Agent-Fabric channel to another account. Operator
/// key, members, grants and revocations are untouched, so live participants keep working.
/// See [`SqliteChannelStore::transfer_channel`] for the per-table decisions. 401 bad token
/// (checked before the body is parsed), 404 unknown channel, 409 `from_subject` is not the
/// current owner, 400 malformed, 422 target subject has no account yet. A repeat answers
/// 200 with `already_transferred: true`. Audited as `channel_transferred` once per subject.
async fn admin_transfer_channel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    let req: TransferChannelReq = match parse_admin_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(raw) = ct_common::hex::decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "channel must be 64 hex chars").into_response();
    };
    let channel = ct_common::channel::ChannelId(raw);
    let from = req.from_subject.trim();
    let to = req.to_subject.trim();
    if from.is_empty() || to.is_empty() || from == to {
        return (StatusCode::BAD_REQUEST, "from_subject and to_subject must be set and differ").into_response();
    }
    use crate::storage::TransferChannelOutcome as Out;
    let reason = req.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > 200) {
        return (StatusCode::BAD_REQUEST, "reason must be at most 200 characters").into_response();
    }
    let ledger = st.ledger.clone();
    let target_exists = || {
        ledger
            .account_if_exists(to)
            .map(|a| a.is_some())
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(e.to_string()))))
    };
    let (already, members, owned_after) = match st.channels.transfer_channel(&channel, from, to, target_exists) {
        Ok(Out::Transferred(r)) => (false, Some(r.member_count), Some(r.target_owned_after)),
        Ok(Out::AlreadyOwnedByTarget) => (true, None, None),
        Ok(Out::NotFound) => return (StatusCode::NOT_FOUND, "unknown channel").into_response(),
        Ok(Out::OwnerMismatch) => {
            return (StatusCode::CONFLICT, "from_subject is not the current owner of this channel").into_response()
        }
        Ok(Out::TargetMissing) => {
            return (StatusCode::UNPROCESSABLE_ENTITY, "to_subject has no account yet (it must log in to the portal once)")
                .into_response()
        }
        Err(e) => return internal_error("admin_transfer_channel/transfer", e).into_response(),
    };
    if !already {
        let reason_note = reason.map(|r| format!(" reason={r:?}")).unwrap_or_default();
        eprintln!("ct-cp: admin transfer channel {channel_hex} {from} -> {to}{reason_note}");
        if let Some(audit) = &st.audit {
            let entries = [
                (from, format!("channel={channel_hex} direction=out to={to}{reason_note}")),
                (to, format!("channel={channel_hex} direction=in from={from}{reason_note}")),
            ];
            for (target, detail) in entries {
                if let Err(e) = audit.record("admin-token", "channel_transferred", Some(target), Some(&detail)) {
                    eprintln!("ct-cp: WARNING -- audit write for channel_transferred (channel {channel_hex}, target {target}) failed: {e}; the transfer itself was applied");
                }
            }
        } else {
            eprintln!("ct-cp: WARNING -- no audit log configured; channel_transferred for {channel_hex} was not recorded");
        }
    }
    Json(TransferChannelResp {
        channel: channel_hex,
        from_subject: from.to_string(),
        to_subject: to.to_string(),
        already_transferred: already,
        member_count: members,
        target_owned_after: owned_after,
    })
    .into_response()
}

/// Resolve the caller's account from the session, or an early response
/// (redirect to the shell when unauthenticated, 500 on a store error). Also
/// returns the session's verified email (#492), if any -- `None` when this
/// deployment's OIDC IdP never asserted one (or `CT_PORTAL_REQUIRE_VERIFIED_EMAIL`
/// is on and it wasn't verified); callers degrade gracefully by simply not
/// showing it, same as [`page`]'s own `email` parameter.
fn account_for_session(st: &ApiState, headers: &HeaderMap) -> Result<(String, AccountId, Option<String>), Response> {
    let claims = session_claims_for(&st.session_key, headers)
        .ok_or_else(|| Redirect::to("/portal").into_response())?;
    let account = st
        .ledger
        .account_for_subject(&claims.subject)
        .map_err(|e| internal_error("account_for_session", e).into_response())?;
    Ok((claims.subject, account, claims.email))
}

/// `GET /portal/account` (#26 PP2): the logged-in customer's account page —
/// account id, credit balance (Guthaben) and subject. Self-scoped: the subject
/// comes from the session, so a caller only ever sees their own account.
async fn account_page(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    let (subject, account, email) = match account_for_session(&st, &headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let balance = st.ledger.balance(&account).unwrap_or(0);
    Html(account_html(
        &subject,
        &hex(&account.0),
        balance,
        st.account_console_url.as_deref(),
        email.as_deref(),
    ))
    .into_response()
}

/// Credits to add, from the buy-credits form.
#[derive(Deserialize)]
struct BuyCreditsForm {
    credits: u64,
}

/// `POST /portal/account/credits` (#26): create a payment intent for the
/// caller's own account against the existing billing surface. Actual crediting
/// happens only via the signature-verified provider webhook (never here), so
/// this just registers the intent the customer then pays.
async fn buy_credits(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Form(form): Form<BuyCreditsForm>,
) -> Response {
    let (_subject, account, email) = match account_for_session(&st, &headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if form.credits == 0 {
        return (StatusCode::BAD_REQUEST, "credits must be > 0").into_response();
    }
    let intent = match st.ledger.create_intent(&account, form.credits) {
        Ok(id) => id,
        Err(e) => return internal_error("buy_credits/create_intent", e).into_response(),
    };
    let body = format!(
        r#"<h1>Payment intent created</h1>
<div class="row"><span class="k">Credits</span><span class="v">{credits}</span></div>
<div class="row"><span class="k">Intent&nbsp;ID</span><span class="v"><code>{intent}</code></span></div>
<h2>Next</h2>
<p class="k">Pay this intent with your provider. Your balance updates once the
provider's signed webhook confirms the payment.</p>
<a class="btn sec" href="/portal/account">Back to account</a>"#,
        credits = form.credits,
        intent = escape(&hex(&intent.0)),
    );
    Html(page("buy credits", &body, email.as_deref())).into_response()
}

/// Shared state for the account-deletion cascade (Keycloak/account overhaul): every
/// store that holds data keyed by a portal subject. Before this, `account_html`'s
/// "manage your account" section punted entirely to Keycloak's own Account Console
/// -- correct for identity concerns (password, sessions, the Keycloak login itself)
/// but Keycloak has no idea CADS-Tunnel's own tunnels/channels/topologies/networks/
/// pipelines exist, so a Keycloak-side account deletion would silently leave every
/// bit of a customer's CADS-Tunnel data behind. Kept as its own small state/router
/// (matching `ClaimState`/`TopologyPortalState`'s pattern) rather than widening
/// `ApiState`, so this doesn't have to thread five more stores through every
/// existing `portal_api_router` call site.
#[derive(Clone)]
struct AccountDeleteState {
    session_key: Arc<[u8]>,
    tunnels: Arc<SqliteTunnelStore>,
    channels: Arc<crate::storage::SqliteChannelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
    networks: Arc<crate::storage::SqliteNetworkStore>,
    pipelines: Arc<crate::storage::SqlitePipelineRegistry>,
    /// WP6: saved installations are keyed by the ledger account of the subject.
    installations: Arc<crate::installations::SqliteInstallationStore>,
    ledger: Arc<SqliteLedger>,
    /// Edge admin API (`CT_CP_EDGE_ADMIN_URL`/`_TOKEN`), so revoked tunnels are torn
    /// down at the edge too -- see [`teardown_revoked_tunnel`].
    edge_admin: Option<(String, String)>,
    edge_mesh: Option<EdgeMeshHandle>,
}

/// Build the account-deletion router: `POST /portal/account/delete`, session-cookie
/// authed, cascading across every store this crate keeps that's keyed by a portal
/// subject. Mount alongside `portal_api_router` wherever those stores are already
/// in scope.
pub fn account_delete_router(
    session_key: &[u8],
    tunnels: Arc<SqliteTunnelStore>,
    channels: Arc<crate::storage::SqliteChannelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
    networks: Arc<crate::storage::SqliteNetworkStore>,
    pipelines: Arc<crate::storage::SqlitePipelineRegistry>,
    installations: Arc<crate::installations::SqliteInstallationStore>,
    ledger: Arc<SqliteLedger>,
    edge_admin: Option<(String, String)>,
    edge_mesh: Option<EdgeMeshHandle>,
) -> Router {
    Router::new()
        .route("/portal/account/delete", post(delete_account).get(delete_account_confirm))
        .with_state(AccountDeleteState {
            session_key: Arc::from(session_key.to_vec()),
            tunnels,
            channels,
            topologies,
            networks,
            pipelines,
            installations,
            ledger,
            edge_admin,
            edge_mesh,
        })
}

#[derive(Deserialize, Default)]
struct DeleteAccountForm {
    #[serde(default)]
    confirm: String,
}

/// `GET /portal/account/delete`: the confirmation page. It names what goes with the account,
/// the signed topologies (format 2) among it: an account deletion with the login alone is
/// immediate (it ends everything the account has; there is no waiting period as there is for
/// the deletion of one topology), so the page says which topologies that is before it asks.
async fn delete_account_confirm(State(st): State<AccountDeleteState>, headers: HeaderMap) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let ids = st.channels.signed_topologies_of(&claims.subject).unwrap_or_default();
    let list = if ids.is_empty() {
        "<p class=\"help\">No signed topologies belong to this account.</p>".to_string()
    } else {
        let items: String = ids.iter().map(|id| format!("<li><code>{}</code></li>", hex(&id[..])[..16].to_string())).collect();
        format!(
            "<p class=\"help\"><strong>{} signed {}</strong> of this account go with it, <strong>at once</strong> (the waiting period of seven days applies to deleting one topology, not to deleting the account), with their stored history, slices and reports. The first 16 characters of each identifier:</p><ul>{items}</ul>",
            ids.len(),
            if ids.len() == 1 { "topology" } else { "topologies" }
        )
    };
    let body = format!(
        r#"<h1>Delete the account and all its data</h1>
<p class="help">Permanently deletes every tunnel, channel, topology (including ones shared with you), declarative network and published pipeline this account owns -- credits are forfeited, and this cannot be undone.</p>
{list}
<form method="post" action="/portal/account/delete" id="deleteAccountForm">
 <label>Type <code>DELETE</code> to confirm
  <input type="text" name="confirm" id="confirmDelete" autocomplete="off" placeholder="DELETE" required pattern="DELETE" title="Type DELETE exactly, in capitals">
 </label>
 <button type="submit" class="danger">Delete account and all data</button>
</form>
<p><a class="btn sec" href="/portal/account">Back to account</a></p>
<script>
 document.getElementById('deleteAccountForm').addEventListener('submit', function(ev){{
  if(!window.confirm('This permanently deletes all CADS-Tunnel data for this account. Continue?')){{ ev.preventDefault(); }}
 }});
</script>"#
    );
    Html(page("delete account", &body, claims.email.as_deref())).into_response()
}

/// `POST /portal/account/delete`: irreversibly delete every CADS-Tunnel resource the
/// caller's account owns -- tunnels (revoked), channels (deleted, with members and
/// allow-list), topologies (deleted, with their agents/edges/share-list), declarative
/// networks, and published pipelines -- then strips the caller's e-mail out of anyone
/// else's channel allow-list / topology share-list so a deleted account stops showing
/// up in other people's "shared with" views. Requires the literal confirmation text
/// `DELETE` in the form body (a lightweight guard against an accidental submit; the
/// real "are you sure" friction lives in the account page's own JS confirm). Does
/// **not** touch the Keycloak account itself -- the account page's own copy tells the
/// caller to also use the linked Account Console for that, matching the existing
/// division of concerns (identity vs. this crate's own data).
async fn delete_account(State(st): State<AccountDeleteState>, headers: HeaderMap, Form(form): Form<DeleteAccountForm>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    if form.confirm.trim() != "DELETE" {
        // Belt-and-suspenders: the form's own `pattern="DELETE"` + submit-time
        // `window.confirm()` (account_html) mean a real browser never reaches this,
        // but a crafted/JS-disabled request shouldn't dead-end on a bare text
        // response either -- send it back to a real page with a way out.
        let body = r#"<h1>Confirmation text didn't match</h1>
<p class="help">Type <code>DELETE</code> exactly to confirm account deletion.</p>
<a class="btn sec" href="/portal/account">Back to account</a>"#;
        return (StatusCode::BAD_REQUEST, Html(page("account deletion", body, claims.email.as_deref()))).into_response();
    }
    let subject = claims.subject.as_str();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // WP6 (GDPR): saved installations + revision history are hard-deleted FIRST and this step
    // is not best-effort: on failure nothing else is touched and the caller sees an error,
    // never the "deleted" page. Deletion is idempotent, so retrying is safe.
    if let Err(e) = crate::installations::purge_subject(&st.installations, &st.ledger, subject) {
        eprintln!("ct-cp: account deletion for {subject}: deleting installations failed: {e}");
        let body = r#"<h1>Account deletion failed</h1>
<p class="help">Your saved installations could not be deleted, so your account data has <strong>not</strong> been deleted. Nothing else was changed. Please try again; if it keeps failing, contact support.</p>
<a class="btn sec" href="/portal/account">Back to account</a>"#;
        return (StatusCode::INTERNAL_SERVER_ERROR, Html(page("account deletion failed", body, claims.email.as_deref()))).into_response();
    }

    // The signed topologies (format 2) are personal data too (they name the account as owner):
    // same rule as the installations, a failure stops the deletion before anything else changes.
    if let Err(e) = st.channels.purge_signed_topologies_of(subject) {
        eprintln!("ct-cp: account deletion for {subject}: deleting signed topologies failed: {e}");
        let body = r#"<h1>Account deletion failed</h1>
<p class="help">Your signed topologies could not be deleted, so your account data has <strong>not</strong> been deleted. Please try again; if it keeps failing, contact support.</p>
<a class="btn sec" href="/portal/account">Back to account</a>"#;
        return (StatusCode::INTERNAL_SERVER_ERROR, Html(page("account deletion failed", body, claims.email.as_deref()))).into_response();
    }

    // Real gap found live 2026-08-24: every step below discarded its Result
    // with a bare `let _ =` and no log line, unlike this same file's own
    // established `eprintln!("ct-cp: {context}: {e}")` convention used for
    // every comparable best-effort operation elsewhere (auto-provision,
    // edge authorize-host, DNS record create/delete, Keycloak provisioning).
    // A failed step here (SQLite busy/locked, disk error) silently left the
    // resource live -- for the allowlist/share-list removal below,
    // specifically, that means the deleted account's e-mail can remain on
    // OTHER accounts' channel/topology share lists, a real privacy residue
    // -- while the response unconditionally told the caller everything was
    // gone, with nothing anywhere to show an operator otherwise. Logging
    // each failure (not turning it into an HTTP error -- this cascade is
    // deliberately best-effort across independent resource kinds, one
    // failure must not abort the rest) makes it at least diagnosable.
    if let Ok(owned) = st.tunnels.list_for_subject(subject) {
        for t in owned {
            match st.tunnels.revoke(subject, &t.id, now) {
                Ok(Some(token)) => {
                    teardown_revoked_tunnel(st.edge_admin.as_ref(), st.edge_mesh.as_ref(), &st.tunnels, subject, &token, &t.id).await
                }
                Ok(None) => {}
                Err(e) => eprintln!("ct-cp: account deletion for {subject}: revoking tunnel {} failed: {e}", t.id),
            }
        }
    }

    if let Ok(owned) = st.channels.channels_owned_by(subject) {
        for c in owned {
            if let Err(e) = st.channels.delete_channel(subject, &c) {
                eprintln!("ct-cp: account deletion for {subject}: deleting channel {} failed: {e}", hex(&c.0));
            }
        }
    }

    if let Err(e) = st.topologies.delete_all_owned_by(subject) {
        eprintln!("ct-cp: account deletion for {subject}: deleting owned topologies failed: {e}");
    }

    if let Ok(owned) = st.networks.list(subject) {
        for id in owned {
            if let Err(e) = st.networks.delete(subject, &id) {
                eprintln!("ct-cp: account deletion for {subject}: deleting network {id} failed: {e}");
            }
        }
    }

    if let Ok(all) = st.pipelines.list() {
        for (id, owner) in all {
            if owner == subject {
                if let Err(e) = st.pipelines.unpublish(subject, &id) {
                    eprintln!("ct-cp: account deletion for {subject}: unpublishing pipeline {id} failed: {e}");
                }
            }
        }
    }

    if let Some(email) = claims.email.as_deref() {
        if let Err(e) = st.channels.remove_allowlist_entries_for_email(email) {
            eprintln!("ct-cp: account deletion for {subject}: removing channel allowlist entries for {email} failed: {e}");
        }
        if let Err(e) = st.topologies.remove_shares_by_email(email) {
            eprintln!("ct-cp: account deletion for {subject}: removing topology shares for {email} failed: {e}");
        }
    }

    let body = r#"<h1 class="deleted-check">Your account data has been deleted</h1>
<p class="help">Every tunnel, channel, topology, network, pipeline and saved installation this account owned is gone,
along with your e-mail on anyone else's allow-list or share list. Your sign-in itself is
managed by Keycloak, not this page -- use <strong>Open Account Console</strong> from the account
page (while still signed in elsewhere) if you also want to remove your Keycloak login.</p>
<a class="btn" href="/portal/logout">Sign out</a>"#;
    let mut resp = Html(page("account deleted", body, claims.email.as_deref())).into_response();
    for cookie in crate::portal::cleared_session_cookies(crate::portal::configured_cookie_domain().as_deref()) {
        if let Ok(v) = axum::http::HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
    resp
}

// ===== ADR-0025: `/admin-ui/*` -- admin-identity-gated account/user operations =====
//
// Every route below requires a verified admin session (`admin_ui_authed`, wrapping
// `admin_identity::admin_session_from_headers`), NOT the shared `x-ct-admin-token`
// the pre-existing `/admin/*` routes above use -- that token stays for edge-to-edge
// internal calls (ADR-0025 task framing), this surface is what a real admin-console
// UI session drives. Every successful mutation is recorded via `audit`
// (`crate::audit_log::SqliteAuditLog`) -- ADR-0025 Decision 6's "operator must be
// able to see everything" convention applied to the admin surface itself.

/// Shared state for the `/admin-ui/*` routes. Kept as its own router/state
/// (mirrors [`AccountDeleteState`]'s own reasoning) rather than widening `ApiState`:
/// `ApiState` is built once in `portal_api_router` and exercised by many pre-existing
/// tests that construct it directly with a fixed field set, and the admin-identity/
/// audit-log values this needs don't exist at that call site's callers before
/// ADR-0025.
#[derive(Clone)]
struct AdminUiState {
    session_key: Arc<[u8]>,
    admin: Arc<crate::admin_identity::AdminIdentity>,
    audit: Arc<crate::audit_log::SqliteAuditLog>,
    ledger: Arc<SqliteLedger>,
    tunnels: Arc<SqliteTunnelStore>,
    channels: Arc<crate::storage::SqliteChannelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
    networks: Arc<crate::storage::SqliteNetworkStore>,
    pipelines: Arc<crate::storage::SqlitePipelineRegistry>,
    installations: Arc<crate::installations::SqliteInstallationStore>,
    /// ADR-0025 Decision 4: the onboarded-zone registry.
    managed_domains: Arc<crate::storage::SqliteManagedDomains>,
    /// ADR-0025 Decision 4/6: everything else the domain/hostname routes need.
    domain_admin: DomainAdminConfig,
    /// ADR-0025 Decision 6: everything the read-only observability routes
    /// (`/admin-ui/traffic`, `/admin-ui/tunnels`, `/admin-ui/health`) need.
    observability: ObservabilityConfig,
}

/// ADR-0025 Decision 4/6: config for the domain/hostname admin routes, bundled
/// into one struct (rather than five more positional params on
/// [`admin_ui_router`]) so a future field addition doesn't ripple through
/// every call site's positional argument list.
#[derive(Clone, Default)]
pub struct DomainAdminConfig {
    /// Edge admin API base + shared token (`CT_CP_EDGE_ADMIN_URL`/`_TOKEN`) --
    /// same config [`portal_api_router`]'s own `edge_admin` param takes,
    /// reused here for the hostname-disable route's revoke call.
    pub edge_admin: Option<(String, String)>,
    /// The public IP a newly onboarded zone's A records should point at
    /// (`CT_CP_DNS_EDGE_IP`) -- same value `portal_api_router`'s own DNS
    /// autopilot uses for auto-assigned Standard-tier hostnames.
    pub dns_edge_ip: Option<String>,
    /// The deSEC API token (`DESEC_TOKEN`). Kept as a raw value here (not a
    /// pre-built `DesecClient`) because [`DesecClient`] is bound to exactly
    /// ONE zone at construction (`DESEC_DOMAIN`) -- onboarding a NEW zone
    /// needs a fresh, differently-zoned client per call
    /// ([`desec_client_for_zone`]), built from this token.
    pub desec_token: Option<String>,
    /// `DESEC_API_BASE`, if the operator overrode the default.
    pub desec_api_base: Option<String>,
    /// Subdomain cert issuance config (`POST /admin-ui/domains/:zone/hostnames`)
    /// -- `None` when `CT_CP_LIB_ACME_PATH` isn't configured, in which case
    /// that route `503`s with a clear reason instead of trying and failing
    /// opaquely partway through a subprocess call.
    pub managed_cert: Option<ManagedCertConfig>,
    /// Front-door cert file paths for the expiry dashboard (`GET
    /// /admin-ui/certs`) -- each `None` renders as `NotConfigured`, never
    /// silently omitted from the response.
    pub front_door_certs: FrontDoorCertPaths,
    /// This deployment's own root domain (`CT_CP_PLATFORM_ZONE`, e.g.
    /// `bunsenbrenner.org`) -- deliberately separate from `managed_domains`
    /// (the customer-onboarded-zone registry `POST /admin-ui/domains` writes
    /// to). The platform's own zone was never "onboarded" through that flow
    /// (it predates this admin console and isn't a customer tenant), so it's
    /// absent from that table by design -- but an operator looking at
    /// `/admin-ui/domains` reasonably expects to see the domain the whole
    /// platform actually runs on somewhere on that page (operator feedback,
    /// 2026-08-26: "why don't I see bunsenbrenner.org?"). `None` when unset
    /// reproduces the exact pre-existing behavior (no platform row rendered,
    /// just the explanatory caption) -- purely additive, opt-in config.
    pub platform_zone: Option<String>,
}

/// Where + how to issue a subdomain cert under a managed zone
/// ([`crate::cert_issuer::issue_cert`]'s config, plus the base directory
/// individual hostnames' cert dirs nest under).
#[derive(Clone)]
pub struct ManagedCertConfig {
    pub acme: crate::cert_issuer::AcmeConfig,
    pub cert_base_dir: String,
}

/// Configured front-door cert file paths this control-plane process can read
/// directly off its own filesystem (mirrors `CT_CP_EDGE_CERT_PATH`'s existing
/// shared-volume-with-the-edge convention, `service.rs`) -- `GET
/// /admin-ui/certs`'s fixed four slots, before any per-managed-domain certs.
#[derive(Clone, Default)]
pub struct FrontDoorCertPaths {
    pub portal: Option<String>,
    pub auth: Option<String>,
    pub masque: Option<String>,
    pub admin_ui: Option<String>,
}

/// ADR-0025 Decision 6: config for the read-only observability routes
/// (`/admin-ui/traffic`, `/admin-ui/tunnels`, `/admin-ui/health`), bundled the
/// same way as [`DomainAdminConfig`] and for the same reason -- a future field
/// addition doesn't ripple through [`admin_ui_router`]'s already-long
/// positional argument list.
#[derive(Clone, Default)]
pub struct ObservabilityConfig {
    /// Which edge currently owns a token (ADR-0021's multi-edge ownership
    /// registry) -- `/admin-ui/tunnels`' `edge_id` column. `None` when this
    /// deployment never wires one up (a router built with `Default`, e.g. in
    /// tests that don't exercise this column).
    pub edge_mesh: Option<EdgeMeshHandle>,
    /// The edge's `/metrics` URL -- the SAME value `status_router`'s
    /// `CT_CP_EDGE_METRICS_URL` already reads (`service.rs`). `/admin-ui/health`
    /// derives the co-located `/healthz` URL from it (both live on the edge's
    /// `metrics_router`, `crates/edge/src/observe.rs`, on the same listener).
    pub edge_metrics_url: Option<String>,
    /// Operator feedback (2026-08-26): "mehr informationen ueber das system
    /// auf dem der cads tunnel gerade laeuft" -- which path `GET /admin-ui/
    /// system`'s disk-usage figure measures (`CT_CP_HOST_INFO_DISK_PATH`,
    /// `None` defaults to `/` inside [`crate::host_info::collect`] -- see its
    /// own doc for why `/` is right for every deployment this project ships).
    pub host_info_disk_path: Option<String>,
    /// Operator feedback (2026-08-26): the Accounts page should show each
    /// account's email and be searchable by it, not just by the opaque
    /// Keycloak subject id. The ledger's own `account_subjects` table has no
    /// email column (it's keyed purely on the OIDC `sub` claim -- see
    /// `service.rs`'s `subject_of`), so this is resolved live per page render
    /// via Keycloak's own Admin API instead of a schema change. `None` when
    /// `KeycloakAdminConfig::from_env()` didn't find a full config (the exact
    /// same config `authed_service_account_router`'s provisioning already
    /// needs, so on a deployment where THAT already works this needs no new
    /// env var) -- the Accounts page then falls back to subject-only search,
    /// same as before this field existed.
    pub keycloak_admin: Option<crate::keycloak_admin::KeycloakAdminConfig>,
}

/// Resolve + require an admin session for an `/admin-ui/*` handler — the one gate
/// every route below calls first (mirrors `admin_authed`'s role for the legacy
/// `/admin/*` shared-token routes, and `account_for_session`'s role for the
/// self-service `/portal/*` routes). `401`/`403` per `admin_session_from_headers`'s
/// own contract (no session / not verified vs. verified-but-not-an-admin).
fn admin_ui_authed(
    st: &AdminUiState,
    headers: &HeaderMap,
) -> Result<crate::admin_identity::AdminSession, Response> {
    crate::admin_identity::admin_session_from_headers(&st.session_key, &st.admin, headers)
}

// ===== ADR-0025 integration pass: server-rendered `/admin-ui/*` HTML pages =====
//
// Everything below renders what the JSON handlers above already compute/store --
// no new business logic, only view code, per this pass's own scope. Every page
// handler gates on [`admin_ui_page_authed`] (never the bare [`admin_ui_authed`]
// used by the JSON routes), so a logged-out or non-admin visitor always gets a
// clean redirect or a real rendered 403, never a bodyless status code.

/// Whether the caller is a top-level browser navigation expecting an HTML page, as
/// opposed to this same console's own `fetch()` calls (default `Accept: */*`, never
/// `text/html`) or a JSON API test/tool. Lets the four routes earlier ADR-0025
/// phases already shipped as JSON (`/admin-ui/traffic`, `/admin-ui/admins`,
/// `/admin-ui/domains`, `/admin-ui/certs`) serve BOTH their already-tested JSON
/// contract (default, preserved byte-for-byte -- see each handler's own early
/// `wants_html` branch) AND this pass's HTML page at the exact same path ADR-0025's
/// own task framing names, without renaming or duplicating either.
fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/html"))
        .unwrap_or(false)
}

/// The same admin-session gate as [`admin_ui_authed`], but for a browser-navigated
/// HTML page instead of a JSON API call: a page must never answer with a bare,
/// bodyless `401`/`403` -- no session at all becomes a redirect to the existing
/// Keycloak login entry point (`/portal/login`, the SAME Authorization Code flow
/// every other login on this deployment already uses -- nothing new invented here);
/// a verified-but-not-an-admin session becomes a real, rendered `403` page.
///
/// No session redirects to the portal login with `next=/admin-ui`. The login always
/// completes on the portal host and sets a host-only session there, so the console is
/// used at `<portal>/admin-ui`; a visit to `admin.<zone>` (`CT_EDGE_ADMIN_UI_HOST`)
/// ends up there after the same round trip. The session is deliberately never shared
/// with other hosts: customer tunnels live under the same zone.
fn admin_ui_page_authed(
    st: &AdminUiState,
    headers: &HeaderMap,
) -> Result<crate::admin_identity::AdminSession, Response> {
    admin_ui_authed(st, headers).map_err(|resp| {
        if resp.status() == StatusCode::UNAUTHORIZED {
            Redirect::to("/portal/login?next=/admin-ui").into_response()
        } else {
            admin_forbidden_page()
        }
    })
}

/// A real, rendered `403` for a verified session whose email just isn't in the
/// `admins` table -- distinct from [`admin_ui_page_authed`]'s `401` case (no
/// session at all, which redirects instead): this visitor IS logged in, just not
/// an admin, so the honest answer is "wrong account", not a login prompt that
/// would just loop them back here.
fn admin_forbidden_page() -> Response {
    (
        StatusCode::FORBIDDEN,
        Html(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CADS-Tunnel Admin — access denied</title>
<style>
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:#0e1116;color:#e6edf3;
      display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1rem}
 .card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:2rem;max-width:440px;text-align:center}
 h1{font-size:1.3rem;margin:0 0 .6rem}
 p{color:#8b949e;font-size:.92rem;line-height:1.6}
 a{color:#5fb8ab}
</style></head><body>
<div class="card">
<h1>Access denied</h1>
<p>You're signed in, but this account isn't registered as a CADS-Tunnel admin.
Ask the super-admin to add your e-mail, or <a href="/portal">go back to the portal</a>.</p>
</div></body></html>"#
                .to_string(),
        ),
    )
        .into_response()
}

// Rail-nav icons (ADR-0025 layout pass): plain inline SVG, stroke="currentColor" so
// each picks up .rail-link's own color (muted at rest, teal on hover/active) for free
// -- no separate light/dark icon asset, no extra HTTP request.
const ICON_DASHBOARD: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>"#;
const ICON_TRAFFIC: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 17l5-5 4 4 8-9"/><path d="M15 7h5v5"/></svg>"#;
const ICON_AGENTS: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/></svg>"#;
const ICON_ACCOUNTS: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="3.5"/><path d="M4.5 20c1.5-4 5-5.5 7.5-5.5s6 1.5 7.5 5.5"/></svg>"#;
const ICON_DOMAINS: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 4 6 4 9s-1.5 6.3-4 9c-2.5-2.7-4-6-4-9s1.5-6.3 4-9z"/></svg>"#;
const ICON_ADMINS: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg>"#;
const ICON_CERTS: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>"#;
const ICON_AUDIT: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 3h9l5 5v13H6z"/><path d="M14 3v5h5M9 12h6M9 16h6"/></svg>"#;
const ICON_PRICING: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12.5 3.5H20v7.5L11 20 3.5 12.5z"/><circle cx="16" cy="8" r="1.5" fill="currentColor" stroke="none"/></svg>"#;

/// Shared page chrome for every `/admin-ui/*` HTML page -- deliberately its own
/// shell, not [`page`] (Portal's own nav points at `/portal/*`, a different surface
/// with different login and owner-scoped data; reusing it here would put customer
/// navigation on an admin page and vice versa). Same brand tokens/animations as
/// [`page`] (docs/design/tokens.md) so the console reads as part of one product.
fn admin_page(title: &str, session: &crate::admin_identity::AdminSession, body: &str) -> String {
    let role_badge = if session.is_super_admin {
        r#" <span class="badge super">super-admin</span>"#
    } else {
        ""
    };
    // ADR-0025 layout pass (operator feedback 2026-08-26: "furchtbar strukturiert" --
    // the seven nav links + role badge + signed-in-as + sign-out crammed into one row
    // was the concrete complaint). A left nav rail replaces that row; colors/type are
    // UNCHANGED from docs/design/tokens.md -- this is a structure-only rework, not a
    // re-theme (two earlier full re-themes were already rejected as "still generic",
    // see that file's own history; reinventing brand tokens here would repeat that).
    let rail_link = |href: &str, label: &str, icon: &str| -> String {
        let on = if href == title_to_href(title) { " on" } else { "" };
        format!(r#"<a class="rail-link{on}" href="{href}">{icon}<span>{label}</span></a>"#, on = on, href = href, icon = icon, label = label)
    };
    fn title_to_href(title: &str) -> &'static str {
        match title {
            "dashboard" => "/admin-ui/",
            "traffic" => "/admin-ui/traffic",
            "agents" => "/admin-ui/agents",
            "accounts" => "/admin-ui/accounts",
            "domains" => "/admin-ui/domains",
            "admins" => "/admin-ui/admins",
            "certs" => "/admin-ui/certs",
            "audit" => "/admin-ui/audit",
            "pricing" => "/admin-ui/pricing-preview",
            _ => "",
        }
    }
    let nav_links = [
        rail_link("/admin-ui/", "Dashboard", ICON_DASHBOARD),
        rail_link("/admin-ui/traffic", "Traffic", ICON_TRAFFIC),
        rail_link("/admin-ui/agents", "Agenten", ICON_AGENTS),
        rail_link("/admin-ui/accounts", "Accounts", ICON_ACCOUNTS),
        rail_link("/admin-ui/domains", "Domains", ICON_DOMAINS),
        rail_link("/admin-ui/admins", "Admins", ICON_ADMINS),
        rail_link("/admin-ui/certs", "Certs", ICON_CERTS),
        rail_link("/admin-ui/audit", "Audit log", ICON_AUDIT),
        rail_link("/admin-ui/pricing-preview", "Pricing preview", ICON_PRICING),
    ]
    .concat();
    let initials: String = session
        .email
        .split(['@', '.'])
        .next()
        .unwrap_or("")
        .chars()
        .take(2)
        .collect::<String>()
        .to_uppercase();
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CADS-Tunnel Admin — {title}</title>
<style>
 :root{{--bg:#0e1116;--panel:#161b22;--border:#30363d;--border2:#21262d;--text:#e6edf3;--muted:#9aa4b0;
       --accent:#d98a4f;--accent-hover:#e39a63;--accent-ink:#20130a;
       --accent2:#5fb8ab;--accent2-hover:#7cc9bd;--rail-w:225px;
       --serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}}
 *{{box-sizing:border-box}}
 body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      font-size:16px;line-height:1.55}}
 @keyframes cardIn{{from{{opacity:0;transform:translateY(6px)}}to{{opacity:1;transform:translateY(0)}}}}
 @keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.35}}}}
 h1,h2,h3{{font-family:var(--serif);font-weight:600;letter-spacing:-.01em}}
 h1{{font-size:1.6rem;margin:.1rem 0 1.1rem}} h2{{font-size:1.05rem;color:var(--muted);margin:1.6rem 0 .6rem}}
 /* ---- App shell: nav rail + main content, replaces the old single centered card ---- */
 .shell{{display:flex;min-height:100vh}}
 .rail{{width:var(--rail-w);flex:0 0 auto;background:var(--panel);border-right:1px solid var(--border);
      display:flex;flex-direction:column;padding:1.25rem .9rem;position:sticky;top:0;height:100vh}}
 .brand{{display:flex;align-items:center;gap:.55rem;padding:.3rem .4rem 1.3rem;border-bottom:1px solid var(--border2);margin-bottom:1rem}}
 .brand .mark{{width:24px;height:24px;border-radius:6px;background:linear-gradient(135deg,var(--accent),var(--accent2));position:relative;flex:0 0 auto}}
 .brand .mark::after{{content:"";position:absolute;inset:6px;border-radius:3px;background:var(--bg)}}
 .brand .name{{font-family:var(--serif);font-weight:600;font-size:.98rem;letter-spacing:-.01em;line-height:1.25}}
 .brand .sub{{display:block;font-size:.64rem;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}}
 .rail-link{{display:flex;align-items:center;gap:.65rem;padding:.55rem .6rem;border-radius:8px;text-decoration:none;
      color:var(--muted);font-size:.9rem;font-weight:500;transition:background .15s ease,color .15s ease}}
 .rail-link:hover{{background:var(--border2);color:var(--text)}}
 .rail-link.on{{background:#1c2530;color:var(--accent2);font-weight:600}}
 .rail-link svg{{width:17px;height:17px;flex:0 0 auto;color:var(--muted)}}
 .rail-link.on svg,.rail-link:hover svg{{color:currentColor}}
 .rail-foot{{margin-top:auto;padding-top:1rem;border-top:1px solid var(--border2)}}
 .who{{display:flex;align-items:center;gap:.55rem;padding:.4rem}}
 .who .av{{width:26px;height:26px;border-radius:50%;background:var(--border2);display:flex;align-items:center;justify-content:center;
      font-size:.68rem;font-weight:700;color:var(--accent2);flex:0 0 auto}}
 .who .meta{{min-width:0}}
 .who .email{{font-size:.8rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:150px}}
 .signout{{display:block;margin-top:.4rem;font-size:.8rem;color:var(--muted);text-decoration:none;padding:.4rem}}
 .signout:hover{{color:var(--text)}}
 .main{{flex:1 1 auto;min-width:0;padding:2.1rem 2.6rem 3rem;max-width:1180px}}
 /* ---- KPI stat grid: replaces the old plain .kv row of numbers ---- */
 .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.85rem;margin-bottom:1rem}}
 .kpi{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:1rem 1.1rem;animation:cardIn .32s ease-out backwards}}
 .kpi:nth-child(1){{animation-delay:0ms}} .kpi:nth-child(2){{animation-delay:40ms}} .kpi:nth-child(3){{animation-delay:80ms}}
 .kpi:nth-child(4){{animation-delay:120ms}} .kpi:nth-child(n+5){{animation-delay:160ms}}
 .kpi .label{{font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);display:flex;align-items:center;gap:.4rem}}
 .kpi .value{{font-family:var(--serif);font-size:1.5rem;margin-top:.3rem;font-variant-numeric:tabular-nums;display:flex;align-items:baseline;gap:.4rem;flex-wrap:wrap}}
 .kpi .value .unit{{font-family:var(--sans,inherit);font-size:.72rem;color:var(--muted);font-weight:500}}
 /* ---- Section cards: replaces the old bare <ul class="steps"> of links ---- */
 .cards{{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:.85rem}}
 .seccard{{display:block;text-decoration:none;color:var(--text);background:var(--panel);border:1px solid var(--border);
      border-radius:12px;padding:1rem 1.1rem;transition:border-color .15s ease,transform .12s ease,background .15s ease;
      animation:cardIn .3s ease-out backwards}}
 .seccard:nth-child(1){{animation-delay:0ms}} .seccard:nth-child(2){{animation-delay:40ms}} .seccard:nth-child(3){{animation-delay:80ms}}
 .seccard:nth-child(4){{animation-delay:120ms}} .seccard:nth-child(5){{animation-delay:160ms}} .seccard:nth-child(6){{animation-delay:200ms}}
 .seccard:hover{{border-color:var(--accent2);transform:translateY(-2px);background:#1a212b}}
 .seccard .icon{{width:32px;height:32px;border-radius:8px;background:#1c2530;display:flex;align-items:center;justify-content:center;margin-bottom:.65rem}}
 .seccard .icon svg{{width:17px;height:17px;color:var(--accent2)}}
 .seccard h3{{font-size:.95rem;margin-bottom:.25rem}}
 .seccard p{{margin:0;color:var(--muted);font-size:.82rem;line-height:1.5}}
 nav .spacer{{flex:1 1 auto}}
 .badge{{display:inline-block;padding:.1rem .5rem;border-radius:999px;font-size:.72rem;font-weight:700;vertical-align:middle}}
 .badge.super{{background:#2d1a00;color:#f0c674;border:1px solid #7d4e00}}
 .badge.blocked{{background:#3d1418;color:#ff9a9a;border:1px solid #6e2530}}
 .badge.ok{{background:#0d2818;color:#3fb950;border:1px solid #1f5c33}}
 .badge.warn{{background:#3d2e00;color:#f0c674;border:1px solid #7d4e00}}
 .badge.platform{{background:#12242b;color:var(--accent2);border:1px solid #1e4a52}}
 a.btn,button{{background:var(--accent);color:var(--accent-ink);border:0;border-radius:8px;padding:.5rem 1rem;
      font:inherit;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block;
      transition:background .15s ease,transform .08s ease}}
 a.btn:hover,button:hover{{background:var(--accent-hover)}} a.btn:active,button:active{{transform:scale(.96)}}
 a.btn.sec,button.sec{{background:#21262d;border:1px solid var(--border);color:var(--text);font-weight:500}}
 a.btn.sec:hover,button.sec:hover{{background:#30363d}}
 a.btn.danger,button.danger{{background:#3d1418;border:1px solid #6e2530;color:#ff9a9a}}
 a.btn.danger:hover,button.danger:hover{{background:#5a1c22}}
 button:disabled{{opacity:.4;cursor:not-allowed}}
 /* ---- Tables: more breathing room, sticky header, right-aligned tabular numbers ---- */
 .tablewrap{{overflow-x:auto;border:1px solid var(--border);border-radius:12px;background:var(--panel);margin:.4rem 0 1.4rem}}
 table.data{{width:100%;border-collapse:collapse;font-size:.89rem;min-width:480px}}
 table.data th,table.data td{{padding:.65rem .85rem;text-align:left;vertical-align:middle}}
 table.data thead th{{position:sticky;top:0;background:var(--panel);color:var(--muted);font-weight:600;font-size:.72rem;
      text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--border)}}
 table.data tbody tr{{border-bottom:1px solid var(--border2);transition:background .12s ease}}
 table.data tbody tr:last-child{{border-bottom:0}}
 table.data tbody tr:hover td{{background:#1a212b}}
 table.data code{{font-size:.86rem}}
 table.data td.num,table.data th.num{{font-variant-numeric:tabular-nums;text-align:right}}
 table.data th.sortable{{cursor:pointer;user-select:none;white-space:nowrap}}
 table.data th.sortable:hover{{color:var(--text)}}
 table.data th.sortable .sort-arrow{{display:inline-block;width:.9em;opacity:.55}}
 table.data th.sort-asc .sort-arrow::after{{content:"\25b2"}}
 table.data th.sort-desc .sort-arrow::after{{content:"\25bc"}}
 .status-dot{{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:.4rem;vertical-align:middle}}
 .status-dot.live{{background:var(--accent2);animation:pulse 1.6s ease-in-out infinite}}
 .status-dot.off{{background:var(--muted)}}
 .tier-rot{{color:#f85149}} .tier-gelb{{color:#f0c674}} .tier-gruen{{color:#3fb950}} .tier-muted{{color:var(--muted)}}
 input,select{{background:#0d1117;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:.5rem;font:inherit}}
 input:focus,select:focus{{outline:none;border-color:var(--accent2)}}
 code{{background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:.15rem .4rem}}
 form.inline{{display:inline;margin:0}}
 label{{display:block;margin:.7rem 0;font-size:.92rem}}
 .help{{color:var(--muted);font-size:.86rem;line-height:1.5}}
 p.help{{margin:.2rem 0 1rem;max-width:70ch}}
 .msg{{font-size:.88rem;margin:.3rem 0;min-height:1.2em}}
 .msg.err{{color:#ff9a9a}} .msg.ok{{color:#3fb950}}
 .section{{margin-bottom:2rem}}
 .kv{{display:flex;flex-wrap:wrap;gap:1.5rem;margin:.6rem 0 1rem}}
 .kv .stat{{min-width:120px}} .kv .stat .n{{font-family:var(--serif);font-size:1.5rem;display:block}}
 .kv .stat .l{{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.03em}}
 @media (prefers-reduced-motion: reduce){{ *{{animation:none!important;transition:none!important}} }}
 @media (max-width:880px){{
  .shell{{flex-direction:column}}
  .rail{{width:100%;height:auto;position:relative;flex-direction:row;align-items:center;padding:.7rem .9rem;overflow-x:auto;gap:.2rem}}
  .brand{{border:0;padding:0 .8rem 0 0;margin:0}}
  .rail-link span{{display:none}}
  .rail-foot{{display:none}}
  .main{{padding:1.4rem 1.1rem 3rem}}
 }}
</style></head><body>
<div class="shell">
<nav class="rail">
 <div class="brand"><div class="mark"></div><div><span class="name">CADS-Tunnel</span><span class="sub">Admin console</span></div></div>
 <div class="railnav">{nav_links}</div>
 <div class="rail-foot">
  <div class="who" title="Signed in as {email}"><div class="av">{initials}</div><div class="meta"><div class="email">{email}</div>{role_badge}</div></div>
  <a class="signout" href="/admin-ui/logout">Sign out</a>
 </div>
</nav>
<div class="main">
{body}
</div>
</div>
<script>
 // Render every [data-ts] element's unix-seconds content as a local date/time --
 // avoids a chrono/humantime dependency for what is purely a display concern.
 document.querySelectorAll('[data-ts]').forEach(function(el){{
  var secs = parseInt(el.getAttribute('data-ts'), 10);
  if(!isNaN(secs) && secs > 0){{ el.textContent = new Date(secs*1000).toLocaleString(); }}
 }});
 // Every admin action is a JSON API call (Json<...> extractors, not Form<...>) --
 // this is the one shared fetch wrapper every page's own inline script below uses.
 function adminApi(method, url, body){{
  var opts = {{method: method}};
  if(body !== undefined){{ opts.headers = {{'Content-Type':'application/json'}}; opts.body = JSON.stringify(body); }}
  return fetch(url, opts).then(function(r){{
   if(r.ok) return r;
   return r.text().then(function(t){{ throw new Error(t || ('HTTP '+r.status)); }});
  }});
 }}
 document.addEventListener('submit', function(ev){{
  var form = ev.target;
  if(form.classList && form.classList.contains('confirm-danger')){{
   var msg = form.getAttribute('data-confirm') || 'Are you sure?';
   if(!window.confirm(msg)){{ ev.preventDefault(); }}
  }}
 }});
 // Click-to-sort for every table.data on the page (and any table a page's own
 // script builds later via innerHTML, e.g. traffic.html's two fetch()-populated
 // tables -- those call window.ctSortableInit(el) themselves right after setting
 // innerHTML). A column is skipped when its header has no text, or when any of
 // its body cells hold an interactive control (button/form/input) rather than
 // plain data -- sorting an "Actions" column by button label isn't useful and
 // risks confusing a click-to-sort with a click-to-act.
 function ctSortableInit(root){{
  var tables = root
   ? (root.matches && root.matches('table.data') ? [root] : Array.prototype.slice.call(root.querySelectorAll('table.data')))
   : Array.prototype.slice.call(document.querySelectorAll('table.data'));
  tables.forEach(function(table){{
   if(table.getAttribute('data-sortable-init')) return;
   table.setAttribute('data-sortable-init', '1');
   var headRow = table.tHead && table.tHead.rows[0];
   var tbody = table.tBodies[0];
   if(!headRow || !tbody) return;
   var bodyRows = Array.prototype.slice.call(tbody.rows);
   if(bodyRows.length < 2) return; // nothing meaningful to sort (0 or 1 rows, incl. a "none yet" placeholder)
   Array.prototype.forEach.call(headRow.cells, function(th, colIndex){{
    var text = (th.textContent || '').trim();
    var hasControl = bodyRows.some(function(r){{ var c = r.cells[colIndex]; return c && c.querySelector('button,form,input,a.btn'); }});
    if(!text || hasControl) return;
    th.classList.add('sortable');
    th.innerHTML = th.innerHTML + ' <span class="sort-arrow"></span>';
    th.addEventListener('click', function(){{ ctSortTable(table, colIndex, th, headRow); }});
   }});
  }});
 }}
 function ctSortTable(table, colIndex, th, headRow){{
  var tbody = table.tBodies[0];
  if(!tbody) return;
  var asc = !th.classList.contains('sort-asc');
  Array.prototype.forEach.call(headRow.cells, function(c){{ c.classList.remove('sort-asc', 'sort-desc'); }});
  th.classList.add(asc ? 'sort-asc' : 'sort-desc');
  var rows = Array.prototype.slice.call(tbody.rows);
  rows.sort(function(a, b){{
   var ca = a.cells[colIndex], cb = b.cells[colIndex];
   var av = ((ca && (ca.getAttribute('data-sort') || ca.textContent)) || '').trim();
   var bv = ((cb && (cb.getAttribute('data-sort') || cb.textContent)) || '').trim();
   var an = parseFloat(av.replace(/[,\s]/g, '')), bn = parseFloat(bv.replace(/[,\s]/g, ''));
   var bothNumeric = /^-?[\d.,]+$/.test(av) && /^-?[\d.,]+$/.test(bv) && !isNaN(an) && !isNaN(bn);
   var cmp = bothNumeric ? (an - bn) : av.toLowerCase().localeCompare(bv.toLowerCase());
   return asc ? cmp : -cmp;
  }});
  rows.forEach(function(r){{ tbody.appendChild(r); }});
 }}
 window.ctSortableInit = ctSortableInit;
 ctSortableInit();
</script>
</body></html>"#,
        title = escape(title),
        email = escape(&session.email),
        role_badge = role_badge,
        body = body,
    )
}

/// `GET /admin-ui/logout`: clears the admin session cookie (same name/HMAC key as
/// Portal's `ct_portal_session` -- [`crate::admin_identity::admin_session_from_headers`]
/// reads it via [`crate::portal::session_claims_for`]) and returns to the public
/// portal shell. Deliberately local (not `PortalOidc::end_session_redirect`, unlike
/// `portal::portal_logout`): this route has no `PortalOidc` config in scope, and
/// clearing this host's own cookie is the only thing an admin-console sign-out needs
/// to do (see [`admin_ui_page_authed`]'s doc for why the underlying session's origin
/// is still an open question this pass doesn't resolve).
async fn admin_ui_logout() -> Response {
    let mut resp = Redirect::to("/portal").into_response();
    for cookie in crate::portal::cleared_session_cookies(crate::portal::configured_cookie_domain().as_deref()) {
        if let Ok(v) = axum::http::HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
    resp
}

// ===== end ADR-0025 integration pass shared page chrome =====

/// Build the `/admin-ui/*` router (ADR-0025): account credit/block/unblock/delete,
/// an admin-identity-gated mirror of the legacy max-tunnels unlock, and
/// admin-management (list/add/remove).
pub fn admin_ui_router(
    session_key: &[u8],
    admin: Arc<crate::admin_identity::AdminIdentity>,
    audit: Arc<crate::audit_log::SqliteAuditLog>,
    ledger: Arc<SqliteLedger>,
    tunnels: Arc<SqliteTunnelStore>,
    channels: Arc<crate::storage::SqliteChannelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
    networks: Arc<crate::storage::SqliteNetworkStore>,
    pipelines: Arc<crate::storage::SqlitePipelineRegistry>,
    installations: Arc<crate::installations::SqliteInstallationStore>,
    managed_domains: Arc<crate::storage::SqliteManagedDomains>,
    domain_admin: DomainAdminConfig,
    observability: ObservabilityConfig,
) -> Router {
    Router::new()
        .route("/admin-ui/accounts/:subject/credit", post(admin_ui_credit_account))
        .route("/admin-ui/accounts/:subject/block", post(admin_ui_block_account))
        .route("/admin-ui/accounts/:subject/unblock", post(admin_ui_unblock_account))
        .route("/admin-ui/accounts/:subject/delete", post(admin_ui_delete_account))
        .route("/admin-ui/accounts/reconcile", post(admin_ui_reconcile_accounts))
        .route("/admin-ui/accounts/:subject/max-tunnels", post(admin_ui_set_max_tunnels))
        .route("/admin-ui/accounts/:subject/max-channels", post(admin_ui_set_max_channels))
        .route("/admin-ui/accounts/:subject/clear-device-fingerprint", post(admin_ui_clear_device_fingerprint))
        .route("/admin-ui/accounts/:subject/plan", post(admin_ui_set_plan))
        .route("/admin-ui/admins", get(admin_ui_list_admins).post(admin_ui_add_admin))
        .route("/admin-ui/admins/:email", delete(admin_ui_remove_admin))
        // ADR-0025 Decision 4/6: hostname disable/enable + multi-domain onboarding
        // + cert-expiry dashboard. See each handler's own doc for its exact contract.
        .route("/admin-ui/hostnames/:host/disable", post(admin_ui_disable_hostname))
        .route("/admin-ui/hostnames/:host/enable", post(admin_ui_enable_hostname))
        .route("/admin-ui/hostnames/disabled", get(admin_ui_list_disabled_hostnames))
        .route("/admin-ui/domains", get(admin_ui_list_domains).post(admin_ui_register_domain))
        .route("/admin-ui/domains/:zone/hostnames", post(admin_ui_add_domain_hostname))
        .route("/admin-ui/certs", get(admin_ui_certs))
        // ADR-0025 Decision 6: read-only traffic/topology/health observability --
        // no mutation, no audit_log call (see each handler's own doc).
        .route("/admin-ui/traffic", get(admin_ui_traffic))
        .route("/admin-ui/tunnels", get(admin_ui_tunnels))
        .route("/admin-ui/agents", get(admin_ui_agents))
        .route("/admin-ui/health", get(admin_ui_health))
        .route("/admin-ui/system", get(admin_ui_system))
        // ADR-0025 integration pass: server-rendered HTML pages. `/admin-ui/traffic`,
        // `/admin-ui/admins`, `/admin-ui/domains`, `/admin-ui/certs` are ALREADY
        // routed above as JSON -- their handlers branch on `wants_html` internally
        // rather than being registered a second time here (axum has exactly one
        // handler per method+path). `/admin-ui/accounts` and `/admin-ui/audit` are
        // brand new paths (no prior JSON contract to preserve), so they're plain
        // HTML-only handlers.
        .route("/admin-ui/", get(admin_ui_dashboard))
        .route("/admin-ui/accounts", get(admin_ui_accounts_page))
        .route("/admin-ui/pricing-preview", get(admin_ui_pricing_preview))
        .route("/admin-ui/audit", get(admin_ui_audit_page))
        .route("/admin-ui/logout", get(admin_ui_logout))
        .with_state(AdminUiState {
            session_key: Arc::from(session_key.to_vec()),
            admin,
            audit,
            ledger,
            tunnels,
            channels,
            topologies,
            networks,
            pipelines,
            installations,
            managed_domains,
            domain_admin,
            observability,
        })
}

#[derive(Deserialize)]
struct CreditReq {
    amount: u64,
}

#[derive(Serialize)]
struct CreditResp {
    balance: u64,
}

/// `POST /admin-ui/accounts/:subject/credit {amount}` (admin-identity-gated):
/// grant `amount` credits to `subject`'s account. Wraps `SqliteLedger::credit`
/// directly -- the same durable ledger the payment webhook credits -- no
/// payment-intent step; this IS the admin top-up.
async fn admin_ui_credit_account(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    Json(req): Json<CreditReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_credit_account/account_for_subject", e).into_response(),
    };
    let balance = match st.ledger.credit(&account, req.amount) {
        Ok(b) => b,
        Err(e) => return internal_error("admin_ui_credit_account/credit", e).into_response(),
    };
    let _ = st.audit.record(
        &session.email,
        "credit_grant",
        Some(&subject),
        Some(&format!("+{} credits (new balance {balance})", req.amount)),
    );
    Json(CreditResp { balance }).into_response()
}

/// `POST /admin-ui/accounts/:subject/block` (admin-identity-gated): the admin
/// console's block action. `SqliteLedger::debit`/`debit_and_record_issuance` (the
/// credit-gated token-issuance admission path) and `create_tunnel` above (the
/// self-service tunnel-creation admission path) both check this flag -- see
/// their doc comments; a block flag nobody checks is worthless.
async fn admin_ui_block_account(State(st): State<AdminUiState>, headers: HeaderMap, Path(subject): Path<String>) -> Response {
    admin_ui_set_blocked(st, headers, subject, true, "account_block").await
}

/// `POST /admin-ui/accounts/:subject/unblock` (admin-identity-gated): the inverse
/// of [`admin_ui_block_account`].
async fn admin_ui_unblock_account(State(st): State<AdminUiState>, headers: HeaderMap, Path(subject): Path<String>) -> Response {
    admin_ui_set_blocked(st, headers, subject, false, "account_unblock").await
}

async fn admin_ui_set_blocked(
    st: AdminUiState,
    headers: HeaderMap,
    subject: String,
    blocked: bool,
    action: &str,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_set_blocked/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.set_blocked(&account, blocked) {
        return internal_error("admin_ui_set_blocked/set_blocked", e).into_response();
    }
    let _ = st.audit.record(&session.email, action, Some(&subject), None);
    StatusCode::OK.into_response()
}

/// `POST /admin-ui/accounts/:subject/clear-device-fingerprint` (admin-identity-gated):
/// the manual-reset half of the `ct-agent signup` device-cap anti-abuse mechanism
/// (`SqliteLedger::account_for_subject_with_device_cap`). Not self-service by design --
/// scimbe reads a reset request (support email) and decides, then clears this one
/// account's fingerprint here, freeing a slot under that hash's cap without touching
/// any sibling account that shares it.
async fn admin_ui_clear_device_fingerprint(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_clear_device_fingerprint/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.clear_device_fingerprint(&account) {
        return internal_error("admin_ui_clear_device_fingerprint/clear", e).into_response();
    }
    let _ = st
        .audit
        .record(&session.email, "device_fingerprint_cleared", Some(&subject), None);
    StatusCode::OK.into_response()
}

#[derive(Deserialize)]
struct SetPlanReq {
    /// `""` (empty) clears the plan back to Free; any other value is stored
    /// verbatim (`crate::ai_usage::PREMIUM_AI_PLANS` checks against
    /// "medium"/"pro"/"business" specifically, case-sensitive).
    plan: String,
}

/// `POST /admin-ui/accounts/:subject/plan {plan}` (admin-identity-gated): the
/// operator lever for which paid plan an account is on -- until real
/// self-service billing exists, this is how scimbe marks an account as
/// Starter/Medium/Pro/Business (unlocking e.g. Premium AI at Medium+, per
/// `ai_usage::PREMIUM_AI_PLANS`). Once a payment-provider webhook exists, it
/// can write this same column instead, with zero schema change.
async fn admin_ui_set_plan(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    Json(req): Json<SetPlanReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_set_plan/account_for_subject", e).into_response(),
    };
    let plan = req.plan.trim();
    let plan = if plan.is_empty() { None } else { Some(plan) };
    if let Err(e) = st.ledger.set_plan(&account, plan) {
        return internal_error("admin_ui_set_plan/set", e).into_response();
    }
    let _ = st.audit.record(&session.email, "plan_set", Some(&subject), Some(plan.unwrap_or("free")));
    StatusCode::OK.into_response()
}

/// `POST /admin-ui/accounts/:subject/delete` (admin-identity-gated): the
/// admin-target-any-account variant of [`delete_account`] -- same resource
/// cascade (owned tunnels revoked; channels/topologies/networks/pipelines
/// deleted), PLUS the ledger account row itself removed
/// (`SqliteLedger::delete_account_for_subject`). Self-service `delete_account`
/// deliberately leaves that row (Keycloak still owns the caller's own identity,
/// and a returning login would just re-create it); an admin deleting someone
/// else's account has no such expectation, so this actually removes it.
///
/// Does **not** strip `subject`'s e-mail from other accounts' channel/topology
/// share lists the way [`delete_account`] strips the CALLER's own verified
/// e-mail — unlike that self-service path, an admin acting on a bare `subject`
/// string has no verified e-mail for that account in hand here (accounts are
/// pseudonymous by design, ADR-0012); scrubbing a specific e-mail from other
/// accounts' share lists once it's known is still available via the existing
/// self-service primitives (`remove_allowlist_entries_for_email`/
/// `remove_shares_by_email`).
async fn admin_ui_delete_account(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(e) = cascade_delete_account(&st, &subject).await {
        return internal_error("admin_ui_delete_account/installations", e).into_response();
    }
    let _ = st.audit.record(&session.email, "account_delete", Some(&subject), None);
    StatusCode::OK.into_response()
}

/// The actual "remove everything `subject` owns, then the ledger row itself" cascade --
/// factored out of [`admin_ui_delete_account`] so [`admin_ui_reconcile_accounts`] (#166,
/// bulk-deleting accounts whose Keycloak identity is confirmed gone) can reuse the exact
/// same, already-tested revoke/delete-order instead of a second hand-rolled copy.
///
/// WP6 (GDPR): the installations purge runs FIRST and is not best-effort. If it fails, nothing
/// else is touched, the ledger row stays (it is the only link from `subject` to the
/// installations), and the caller must report the failure, not success. Retrying is safe.
async fn cascade_delete_account(st: &AdminUiState, subject: &str) -> Result<(), String> {
    crate::installations::purge_subject(&st.installations, &st.ledger, subject)
        .map_err(|e| format!("deleting installations of {subject} failed: {e}"))?;
    st.channels
        .purge_signed_topologies_of(subject)
        .map_err(|e| format!("deleting signed topologies of {subject} failed: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Same best-effort, independently-logged cascade shape as `delete_account`
    // (2026-08-24 gap fix: log every step's failure, never `let _ =` it away).
    if let Ok(owned) = st.tunnels.list_for_subject(subject) {
        for t in owned {
            match st.tunnels.revoke(subject, &t.id, now) {
                Ok(Some(token)) => {
                    let edge_admin = st.domain_admin.edge_admin.as_ref();
                    teardown_revoked_tunnel(edge_admin, st.observability.edge_mesh.as_ref(), &st.tunnels, subject, &token, &t.id).await
                }
                Ok(None) => {}
                Err(e) => eprintln!("ct-cp: admin account deletion for {subject}: revoking tunnel {} failed: {e}", t.id),
            }
        }
    }
    if let Ok(owned) = st.channels.channels_owned_by(subject) {
        for c in owned {
            if let Err(e) = st.channels.delete_channel(subject, &c) {
                eprintln!("ct-cp: admin account deletion for {subject}: deleting channel {} failed: {e}", hex(&c.0));
            }
        }
    }
    if let Err(e) = st.topologies.delete_all_owned_by(subject) {
        eprintln!("ct-cp: admin account deletion for {subject}: deleting owned topologies failed: {e}");
    }
    if let Ok(owned) = st.networks.list(subject) {
        for id in owned {
            if let Err(e) = st.networks.delete(subject, &id) {
                eprintln!("ct-cp: admin account deletion for {subject}: deleting network {id} failed: {e}");
            }
        }
    }
    if let Ok(all) = st.pipelines.list() {
        for (id, owner) in all {
            if owner == subject {
                if let Err(e) = st.pipelines.unpublish(subject, &id) {
                    eprintln!("ct-cp: admin account deletion for {subject}: unpublishing pipeline {id} failed: {e}");
                }
            }
        }
    }
    if let Err(e) = st.ledger.delete_account_for_subject(subject) {
        eprintln!("ct-cp: admin account deletion for {subject}: removing ledger row failed: {e}");
    }
    Ok(())
}

/// `POST /admin-ui/accounts/reconcile` (#166): bulk-delete every ledger account whose
/// Keycloak identity is CONFIRMED gone (a real `404`, not merely "no email attribute" --
/// see [`crate::keycloak_admin::user_exists`]'s own doc comment for why that distinction
/// matters), restricted to zero-balance accounts as an extra safety margin (a paying
/// account should never vanish via an automated sweep, orphaned or not -- flag it for
/// manual review instead by simply not touching it here).
///
/// Fails closed on anything uncertain: no `keycloak_admin` config configured refuses the
/// whole sweep outright (`412`, this deployment can't safely tell "gone" from "transient
/// lookup failure"); a single subject's lookup erroring (timeout, non-2xx, etc.) just
/// skips that one subject rather than treating the error as "confirmed gone" -- an
/// outage must never look like grounds to delete real accounts.
#[derive(Serialize)]
struct ReconcileAccountsResp {
    checked: usize,
    deleted: Vec<String>,
    skipped_errors: usize,
}

async fn admin_ui_reconcile_accounts(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(cfg) = st.observability.keycloak_admin.clone() else {
        return (
            StatusCode::PRECONDITION_FAILED,
            "keycloak_admin not configured -- cannot safely confirm any subject is gone, refusing the sweep",
        )
            .into_response();
    };
    let rows = match st.ledger.list_accounts() {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_reconcile_accounts/list_accounts", e).into_response(),
    };
    let candidates: Vec<String> = rows.into_iter().filter(|r| r.balance == 0).map(|r| r.subject).collect();
    let checked = candidates.len();
    let client = keycloak_admin_http_client();
    let verdicts = futures::future::join_all(candidates.into_iter().map(|subject| {
        let client = client.clone();
        let cfg = cfg.clone();
        async move {
            let exists = crate::keycloak_admin::user_exists(&client, &cfg, &subject).await;
            (subject, exists)
        }
    }))
    .await;
    let mut deleted = Vec::new();
    let mut skipped_errors = 0usize;
    for (subject, exists) in verdicts {
        match exists {
            Ok(false) => {
                match cascade_delete_account(&st, &subject).await {
                    Ok(()) => {
                        let _ = st.audit.record(&session.email, "account_reconcile_delete", Some(&subject), None);
                        deleted.push(subject);
                    }
                    Err(e) => {
                        eprintln!("ct-cp: admin_ui_reconcile_accounts: {e}; account kept");
                        skipped_errors += 1;
                    }
                }
            }
            Ok(true) => {}
            Err(e) => {
                eprintln!("ct-cp: admin_ui_reconcile_accounts: existence check for {subject} failed, skipping: {e}");
                skipped_errors += 1;
            }
        }
    }
    Json(ReconcileAccountsResp { checked, deleted, skipped_errors }).into_response()
}

/// `POST /admin-ui/accounts/:subject/max-tunnels {max}` (admin-identity-gated):
/// the admin-identity-gated mirror of [`admin_set_max_tunnels`] -- same effect
/// (raises/lowers `subject`'s tunnel-count limit), reachable by a verified admin
/// session instead of the shared `x-ct-admin-token`. The legacy
/// `/admin/accounts/:subject/max-tunnels` route stays mounted unchanged for
/// edge-to-edge/internal callers that only hold the shared token -- ADR-0025's
/// task framing keeps that mechanism for those callers rather than replacing it.
async fn admin_ui_set_max_tunnels(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    Json(req): Json<SetMaxTunnelsReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_set_max_tunnels/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.set_max_tunnels(&account, req.max) {
        return internal_error("admin_ui_set_max_tunnels/set", e).into_response();
    }
    let _ = st
        .audit
        .record(&session.email, "max_tunnels_set", Some(&subject), Some(&format!("max={}", req.max)));
    StatusCode::OK.into_response()
}

/// `POST /admin-ui/accounts/:subject/max-channels {max}` (admin-identity-gated):
/// the admin-identity-gated mirror of [`admin_set_max_channels`], same shape as
/// [`admin_ui_set_max_tunnels`].
async fn admin_ui_set_max_channels(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    Json(req): Json<SetMaxChannelsReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("admin_ui_set_max_channels/account_for_subject", e).into_response(),
    };
    if let Err(e) = st.ledger.set_max_channels(&account, req.max) {
        return internal_error("admin_ui_set_max_channels/set", e).into_response();
    }
    let _ = st
        .audit
        .record(&session.email, "max_channels_set", Some(&subject), Some(&format!("max={}", req.max)));
    StatusCode::OK.into_response()
}

#[derive(Serialize)]
struct AdminRowResp {
    email: String,
    added_by: Option<String>,
    added_at: i64,
}

/// `GET /admin-ui/admins` (admin-identity-gated): list current admins for the
/// admin-console UI to render. Any verified admin may view this (not
/// super-admin-only) -- knowing who else has admin access is not itself a
/// privileged mutation.
async fn admin_ui_list_admins(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if wants_html(&headers) {
        let session = match admin_ui_page_authed(&st, &headers) {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        return match st.admin.list_admins() {
            Ok(rows) => Html(admin_admins_page_html(&session, &st.admin, &rows)).into_response(),
            Err(e) => internal_error("admin_ui_list_admins/html", e).into_response(),
        };
    }
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    match st.admin.list_admins() {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|r| AdminRowResp { email: r.email, added_by: r.added_by, added_at: r.added_at })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => internal_error("admin_ui_list_admins", e).into_response(),
    }
}

#[derive(Deserialize)]
struct AddAdminReq {
    email: String,
}

/// `POST /admin-ui/admins {email}` (admin-identity-gated, super-admin-only):
/// add a new admin. Requires the CALLER be the super-admin -- checked here (an
/// honest `403` before even calling `AdminIdentity::add_admin`, so a
/// non-super-admin gets a clear reason rather than a generic failure) AND again
/// inside `add_admin` itself (defense in depth, ADR-0025 Decision 2).
async fn admin_ui_add_admin(State(st): State<AdminUiState>, headers: HeaderMap, Json(req): Json<AddAdminReq>) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !session.is_super_admin {
        return (StatusCode::FORBIDDEN, "only the super-admin may add admins").into_response();
    }
    let email = req.email.trim();
    if email.is_empty() {
        return (StatusCode::BAD_REQUEST, "email is required").into_response();
    }
    match st.admin.add_admin(&session.email, email) {
        Ok(()) => {
            let _ = st.audit.record(&session.email, "admin_add", Some(email), None);
            StatusCode::OK.into_response()
        }
        Err(e) => (StatusCode::FORBIDDEN, e.to_string()).into_response(),
    }
}

/// `DELETE /admin-ui/admins/:email` (admin-identity-gated, super-admin-only):
/// remove an admin. Same super-admin gate as [`admin_ui_add_admin`];
/// `AdminIdentity::remove_admin` additionally refuses the super-admin's own row
/// unconditionally, regardless of who is asking (ADR-0025 Decision 2).
async fn admin_ui_remove_admin(State(st): State<AdminUiState>, headers: HeaderMap, Path(email): Path<String>) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !session.is_super_admin {
        return (StatusCode::FORBIDDEN, "only the super-admin may remove admins").into_response();
    }
    match st.admin.remove_admin(&session.email, &email) {
        Ok(()) => {
            let _ = st.audit.record(&session.email, "admin_remove", Some(&email), None);
            StatusCode::OK.into_response()
        }
        Err(e) => (StatusCode::FORBIDDEN, e.to_string()).into_response(),
    }
}

/// `GET /admin-ui/admins` HTML branch (ADR-0025 integration pass): the super-admin
/// row's Remove control is omitted SERVER-SIDE, not merely disabled or left for the
/// click to 403 -- the task's own requirement ("no delete control rendered for that
/// row at all, not just a server-side check") is stronger than "the click would be
/// refused", and this is the one place that guarantee actually lives. A non-super
/// viewer gets the identical list read-only, with an explicit reason the add/remove
/// form is missing rather than a button that would just 403 on click.
fn admin_admins_page_html(
    session: &crate::admin_identity::AdminSession,
    admin: &crate::admin_identity::AdminIdentity,
    rows: &[crate::storage::AdminRow],
) -> String {
    let mut table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>E-mail</th><th>Added by</th><th>Added</th><th></th></tr></thead><tbody>"#,
    );
    for r in rows {
        let is_super = admin.is_super_admin(&r.email);
        let added_by = r.added_by.as_deref().unwrap_or("(startup seed)");
        let super_badge = if is_super { r#" <span class="badge super">super-admin</span>"# } else { "" };
        let action_cell = if is_super {
            r#"<span class="help">cannot be removed</span>"#.to_string()
        } else if session.is_super_admin {
            format!(
                r#"<form class="inline" data-email="{email}" onsubmit="return removeAdmin(event)"><button type="submit" class="danger">Remove</button></form>"#,
                email = escape(&r.email),
            )
        } else {
            String::new()
        };
        table.push_str(&format!(
            r#"<tr><td>{email}{super_badge}</td><td>{added_by}</td><td><span data-ts="{added_at}">{added_at}</span></td><td>{action_cell}</td></tr>"#,
            email = escape(&r.email),
            super_badge = super_badge,
            added_by = escape(added_by),
            added_at = r.added_at,
            action_cell = action_cell,
        ));
    }
    table.push_str("</tbody></table></div>");

    let manage_section = if session.is_super_admin {
        r#"<h2>Add an admin</h2>
<form id="addAdminForm" onsubmit="return addAdmin(event)">
 <label>E-mail (must be a Google-verified login) <input type="email" name="email" required></label>
 <button type="submit">Add admin</button>
</form>
<p class="msg" id="addMsg"></p>"#
            .to_string()
    } else {
        r#"<p class="help">Only the super-admin can add or remove other admins. You can see who
currently has access above; the add/remove form is hidden here rather than shown and refused.</p>"#
            .to_string()
    };

    let body = format!(
        r#"<h1>Admins</h1>
<p class="help">Every account that can reach this console. Access is bound to a verified Google
login (ADR-0025) -- there is no separate admin password.</p>
{table}
{manage_section}
<script>
function addAdmin(ev){{
 ev.preventDefault();
 var form = ev.target, msg = document.getElementById('addMsg');
 var email = form.email.value.trim();
 msg.className = 'msg'; msg.textContent = 'adding…';
 adminApi('POST', '/admin-ui/admins', {{email: email}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ msg.className = 'msg err'; msg.textContent = 'failed: ' + e.message; }});
 return false;
}}
function removeAdmin(ev){{
 ev.preventDefault();
 var email = ev.target.getAttribute('data-email');
 if(!window.confirm('Remove admin access for ' + email + '?')) return false;
 adminApi('DELETE', '/admin-ui/admins/' + encodeURIComponent(email))
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('failed: ' + e.message); }});
 return false;
}}
</script>"#,
        table = table,
        manage_section = manage_section,
    );
    admin_page("admins", session, &body)
}

fn admin_ui_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `POST /admin-ui/hostnames/:host/disable` (admin-identity-gated): revoke
/// authorization for `host` AND prevent it being re-authorized until an
/// explicit [`admin_ui_enable_hostname`] reverses it.
///
/// Two independent effects, matching the task's own split:
/// 1. **Prevent future re-authorization** -- [`crate::storage::SqliteTunnelStore::
///    disable_hostname`] marks the row; the enforcer is `authorize_hostname`'s
///    own `is_hostname_disabled` check (the ADR's "flag needs an enforcer"
///    discipline, same shape as the blocked-account check).
/// 2. **Revoke the currently-live authorization**, if any -- reuses the exact
///    same edge machinery [`delete_tunnel`] already uses (`POST
///    /admin/revoke/:token` via [`edge_admin_http_client`]), looking the
///    routing token up via [`crate::storage::SqliteTunnelStore::
///    routing_token_for_hostname`]. Best-effort and logged like every other
///    edge-admin call in this file: a hostname with no live tunnel on it right
///    now still gets step 1 (there's simply nothing to revoke).
async fn admin_ui_disable_hostname(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(host) = ct_common::normalize_hostname(&host) else {
        return (StatusCode::BAD_REQUEST, "invalid hostname").into_response();
    };
    if let Err(e) = st.tunnels.disable_hostname(&host, &session.email, admin_ui_now_secs()) {
        return internal_error("admin_ui_disable_hostname/disable_hostname", e).into_response();
    }

    let mut detail = "no live tunnel on this hostname to revoke".to_string();
    if let Some((edge_url, edge_token)) = &st.domain_admin.edge_admin {
        // ADR-0030: the key origin of a web application host is a name of the same tunnel, so
        // disabling either name revokes the token, which ends both.
        match st.tunnels.routing_token_for_name(&host) {
            Ok(Some(token)) => {
                // #936: token in the `x-ct-routing-token` header, not the URL.
                match crate::edge_admin_route::send_edge_admin(
                    &edge_admin_http_client(),
                    reqwest::Method::POST,
                    edge_url,
                    "/admin/revoke",
                    &token,
                    edge_token.as_str(),
                    &[],
                    true,
                )
                .await
                {
                    Ok(r) if r.status().is_success() => detail = "revoked the live tunnel on this hostname".to_string(),
                    Ok(r) => {
                        detail = format!("edge revoke returned {}", r.status());
                        eprintln!("ct-cp: admin_ui_disable_hostname: edge revoke for {host} returned {}", r.status());
                    }
                    Err(e) => {
                        let redacted = redact_routing_tokens(&e.to_string());
                        detail = format!("edge revoke failed: {redacted}");
                        eprintln!("ct-cp: admin_ui_disable_hostname: edge revoke for {host} failed: {redacted}");
                    }
                }
            }
            Ok(None) => {}
            Err(e) => eprintln!("ct-cp: admin_ui_disable_hostname: routing_token_for_hostname for {host} failed: {e}"),
        }
    }
    let _ = st.audit.record(&session.email, "hostname_disable", Some(&host), Some(&detail));
    StatusCode::OK.into_response()
}

/// `POST /admin-ui/hostnames/:host/enable` (admin-identity-gated): reverse
/// [`admin_ui_disable_hostname`]'s block. Deliberately does NOT re-push an
/// edge authorize-host call itself -- disabling revoked any live tunnel's
/// registration, so this only permits the NEXT ordinary authorize_hostname
/// call (the owner recreating the tunnel, or the admin re-provisioning it) to
/// succeed again.
async fn admin_ui_enable_hostname(State(st): State<AdminUiState>, headers: HeaderMap, Path(host): Path<String>) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(host) = ct_common::normalize_hostname(&host) else {
        return (StatusCode::BAD_REQUEST, "invalid hostname").into_response();
    };
    match st.tunnels.enable_hostname(&host) {
        Ok(was_disabled) => {
            // ADR-0030: a web application host and its key origin come back together. Lifting the
            // block alone leaves the key origin out until something authorizes it again, so both
            // names are authorized at the edge here (a plain tunnel keeps the behaviour above).
            if was_disabled {
                if let (Ok(Some((token, a, k))), Some((edge_url, edge_token))) =
                    (st.tunnels.pair_of_name(&host), &st.domain_admin.edge_admin)
                {
                    for name in [a, k] {
                        if st.tunnels.is_hostname_disabled(&name).unwrap_or(true) {
                            continue;
                        }
                        let sent = crate::edge_admin_route::send_edge_admin(
                            &edge_admin_http_client(),
                            reqwest::Method::POST,
                            edge_url,
                            &format!("/admin/authorize-host/{name}"),
                            &token,
                            edge_token.as_str(),
                            &[],
                            true,
                        )
                        .await;
                        if !matches!(&sent, Ok(r) if r.status().is_success()) {
                            eprintln!("ct-cp: admin_ui_enable_hostname: edge authorize-host for {name} did not succeed");
                        }
                    }
                }
            }
            let _ = st.audit.record(
                &session.email,
                "hostname_enable",
                Some(&host),
                Some(if was_disabled { "was disabled" } else { "was not disabled (no-op)" }),
            );
            StatusCode::OK.into_response()
        }
        Err(e) => internal_error("admin_ui_enable_hostname/enable_hostname", e).into_response(),
    }
}

#[derive(Serialize)]
struct DisabledHostnameResp {
    hostname: String,
    disabled_by: String,
    disabled_at: i64,
}

/// `GET /admin-ui/hostnames/disabled` (admin-identity-gated): every currently
/// admin-disabled hostname -- the console's own visibility into what it has
/// blocked, mirroring [`admin_ui_list_admins`]'s "any verified admin may view"
/// posture (viewing isn't itself a privileged mutation).
async fn admin_ui_list_disabled_hostnames(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    match st.tunnels.list_disabled_hostnames() {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|r| DisabledHostnameResp { hostname: r.hostname, disabled_by: r.disabled_by, disabled_at: r.disabled_at })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => internal_error("admin_ui_list_disabled_hostnames", e).into_response(),
    }
}

/// Build a [`DesecClient`] scoped to `zone` from a raw token (ADR-0025 Decision
/// 4): [`DesecClient::from_env`]/the module-wide client `portal_api_router`
/// already builds are bound to exactly ONE zone (`DESEC_DOMAIN`) at
/// construction and refuse (`guard_under_zone`) any host outside it -- onboarding
/// a genuinely NEW zone needs a differently-zoned client, built here via
/// [`DesecClient::from_lookup`] rather than `from_env` reading the process
/// environment (which still only ever names the ORIGINAL zone).
fn desec_client_for_zone(zone: &str, token: &str, api_base: Option<&str>) -> Option<DesecClient> {
    let token = token.to_string();
    let zone = zone.to_string();
    let api_base = api_base.map(str::to_string);
    DesecClient::from_lookup(move |k| match k {
        "DESEC_TOKEN" => Some(token.clone()),
        "DESEC_DOMAIN" => Some(zone.clone()),
        "DESEC_API_BASE" => api_base.clone(),
        _ => None,
    })
}

#[derive(Deserialize)]
struct RegisterDomainReq {
    zone: String,
}

#[derive(Serialize)]
struct ManagedDomainResp {
    zone: String,
    added_by: Option<String>,
    added_at: i64,
    status: String,
}

/// `POST /admin-ui/domains {zone}` (admin-identity-gated, ADR-0025 Decision 4):
/// register a new zone as managed. Does **not** attempt DNS delegation --
/// per the ADR, that's the documented one-time human step at the registrar,
/// assumed already done by the time this is called. Issues the apex + wildcard
/// A records via [`DesecClient::set_a`], pointed at [`DomainAdminConfig::
/// dns_edge_ip`], and only inserts the `managed_domains` row once BOTH
/// succeed -- a `DesecClient` call failing (e.g. the zone isn't actually under
/// deSEC's management yet) reports a clear, actionable error and leaves NO
/// half-registered row behind, rather than a zone that looks managed but has
/// no real DNS.
async fn admin_ui_register_domain(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Json(req): Json<RegisterDomainReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(zone) = ct_common::normalize_hostname(req.zone.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid zone").into_response();
    };
    match st.managed_domains.zone(&zone) {
        Ok(Some(_)) => return (StatusCode::CONFLICT, format!("{zone} is already managed")).into_response(),
        Ok(None) => {}
        Err(e) => return internal_error("admin_ui_register_domain/zone", e).into_response(),
    }
    let Some(token) = st.domain_admin.desec_token.as_deref().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "DESEC_TOKEN is not configured on this deployment -- cannot manage DNS for a new zone",
        )
            .into_response();
    };
    let Some(edge_ip) = st.domain_admin.dns_edge_ip.as_deref().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "CT_CP_DNS_EDGE_IP is not configured -- cannot point the new zone's A records anywhere",
        )
            .into_response();
    };
    let Some(client) = desec_client_for_zone(&zone, token, st.domain_admin.desec_api_base.as_deref()) else {
        return internal_error("admin_ui_register_domain/desec_client_for_zone", "failed to build a deSEC client").into_response();
    };
    if let Err(e) = client.set_a(&zone, edge_ip).await {
        return (
            StatusCode::BAD_GATEWAY,
            format!("apex A record for {zone} failed -- is the zone actually delegated to deSEC yet? ({e})"),
        )
            .into_response();
    }
    let wildcard = format!("*.{zone}");
    if let Err(e) = client.set_a(&wildcard, edge_ip).await {
        return (
            StatusCode::BAD_GATEWAY,
            format!(
                "the apex A record for {zone} WAS created, but the wildcard record for {wildcard} failed: {e} \
                 -- retrying this call is safe (both records are idempotent upserts)"
            ),
        )
            .into_response();
    }
    let now = admin_ui_now_secs();
    match st.managed_domains.add_zone(&zone, &session.email, now, "active") {
        Ok(_) => {
            let _ = st.audit.record(&session.email, "domain_register", Some(&zone), Some("apex+wildcard A records issued"));
            Json(ManagedDomainResp { zone, added_by: Some(session.email), added_at: now, status: "active".to_string() }).into_response()
        }
        Err(e) => internal_error("admin_ui_register_domain/add_zone", e).into_response(),
    }
}

/// `GET /admin-ui/domains` (admin-identity-gated): every managed domain +
/// status, newest first.
async fn admin_ui_list_domains(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if wants_html(&headers) {
        let session = match admin_ui_page_authed(&st, &headers) {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let zones = match st.managed_domains.list_zones() {
            Ok(v) => v,
            Err(e) => return internal_error("admin_ui_list_domains/html/zones", e).into_response(),
        };
        let disabled = match st.tunnels.list_disabled_hostnames() {
            Ok(v) => v,
            Err(e) => return internal_error("admin_ui_list_domains/html/disabled", e).into_response(),
        };
        let tunnels = match st.tunnels.all() {
            Ok(v) => v,
            Err(e) => return internal_error("admin_ui_list_domains/html/tunnels", e).into_response(),
        };
        return Html(admin_domains_page_html(&session, &zones, &disabled, &tunnels, st.domain_admin.platform_zone.as_deref())).into_response();
    }
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    match st.managed_domains.list_zones() {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|r| ManagedDomainResp { zone: r.zone, added_by: r.added_by, added_at: r.added_at, status: r.status })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => internal_error("admin_ui_list_domains", e).into_response(),
    }
}

#[derive(Deserialize)]
struct AddDomainHostnameReq {
    subdomain: String,
}

#[derive(Serialize)]
struct AddDomainHostnameResp {
    hostname: String,
    cert_dir: String,
}

/// `POST /admin-ui/domains/:zone/hostnames {subdomain}` (admin-identity-gated,
/// ADR-0025 Decision 4): given an already-managed zone, issue a cert for
/// `subdomain.zone` via [`crate::cert_issuer::issue_cert`] (`lib-acme.sh`'s
/// `issue_cert`, shelled out to -- see that module's doc for why). Runs the
/// blocking subprocess call on `spawn_blocking` so it doesn't stall this
/// handler's async worker for the (potentially tens-of-seconds) duration of a
/// real ACME issuance.
async fn admin_ui_add_domain_hostname(
    State(st): State<AdminUiState>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Json(req): Json<AddDomainHostnameReq>,
) -> Response {
    let session = match admin_ui_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(zone) = ct_common::normalize_hostname(&zone) else {
        return (StatusCode::BAD_REQUEST, "invalid zone").into_response();
    };
    match st.managed_domains.zone(&zone) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                format!("{zone} is not a managed domain -- register it first via POST /admin-ui/domains"),
            )
                .into_response()
        }
        Err(e) => return internal_error("admin_ui_add_domain_hostname/zone", e).into_response(),
    }
    let subdomain = req.subdomain.trim().trim_end_matches('.').to_ascii_lowercase();
    if subdomain.is_empty() || subdomain.contains('.') {
        return (
            StatusCode::BAD_REQUEST,
            "subdomain must be a single label (e.g. \"app\"), not a full hostname",
        )
            .into_response();
    }
    let Some(hostname) = ct_common::normalize_hostname(&format!("{subdomain}.{zone}")) else {
        return (StatusCode::BAD_REQUEST, "invalid hostname").into_response();
    };
    match st.tunnels.pair_refusal(&hostname) {
        Ok(None) => {}
        Ok(Some(why)) => return (StatusCode::CONFLICT, why).into_response(),
        Err(e) => return internal_error("admin_ui_add_domain_hostname/pair_refusal", e).into_response(),
    }
    let Some(cert_cfg) = st.domain_admin.managed_cert.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "cert issuance is not configured on this deployment (CT_CP_LIB_ACME_PATH unset)",
        )
            .into_response();
    };
    let cert_dir = std::path::PathBuf::from(&cert_cfg.cert_base_dir).join(&hostname);
    let issue_result = {
        let hostname = hostname.clone();
        let cert_dir = cert_dir.clone();
        tokio::task::spawn_blocking(move || crate::cert_issuer::issue_cert(&cert_cfg.acme, &hostname, &cert_dir)).await
    };
    match issue_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return (StatusCode::BAD_GATEWAY, format!("cert issuance for {hostname} failed: {e}")).into_response(),
        Err(e) => return internal_error("admin_ui_add_domain_hostname/spawn_blocking", e).into_response(),
    }
    let cert_dir_str = cert_dir.to_string_lossy().into_owned();
    if let Err(e) =
        st.managed_domains
            .record_hostname_cert(&hostname, &zone, &cert_dir_str, &session.email, admin_ui_now_secs())
    {
        return internal_error("admin_ui_add_domain_hostname/record_hostname_cert", e).into_response();
    }
    let _ = st.audit.record(&session.email, "domain_hostname_cert_issue", Some(&hostname), Some(&format!("zone={zone}")));
    Json(AddDomainHostnameResp { hostname, cert_dir: cert_dir_str }).into_response()
}

/// `GET /admin-ui/domains` HTML branch (ADR-0025 Decision 4/6 integration pass):
/// managed zones + an onboard-a-domain form, a per-hostname disable/enable toggle
/// (Decision 4's "a natural sibling of the existing revoke call") built from the
/// union of every LIVE tunnel hostname and every already-disabled one -- a
/// hostname can be disabled with no live tunnel on it right now (the owner hasn't
/// recreated it yet), so `disabled` is the authority on current state, not
/// `tunnels` alone.
fn admin_domains_page_html(
    session: &crate::admin_identity::AdminSession,
    zones: &[crate::storage::ManagedDomainRow],
    disabled: &[crate::storage::DisabledHostnameRow],
    tunnels: &[SubjectTunnel],
    platform_zone: Option<&str>,
) -> String {
    let platform_row = match platform_zone {
        Some(z) => format!(
            r#"<div class="tablewrap"><table class="data"><thead><tr><th>Zone</th><th>Role</th></tr></thead><tbody>
<tr><td><code>{z}</code></td><td><span class="badge platform">platform</span> this deployment's own root domain -- always active, not part of the onboarded-zone registry below</td></tr>
</tbody></table></div>"#,
            z = escape(z),
        ),
        None => String::from(
            r#"<p class="help">No <code>CT_CP_PLATFORM_ZONE</code> configured for this deployment, so the platform's own root domain isn't shown here.</p>"#,
        ),
    };
    let mut zones_table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>Zone</th><th>Status</th><th>Added by</th><th>Added</th><th>Add a hostname</th></tr></thead><tbody>"#,
    );
    if zones.is_empty() {
        zones_table.push_str(r#"<tr><td colspan="5" class="help">No domains onboarded yet -- use the form below.</td></tr>"#);
    }
    for z in zones {
        zones_table.push_str(&format!(
            r#"<tr><td><code>{zone}</code></td><td>{status}</td><td>{added_by}</td><td><span data-ts="{added_at}">{added_at}</span></td>
<td><form class="inline" data-zone="{zone}" onsubmit="return addHostname(event)">
 <input type="text" name="subdomain" placeholder="app" required style="width:6rem">
 <button type="submit" class="sec">Issue cert</button>
</form></td></tr>"#,
            zone = escape(&z.zone),
            status = escape(&z.status),
            added_by = z.added_by.as_deref().map(escape).unwrap_or_else(|| "-".to_string()),
            added_at = z.added_at,
        ));
    }
    zones_table.push_str("</tbody></table></div>");

    let disabled_set: std::collections::HashSet<&str> = disabled.iter().map(|d| d.hostname.as_str()).collect();
    let mut hostnames: Vec<(String, bool, bool)> = Vec::new(); // (hostname, disabled, has_live_tunnel)
    for t in tunnels {
        if let Some(h) = &t.hostname {
            hostnames.push((h.clone(), disabled_set.contains(h.as_str()), true));
        }
    }
    for d in disabled {
        if !hostnames.iter().any(|(h, _, _)| h == &d.hostname) {
            hostnames.push((d.hostname.clone(), true, false));
        }
    }
    hostnames.sort_by(|a, b| a.0.cmp(&b.0));

    let mut host_table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>Hostname</th><th>State</th><th></th></tr></thead><tbody>"#,
    );
    if hostnames.is_empty() {
        host_table.push_str(r#"<tr><td colspan="3" class="help">No hostnames yet.</td></tr>"#);
    }
    for (host, is_disabled, live) in &hostnames {
        let state = if *is_disabled {
            r#"<span class="badge blocked">disabled</span>"#.to_string()
        } else if *live {
            r#"<span class="badge ok">active</span>"#.to_string()
        } else {
            r#"<span class="help">no live tunnel</span>"#.to_string()
        };
        let action = if *is_disabled {
            format!(r#"<button class="sec" data-host="{h}" onclick="return toggleHostname(event,'enable')">Enable</button>"#, h = escape(host))
        } else {
            format!(r#"<button class="danger" data-host="{h}" onclick="return toggleHostname(event,'disable')">Disable</button>"#, h = escape(host))
        };
        host_table.push_str(&format!(
            r#"<tr><td><code>{host}</code></td><td>{state}</td><td>{action}</td></tr>"#,
            host = escape(host),
        ));
    }
    host_table.push_str("</tbody></table></div>");

    let mut known_zones: Vec<&str> = zones.iter().map(|z| z.zone.as_str()).collect();
    if let Some(z) = platform_zone {
        known_zones.push(z);
    }
    let known_zones_json = crate::portal::json_for_script(&known_zones);

    let body = format!(
        r#"<h1>Domains</h1>
<p class="help">Every zone this platform serves. The <strong>Platform</strong> row below is this
deployment's own root domain -- it predates this console and was never "onboarded" through the
form beneath Managed zones, which is only for zones added AFTER this console existed. DNS
delegation to deSEC at a new zone's registrar is a manual one-time step performed BEFORE
onboarding here -- that form only issues the apex/wildcard A records and (per-hostname) certs, it
never touches a registrar.</p>
<h2>Platform</h2>
{platform_row}
<h2>Managed zones</h2>
{zones_table}
<form id="registerForm" onsubmit="return registerDomain(event)">
 <label>Onboard a new zone (already delegated to deSEC) <input type="text" name="zone" placeholder="example.org" required></label>
 <button type="submit">Onboard domain</button>
</form>
<p class="msg" id="registerMsg"></p>
<h2>Traffic by domain</h2>
<p class="help">Relay-plane bytes from <a href="/admin-ui/traffic">Traffic monitor</a>, summed per
zone by matching each tunnel's hostname against the zones above (exact apex match or a
<code>*.zone</code> subdomain). Same "relay bytes are real, direct P2P is availability-only"
caveat as the Traffic monitor page applies here too.</p>
<div id="domainTrafficTable" class="help">Loading…</div>
<h2>Hostnames</h2>
{host_table}
<script>
var CT_KNOWN_ZONES = {known_zones_json};
(function(){{
 function esc(s){{ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }}
 function zoneFor(hostname){{
  if(!hostname) return null;
  var best = null;
  CT_KNOWN_ZONES.forEach(function(z){{
   if(hostname === z || hostname.slice(-(z.length + 1)) === '.' + z){{
    if(!best || z.length > best.length) best = z;
   }}
  }});
  return best;
 }}
 fetch('/admin-ui/traffic').then(function(r){{ return r.ok ? r.json() : Promise.reject(r.status); }})
  .then(function(rows){{
   var byZone = {{}}, other = {{bytes_received: 0, bytes_sent: 0, tunnels: 0}};
   rows.forEach(function(t){{
    var z = zoneFor(t.hostname);
    var bucket = z ? (byZone[z] || (byZone[z] = {{bytes_received: 0, bytes_sent: 0, tunnels: 0}})) : other;
    bucket.bytes_received += t.bytes_received || 0;
    bucket.bytes_sent += t.bytes_sent || 0;
    bucket.tunnels += 1;
   }});
   var zoneNames = Object.keys(byZone);
   if(!zoneNames.length && !other.tunnels){{
    document.getElementById('domainTrafficTable').innerHTML = '<p class="help">No tunnels registered yet.</p>';
    return;
   }}
   var html = '<div class="tablewrap"><table class="data"><thead><tr><th>Zone</th><th class="num">Tunnels</th><th class="num">Relay bytes in</th><th class="num">Relay bytes out</th></tr></thead><tbody>';
   zoneNames.sort().forEach(function(z){{
    var b = byZone[z];
    html += '<tr><td><code>' + esc(z) + '</code></td><td class="num">' + b.tunnels + '</td><td class="num" data-sort="' + b.bytes_received + '">' + b.bytes_received.toLocaleString() + '</td><td class="num" data-sort="' + b.bytes_sent + '">' + b.bytes_sent.toLocaleString() + '</td></tr>';
   }});
   if(other.tunnels){{
    html += '<tr><td><span class="help">(unmatched hostname)</span></td><td class="num">' + other.tunnels + '</td><td class="num" data-sort="' + other.bytes_received + '">' + other.bytes_received.toLocaleString() + '</td><td class="num" data-sort="' + other.bytes_sent + '">' + other.bytes_sent.toLocaleString() + '</td></tr>';
   }}
   html += '</tbody></table></div>';
   document.getElementById('domainTrafficTable').innerHTML = html;
   window.ctSortableInit(document.getElementById('domainTrafficTable'));
  }})
  .catch(function(s){{ document.getElementById('domainTrafficTable').innerHTML = '<p class="msg err">could not load traffic (' + s + ')</p>'; }});
}})();
function registerDomain(ev){{
 ev.preventDefault();
 var form = ev.target, msg = document.getElementById('registerMsg');
 msg.className = 'msg'; msg.textContent = 'onboarding… (issuing DNS records, this can take a moment)';
 adminApi('POST', '/admin-ui/domains', {{zone: form.zone.value.trim()}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ msg.className = 'msg err'; msg.textContent = 'failed: ' + e.message; }});
 return false;
}}
function addHostname(ev){{
 ev.preventDefault();
 var form = ev.target;
 var zone = form.getAttribute('data-zone');
 var subdomain = form.subdomain.value.trim();
 form.querySelector('button').disabled = true;
 adminApi('POST', '/admin-ui/domains/' + encodeURIComponent(zone) + '/hostnames', {{subdomain: subdomain}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ form.querySelector('button').disabled = false; window.alert('cert issuance failed: ' + e.message); }});
 return false;
}}
function toggleHostname(ev, action){{
 ev.preventDefault();
 var host = ev.target.getAttribute('data-host');
 if(action === 'disable' && !window.confirm('Disable ' + host + '? This revokes its live tunnel and blocks re-authorization until re-enabled.')) return false;
 adminApi('POST', '/admin-ui/hostnames/' + encodeURIComponent(host) + '/' + action)
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('failed: ' + e.message); }});
 return false;
}}
</script>"#,
        zones_table = zones_table,
        host_table = host_table,
    );
    admin_page("domains", session, &body)
}

#[derive(Serialize)]
struct CertStatusResp {
    label: String,
    state: &'static str,
    days_remaining: Option<i64>,
    not_after_unix: Option<i64>,
    reason: Option<String>,
}

impl From<crate::cert_status::CertStatus> for CertStatusResp {
    fn from(s: crate::cert_status::CertStatus) -> Self {
        match s.state {
            crate::cert_status::CertState::Ok { days_remaining, not_after_unix } => {
                CertStatusResp { label: s.label, state: "ok", days_remaining: Some(days_remaining), not_after_unix: Some(not_after_unix), reason: None }
            }
            crate::cert_status::CertState::NotConfigured => {
                CertStatusResp { label: s.label, state: "not_configured", days_remaining: None, not_after_unix: None, reason: None }
            }
            crate::cert_status::CertState::Unreadable { reason } => {
                CertStatusResp { label: s.label, state: "unreadable", days_remaining: None, not_after_unix: None, reason: Some(reason) }
            }
        }
    }
}

/// `GET /admin-ui/certs` (admin-identity-gated, ADR-0025 Decision 6): for
/// every currently-configured front-door cert (Portal/Auth/MASQUE/Admin, per
/// [`DomainAdminConfig::front_door_certs`]) plus every per-managed-domain cert
/// ([`crate::storage::SqliteManagedDomains::list_hostname_certs`]), report
/// days-until-expiry. A missing/unreadable/unconfigured cert is reported as
/// its own explicit state (see [`crate::cert_status::CertState`]) rather than
/// omitted -- an admin needs to see gaps, not just healthy entries.
async fn admin_ui_certs(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if wants_html(&headers) {
        let session = match admin_ui_page_authed(&st, &headers) {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let rows = admin_ui_cert_rows(&st);
        return Html(admin_certs_page_html(&session, rows)).into_response();
    }
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    Json(admin_ui_cert_rows(&st)).into_response()
}

/// The four fixed front-door slots plus every per-managed-domain cert, in ONE
/// place -- both [`admin_ui_certs`]'s JSON branch and its HTML branch call this,
/// so the two views can never disagree about which certs exist or their state.
fn admin_ui_cert_rows(st: &AdminUiState) -> Vec<CertStatusResp> {
    let paths = &st.domain_admin.front_door_certs;
    let mut out = vec![
        crate::cert_status::check("portal", paths.portal.as_deref().map(std::path::Path::new)),
        crate::cert_status::check("auth", paths.auth.as_deref().map(std::path::Path::new)),
        crate::cert_status::check("masque", paths.masque.as_deref().map(std::path::Path::new)),
        crate::cert_status::check("admin-ui", paths.admin_ui.as_deref().map(std::path::Path::new)),
    ];
    match st.managed_domains.list_hostname_certs() {
        Ok(rows) => {
            for r in rows {
                let path = std::path::PathBuf::from(&r.cert_dir).join("fullchain.pem");
                out.push(crate::cert_status::check(r.hostname, Some(path.as_path())));
            }
        }
        Err(e) => eprintln!("ct-cp: admin_ui_certs: list_hostname_certs failed: {e} -- per-domain certs omitted from this response"),
    }
    out.into_iter().map(CertStatusResp::from).collect()
}

/// Sort key for the cert-expiry dashboard: an `unreadable` cert needs the most
/// urgent attention (something is actively broken -- #142-class incident), then
/// `ok` entries soonest-expiring first (the task's own requirement), then
/// `not_configured` last (nothing to expire, lowest urgency of the three).
fn cert_status_sort_key(s: &CertStatusResp) -> (u8, i64) {
    match s.state {
        "unreadable" => (0, 0),
        "ok" => (1, s.days_remaining.unwrap_or(i64::MAX)),
        _ => (2, 0),
    }
}

/// Below this many days remaining, a cert is flagged the same way an `unreadable`
/// one is -- close enough to expiry that "still technically ok" is the wrong signal
/// to give an operator glancing at this page (ADR-0025 Decision 6's own framing:
/// this dashboard exists specifically to make that visible before it becomes an
/// outage, matching tonight's own #142-class incident).
const CERT_EXPIRY_WARN_DAYS: i64 = 14;

/// `GET /admin-ui/certs` HTML branch (ADR-0025 Decision 6 integration pass):
/// soonest-expiring first, with anything under [`CERT_EXPIRY_WARN_DAYS`] or
/// unreadable visually flagged -- see [`cert_status_sort_key`].
fn admin_certs_page_html(session: &crate::admin_identity::AdminSession, mut rows: Vec<CertStatusResp>) -> String {
    rows.sort_by_key(cert_status_sort_key);
    let mut table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>Hostname</th><th>State</th><th class="num">Days remaining</th><th>Detail</th></tr></thead><tbody>"#,
    );
    if rows.is_empty() {
        table.push_str(r#"<tr><td colspan="4" class="help">No certs to report.</td></tr>"#);
    }
    for r in &rows {
        let flagged = r.state == "unreadable" || r.days_remaining.map(|d| d < CERT_EXPIRY_WARN_DAYS).unwrap_or(false);
        let (state_html, days_html) = match r.state {
            "ok" => (
                if flagged { r#"<span class="badge warn">expiring soon</span>"#.to_string() } else { r#"<span class="badge ok">ok</span>"#.to_string() },
                r.days_remaining.map(|d| d.to_string()).unwrap_or_default(),
            ),
            "unreadable" => (r#"<span class="badge blocked">unreadable</span>"#.to_string(), "-".to_string()),
            _ => (r#"<span class="help">not configured</span>"#.to_string(), "-".to_string()),
        };
        table.push_str(&format!(
            r#"<tr><td><code>{label}</code></td><td>{state_html}</td><td class="num">{days_html}</td><td class="help">{detail}</td></tr>"#,
            label = escape(&r.label),
            state_html = state_html,
            days_html = days_html,
            detail = escape(r.reason.as_deref().unwrap_or("")),
        ));
    }
    table.push_str("</tbody></table></div>");
    let body = format!(
        r#"<h1>Certificates</h1>
<p class="help">Every front-door hostname's TLS cert -- Portal/Auth/MASQUE/Admin plus every
managed-domain hostname -- and how many days remain before it needs renewal. Sorted
soonest-expiring first; anything unreadable or under {warn} days is flagged.</p>
{table}"#,
        table = table,
        warn = CERT_EXPIRY_WARN_DAYS,
    );
    admin_page("certs", session, &body)
}

// ===== ADR-0025 Decision 6: read-only observability (traffic/tunnels/health) =====
//
// No mutation anywhere below, so no `audit.record` calls -- ADR-0025's own framing
// ("read-only actions aren't audit-worthy the way grants/blocks/deletes are").

/// ADR-0025 Decision 3: whether an Agent currently has a direct/P2P listener
/// advertised for a tunnel, translated to the two-value transport label the UI
/// renders. Deliberately only two values, never "unknown" -- the absence of a
/// direct advertisement structurally means the tunnel can ONLY be served over
/// the relay (there is no third path), so this is knowable either way, unlike
/// a byte count the edge structurally cannot measure for the direct leg. This
/// is an AVAILABILITY signal ("a direct path is currently advertised"), not a
/// claim that traffic is actually flowing over it -- seeing the mismatch
/// between this and the also-reported relay byte counts is exactly what the
/// admin console exists to make visible, not something to paper over here.
fn infer_transport(direct_active: bool) -> &'static str {
    if direct_active { "direct_p2p" } else { "relay" }
}

/// ADR-0025 Decision 3/6's own wording: "routing token (or its safe display
/// form)". A routing token is the live identifier that routes traffic to a
/// tunnel (`RoutingToken`, `ct_common`) -- even though the admin console is
/// already gated at least as strictly as the shared edge-admin secret, there
/// is no reason to additionally put the full value into a browser's
/// DOM/devtools/history when a short prefix+suffix still lets an operator
/// cross-reference rows across this dashboard and the raw edge admin API.
/// Not `pub` / not reversible -- this is a display helper, not an encoding.
fn redact_token_for_display(hex: &str) -> String {
    if hex.len() <= 12 {
        return hex.to_string();
    }
    format!("{}…{}", &hex[..8], &hex[hex.len() - 4..])
}

/// ADR-0025 Decision 6: "uptime" is only ever meaningful while a tunnel is
/// actually connected right now -- `None` while disconnected, regardless of
/// whether `connected_since` happens to still carry a stale value (it
/// shouldn't, per `EdgeState`'s own contract, but this function doesn't have
/// to trust that to be correct). Takes `now` as a parameter rather than
/// reading the clock itself specifically so it is a plain, deterministic unit
/// -- see the tests below.
fn tunnel_uptime_secs(now: i64, connected: bool, connected_since: Option<i64>) -> Option<i64> {
    if !connected {
        return None;
    }
    connected_since.map(|since| (now - since).max(0))
}

/// One tunnel's live status, as reported by the edge's `POST
/// /admin/tunnel-status/bulk` (`crates/edge/src/admin.rs`'s `BulkTunnelStatusEntry`,
/// flattened). Every field is `#[serde(default)]` so a future edge that omits one
/// (or an edge running an older binary during a rolling upgrade) degrades to the
/// same "nothing known yet" default this struct already uses for a tunnel the
/// bulk response has no entry for at all, rather than failing the whole response.
#[derive(Deserialize, Clone, Default)]
struct EdgeBulkStatusEntry {
    token: String,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    registrations: usize,
    #[serde(default)]
    fallback_parked: usize,
    #[serde(default)]
    bytes_received: u64,
    #[serde(default)]
    bytes_sent: u64,
    #[serde(default)]
    direct: bool,
    #[serde(default)]
    connected_since: Option<i64>,
    #[serde(default)]
    last_seen: Option<i64>,
}

/// Bulk-fetch live status for `tokens` from the edge in ONE HTTP round trip
/// (`POST /admin/tunnel-status/bulk`) -- the whole reason this exists is so
/// `/admin-ui/traffic`/`/admin-ui/tunnels` don't make the caller (or this
/// handler) loop one HTTP call per tunnel the way `portal_api.rs`'s own
/// `edge_tunnel_status` does for a single subject's small tunnel list.
/// Best-effort, matching every other edge-admin call in this file: `None`
/// configured, an unsuccessful response, or a transport/decode error all
/// return an empty map, so a transient edge/network hiccup degrades every
/// row to its "nothing known" defaults instead of failing the whole page.
async fn edge_tunnel_status_bulk(st: &AdminUiState, tokens: &[String]) -> HashMap<String, EdgeBulkStatusEntry> {
    let Some((edge_url, edge_token)) = &st.domain_admin.edge_admin else {
        return HashMap::new();
    };
    if tokens.is_empty() {
        return HashMap::new();
    }
    let endpoint = format!("{}/admin/tunnel-status/bulk", edge_url.trim_end_matches('/'));
    let resp = edge_admin_http_client()
        .post(&endpoint)
        .header("x-ct-admin-token", edge_token.as_str())
        .json(&serde_json::json!({ "tokens": tokens }))
        .send()
        .await;
    match resp {
        Ok(r) if r.status().is_success() => match r.json::<Vec<EdgeBulkStatusEntry>>().await {
            Ok(entries) => entries.into_iter().map(|e| (e.token.clone(), e)).collect(),
            Err(e) => {
                eprintln!("ct-cp: edge_tunnel_status_bulk: decoding the edge's response failed: {e}");
                HashMap::new()
            }
        },
        Ok(r) => {
            eprintln!("ct-cp: edge_tunnel_status_bulk: edge returned {}", r.status());
            HashMap::new()
        }
        Err(e) => {
            eprintln!("ct-cp: edge_tunnel_status_bulk: request failed: {}", redact_routing_tokens(&e.to_string()));
            HashMap::new()
        }
    }
}

#[derive(Serialize)]
struct TrafficRow {
    tunnel_id: String,
    name: String,
    hostname: Option<String>,
    routing_token_display: String,
    connected: bool,
    /// ADR-0025 Decision 3: `"relay"` | `"direct_p2p"` -- see [`infer_transport`].
    transport: &'static str,
    bytes_received: u64,
    bytes_sent: u64,
}

/// Pure join of `tunnels` (the control plane's own tunnel registry,
/// `SqliteTunnelStore::all`) against `edge_status` (this process's bulk edge
/// scrape) -- no I/O, so it's directly unit-testable (see the tests below) and
/// is exactly why [`admin_ui_traffic`] itself stays a thin wrapper around it.
/// A tunnel with no entry in `edge_status` (never connected since the edge's
/// own process start, or the scrape failed) reports `connected: false`,
/// `transport: "relay"` (the honest default -- no direct advertisement is
/// known, so relay is the only path that could be serving it) and zeroed byte
/// counts, rather than being omitted from the list.
fn build_traffic_rows(tunnels: &[SubjectTunnel], edge_status: &HashMap<String, EdgeBulkStatusEntry>) -> Vec<TrafficRow> {
    tunnels
        .iter()
        .map(|t| {
            let status = edge_status.get(&t.routing_token);
            TrafficRow {
                tunnel_id: t.id.clone(),
                name: t.name.clone(),
                hostname: t.hostname.clone(),
                routing_token_display: redact_token_for_display(&t.routing_token),
                connected: status.map(|s| s.connected).unwrap_or(false),
                transport: infer_transport(status.map(|s| s.direct).unwrap_or(false)),
                bytes_received: status.map(|s| s.bytes_received).unwrap_or(0),
                bytes_sent: status.map(|s| s.bytes_sent).unwrap_or(0),
            }
        })
        .collect()
}

/// `GET /admin-ui/traffic` (admin-identity-gated, ADR-0025 Decision 6, read-only):
/// per registered tunnel, its relay byte counts (real, edge-measured) and its
/// transport (Decision 3's honest relay-vs-direct-advertised signal, never a
/// direct-path byte count the edge doesn't have).
async fn admin_ui_traffic(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if wants_html(&headers) {
        let session = match admin_ui_page_authed(&st, &headers) {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        return Html(admin_traffic_page_html(&session)).into_response();
    }
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    let tunnels = match st.tunnels.all() {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_traffic/tunnels.all", e).into_response(),
    };
    let tokens: Vec<String> = tunnels.iter().map(|t| t.routing_token.clone()).collect();
    let edge_status = edge_tunnel_status_bulk(&st, &tokens).await;
    Json(build_traffic_rows(&tunnels, &edge_status)).into_response()
}

/// `GET /admin-ui/traffic` HTML branch (ADR-0025 Decision 3/6 integration pass):
/// client-fetches its OWN already-shipped JSON endpoints (`/admin-ui/traffic` --
/// same path, differentiated by [`wants_html`] -- and `/admin-ui/tunnels`) rather
/// than SSR-ing them, since both need the SAME async edge scrape
/// [`admin_ui_traffic`]'s and [`admin_ui_tunnels`]'s own JSON branches already do;
/// duplicating that here would mean two independent code paths that could drift.
/// Decision 3's own wording is rendered verbatim in the transport column's help
/// text -- never a byte count for the direct/P2P leg, only "the relay saw N bytes"
/// (real) alongside "a direct path is currently advertised" (an availability
/// signal, not a traffic measurement).
fn admin_traffic_page_html(session: &crate::admin_identity::AdminSession) -> String {
    let body = r#"<h1>Traffic monitor</h1>
<p class="help">Relay-plane bytes below are real, edge-measured counts. "Direct P2P" means a
direct advertisement is currently active for that tunnel -- it is an <strong>availability
signal</strong>, not a byte count: the edge structurally cannot see traffic that bypasses it
entirely, so no number is shown for that leg. A tunnel can show relay bytes AND direct P2P at
once; that mismatch is exactly what this page exists to make visible, not hide.</p>
<span id="msg" class="help"></span>
<div id="trafficTable" class="help">Loading…</div>
<h2>Live tunnel overview</h2>
<p class="help">Every registered tunnel, which edge it's on, and how long its current
connection has been up.</p>
<div id="tunnelsTable" class="help">Loading…</div>
<script>
(function(){
 function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
 function transportBadge(t){
  return t === 'direct_p2p'
   ? '<span class="badge ok">direct P2P (advertised)</span>'
   : '<span class="help">relay</span>';
 }
 fetch('/admin-ui/traffic').then(function(r){ return r.ok ? r.json() : Promise.reject(r.status); })
  .then(function(rows){
   if(!rows.length){ document.getElementById('trafficTable').innerHTML = '<p class="help">No tunnels registered yet.</p>'; return; }
   var html = '<div class="tablewrap"><table class="data"><thead><tr><th>Name</th><th>Hostname</th><th>Connected</th>'
     + '<th>Transport</th><th class="num">Relay bytes in</th><th class="num">Relay bytes out</th></tr></thead><tbody>';
   rows.forEach(function(t){
    html += '<tr><td>' + esc(t.name) + '</td><td>' + esc(t.hostname || '-') + '</td>'
      + '<td><span class="status-dot ' + (t.connected ? 'live' : 'off') + '"></span>' + (t.connected ? 'yes' : 'no') + '</td>'
      + '<td>' + transportBadge(t.transport) + '</td>'
      + '<td class="num" data-sort="' + t.bytes_received + '">' + t.bytes_received.toLocaleString() + '</td>'
      + '<td class="num" data-sort="' + t.bytes_sent + '">' + t.bytes_sent.toLocaleString() + '</td></tr>';
   });
   html += '</tbody></table></div>';
   document.getElementById('trafficTable').innerHTML = html;
   window.ctSortableInit(document.getElementById('trafficTable'));
  })
  .catch(function(s){ document.getElementById('msg').textContent = 'could not load traffic (' + s + ')'; });
 fetch('/admin-ui/tunnels').then(function(r){ return r.ok ? r.json() : Promise.reject(r.status); })
  .then(function(rows){
   if(!rows.length){ document.getElementById('tunnelsTable').innerHTML = '<p class="help">No tunnels registered yet.</p>'; return; }
   var html = '<div class="tablewrap"><table class="data"><thead><tr><th>Name</th><th>Hostname</th><th>Edge</th>'
     + '<th>Transport</th><th>Uptime</th><th>Last seen</th></tr></thead><tbody>';
   rows.forEach(function(t){
    var uptime = t.uptime_seconds != null ? Math.round(t.uptime_seconds/60) + ' min' : '-';
    var lastSeen = t.last_seen_unix ? new Date(t.last_seen_unix*1000).toLocaleString() : 'never';
    html += '<tr><td>' + esc(t.name) + '</td><td>' + esc(t.hostname || '-') + '</td><td>' + esc(t.edge_id || '-') + '</td>'
      + '<td>' + transportBadge(t.transport) + '</td><td data-sort="' + (t.uptime_seconds || 0) + '">' + uptime + '</td><td data-sort="' + (t.last_seen_unix || 0) + '">' + esc(lastSeen) + '</td></tr>';
   });
   html += '</tbody></table></div>';
   document.getElementById('tunnelsTable').innerHTML = html;
   window.ctSortableInit(document.getElementById('tunnelsTable'));
  })
  .catch(function(s){ document.getElementById('msg').textContent = 'could not load tunnel overview (' + s + ')'; });
})();
</script>"#;
    admin_page("traffic", session, body)
}

#[derive(Serialize)]
struct TunnelOverviewRow {
    tunnel_id: String,
    name: String,
    hostname: Option<String>,
    routing_token_display: String,
    connected: bool,
    /// QUIC registrations (redundant Agents, #8, count separately from `fallback_parked`).
    registrations: usize,
    fallback_parked: usize,
    /// ADR-0025 Decision 3: `"relay"` | `"direct_p2p"` -- see [`infer_transport`].
    transport: &'static str,
    /// ADR-0021's multi-edge ownership registry: which edge this tunnel is
    /// currently assigned to, `None` when no ownership row exists yet (a
    /// tunnel with no hostname ever set, or a deployment that hasn't wired the
    /// registry up at all).
    edge_id: Option<String>,
    created_at: i64,
    /// Seconds the CURRENT connection streak has been up, `None` while
    /// disconnected. See [`tunnel_uptime_secs`].
    uptime_seconds: Option<i64>,
    /// Unix seconds of the most recent activity, `None` if never seen at all
    /// (survives disconnect -- see `EdgeState::connection_timing`'s own doc).
    last_seen_unix: Option<i64>,
}

/// Pure join of `tunnels` against `edge_status` (this process's bulk edge
/// scrape) and `edge_by_token` (a pre-resolved `routing_token -> edge_id` map,
/// so this function itself makes no DB calls and is directly unit-testable --
/// see [`admin_ui_tunnels`] for where `edge_by_token` is actually built). `now`
/// is threaded through to [`tunnel_uptime_secs`] rather than read here, for the
/// same testability reason.
fn build_tunnel_overview_rows(
    now: i64,
    tunnels: &[SubjectTunnel],
    edge_status: &HashMap<String, EdgeBulkStatusEntry>,
    edge_by_token: &HashMap<String, String>,
) -> Vec<TunnelOverviewRow> {
    tunnels
        .iter()
        .map(|t| {
            let status = edge_status.get(&t.routing_token);
            let connected = status.map(|s| s.connected).unwrap_or(false);
            TunnelOverviewRow {
                tunnel_id: t.id.clone(),
                name: t.name.clone(),
                hostname: t.hostname.clone(),
                routing_token_display: redact_token_for_display(&t.routing_token),
                connected,
                registrations: status.map(|s| s.registrations).unwrap_or(0),
                fallback_parked: status.map(|s| s.fallback_parked).unwrap_or(0),
                transport: infer_transport(status.map(|s| s.direct).unwrap_or(false)),
                edge_id: edge_by_token.get(&t.routing_token).cloned(),
                created_at: t.created_at,
                uptime_seconds: tunnel_uptime_secs(now, connected, status.and_then(|s| s.connected_since)),
                last_seen_unix: status.and_then(|s| s.last_seen),
            }
        })
        .collect()
}

/// `GET /admin-ui/tunnels` (admin-identity-gated, ADR-0025 Decision 6, read-only):
/// live tunnel/topology overview -- every registered tunnel, which edge it's on
/// (ADR-0021), transport, uptime, and last-seen, aggregated server-side into one
/// response (one bulk edge scrape, one batched edge_mesh lookup -- #775 tier-3,
/// previously one query per tunnel) rather than a dashboard the UI has to build
/// itself out of N per-token calls.
async fn admin_ui_tunnels(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    let tunnels = match st.tunnels.all() {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_tunnels/tunnels.all", e).into_response(),
    };
    let tokens: Vec<String> = tunnels.iter().map(|t| t.routing_token.clone()).collect();
    let edge_status = edge_tunnel_status_bulk(&st, &tokens).await;
    // #775 tier-3: one batched edge_mesh query for every tunnel, not one query per tunnel.
    let mut edge_by_token = HashMap::new();
    if let Some(mesh) = &st.observability.edge_mesh {
        match mesh.lookup_by_token_bulk(&tokens) {
            Ok(found) => {
                edge_by_token = found.into_iter().map(|(token, (edge_id, _peer_addr))| (token, edge_id)).collect();
            }
            Err(e) => eprintln!("ct-cp: admin_ui_tunnels: edge_mesh bulk lookup failed: {e}"),
        }
    }
    let rows = build_tunnel_overview_rows(admin_ui_now_secs(), &tunnels, &edge_status, &edge_by_token);
    Json(rows).into_response()
}

// ===== Operator overview of activated agents: `/admin-ui/agents` =====
//
// Principle bound (ADR-0016/0002/0012/0025): only what the control plane and edge
// structurally already know -- tunnel registry, live status, the metadata-only session
// history, agent-key policy counters (hash-prefix keyed), the cached bridge-probe
// version. No new collection, no payload, no client IPs, no edge audit_log. The
// challenge rules live in `crate::agent_challenges` (pure, unit-tested).

/// Edge `POST /admin/tunnel-history/bulk` accepts at most this many tokens per call.
const EDGE_HISTORY_BULK_MAX: usize = 500;

#[derive(Deserialize, Clone, Default)]
struct EdgeHistoryLastDisconnect {
    reason: String,
    at: i64,
}

#[derive(Deserialize, Clone, Default)]
struct EdgeHistoryEntry {
    token: String,
    #[serde(default)]
    uptime_h24: f64,
    #[serde(default)]
    session_count_24h: u64,
    #[serde(default)]
    disconnect_reasons_24h: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    last_disconnect: Option<EdgeHistoryLastDisconnect>,
}

#[derive(Deserialize)]
struct EdgeHistoryBulkResp {
    enabled: bool,
    #[serde(default)]
    entries: Vec<EdgeHistoryEntry>,
}

#[derive(Deserialize)]
struct EdgeAgentKeyTunnel {
    hash_prefix: String,
    #[serde(default)]
    reasons: HashMap<String, u64>,
}

#[derive(Deserialize)]
struct EdgeAgentKeyStatus {
    #[serde(default)]
    tunnels: Vec<EdgeAgentKeyTunnel>,
}

/// Fail-loud edge admin call (unlike [`edge_tunnel_status_bulk`], which degrades to an
/// empty map): returns a German, token-redacted error string the page can show.
async fn edge_admin_json<T: serde::de::DeserializeOwned>(
    st: &AdminUiState,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<T, String> {
    let Some((edge_url, edge_token)) = &st.domain_admin.edge_admin else {
        return Err("Edge-Admin-API ist nicht konfiguriert (CT_CP_EDGE_ADMIN_URL)".to_string());
    };
    let endpoint = format!("{}{}", edge_url.trim_end_matches('/'), path);
    let client = edge_admin_http_client();
    let req = match body {
        Some(b) => client.post(&endpoint).json(&b),
        None => client.get(&endpoint),
    };
    let resp = req
        .header("x-ct-admin-token", edge_token.as_str())
        .send()
        .await
        .map_err(|e| format!("Edge nicht erreichbar: {}", redact_routing_tokens(&e.to_string())))?;
    if !resp.status().is_success() {
        return Err(format!("Edge antwortete mit HTTP {} auf {path}", resp.status().as_u16()));
    }
    resp.json::<T>()
        .await
        .map_err(|e| format!("Antwort des Edge nicht lesbar ({path}): {}", redact_routing_tokens(&e.to_string())))
}

/// First 8 hex chars of SHA-256 over the raw routing-token bytes -- the edge's
/// `agent_key_hash_prefix` -- so agent-key rows can be matched without the edge ever
/// sending a token.
fn agent_key_prefix_of(token_hex: &str) -> Option<String> {
    use sha2::Digest;
    let raw = ct_common::hex::decode(token_hex)?;
    let h = sha2::Sha256::digest(&raw);
    Some(h[..4].iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Serialize)]
struct AgentLastDisconnect {
    reason: String,
    at: i64,
}

#[derive(Serialize)]
struct AgentRow {
    tunnel_id: String,
    /// Owning account subject (opaque OIDC `sub`).
    owner: String,
    name: String,
    hostname: Option<String>,
    routing_token_display: String,
    /// `"online"` | `"offline"` | `"unbekannt"` (edge status unavailable).
    state: &'static str,
    /// `"relay"` | `"direct_p2p"` | `"tcp_fallback"`; `None` unless online.
    transport: Option<&'static str>,
    edge_id: Option<String>,
    /// Cached bridge-probe version; `None` renders as "unbekannt".
    version: Option<String>,
    last_seen_unix: Option<i64>,
    uptime_h24: Option<f64>,
    sessions_24h: Option<u64>,
    last_disconnect: Option<AgentLastDisconnect>,
    challenges: Vec<crate::agent_challenges::Challenge>,
}

/// Pure join -> rows. `edge_status: None` = the edge status could not be read (rows are
/// `unbekannt`, no live-state challenge). `history: None` = disabled/unavailable.
#[allow(clippy::too_many_arguments)]
fn build_agent_rows(
    now: i64,
    tunnels: &[(String, SubjectTunnel)],
    versions: &HashMap<String, String>,
    edge_status: Option<&HashMap<String, EdgeBulkStatusEntry>>,
    history: Option<&HashMap<String, EdgeHistoryEntry>>,
    key_violations_by_prefix: &HashMap<String, u64>,
    edge_by_token: &HashMap<String, String>,
) -> Vec<AgentRow> {
    use crate::agent_challenges::{derive_challenges, ChallengeInput, HistoryInput, LiveInput};
    tunnels
        .iter()
        .map(|(owner, t)| {
            let status = edge_status.map(|m| m.get(&t.routing_token).cloned().unwrap_or_default());
            let hist = history.and_then(|m| m.get(&t.routing_token));
            let key_violations = agent_key_prefix_of(&t.routing_token)
                .and_then(|p| key_violations_by_prefix.get(&p).copied())
                .unwrap_or(0);
            let input = ChallengeInput {
                live: status.as_ref().map(|s| LiveInput {
                    connected: s.connected,
                    registrations: s.registrations,
                    fallback_parked: s.fallback_parked,
                    direct: s.direct,
                    last_seen: s.last_seen,
                }),
                history: hist.map(|h| HistoryInput {
                    uptime_h24: h.uptime_h24,
                    session_count_24h: h.session_count_24h,
                    disconnect_reasons_24h: h.disconnect_reasons_24h.clone(),
                }),
                key_violations,
            };
            let (state, transport) = match &status {
                None => ("unbekannt", None),
                Some(s) if !s.connected => ("offline", None),
                Some(s) if s.registrations == 0 && s.fallback_parked > 0 => ("online", Some("tcp_fallback")),
                Some(s) => ("online", Some(infer_transport(s.direct))),
            };
            AgentRow {
                tunnel_id: t.id.clone(),
                owner: owner.clone(),
                name: t.name.clone(),
                hostname: t.hostname.clone(),
                routing_token_display: redact_token_for_display(&t.routing_token),
                state,
                transport,
                edge_id: edge_by_token.get(&t.routing_token).cloned(),
                version: versions.get(&t.id).cloned(),
                last_seen_unix: status.as_ref().and_then(|s| s.last_seen),
                uptime_h24: hist.map(|h| h.uptime_h24),
                sessions_24h: hist.map(|h| h.session_count_24h),
                last_disconnect: hist
                    .and_then(|h| h.last_disconnect.as_ref())
                    .map(|d| AgentLastDisconnect { reason: d.reason.clone(), at: d.at }),
                challenges: derive_challenges(now, &input),
            }
        })
        .collect()
}

#[derive(Serialize)]
struct AgentsTopChallenge {
    code: &'static str,
    label: &'static str,
    count: usize,
}

#[derive(Serialize)]
struct AgentsSummary {
    total: usize,
    online: usize,
    offline: usize,
    unbekannt: usize,
    with_challenges: usize,
    top_challenges: Vec<AgentsTopChallenge>,
}

fn summarize_agents(rows: &[AgentRow]) -> AgentsSummary {
    let count = |s: &str| rows.iter().filter(|r| r.state == s).count();
    AgentsSummary {
        total: rows.len(),
        online: count("online"),
        offline: count("offline"),
        unbekannt: count("unbekannt"),
        with_challenges: rows.iter().filter(|r| !r.challenges.is_empty()).count(),
        top_challenges: crate::agent_challenges::top_challenges(rows.iter().flat_map(|r| r.challenges.iter()))
            .into_iter()
            .map(|(code, label, count)| AgentsTopChallenge { code, label, count })
            .collect(),
    }
}

#[derive(Serialize)]
struct AgentsResp {
    generated_at: i64,
    /// Set when the edge's live status could not be read: every agent is then
    /// `unbekannt` -- never silently "offline".
    edge_error: Option<String>,
    /// `Some(false)` = the edge's history store is disabled (`CT_EDGE_TUNNEL_HISTORY=off`);
    /// `None` = not asked (edge error) or the call failed (see `history_error`).
    history_enabled: Option<bool>,
    history_error: Option<String>,
    key_policy_error: Option<String>,
    summary: AgentsSummary,
    agents: Vec<AgentRow>,
}

/// `GET /admin-ui/agents` (admin-identity-gated, read-only). JSON by default; with
/// `Accept: text/html` the page (which fetches this same path as JSON).
async fn admin_ui_agents(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if wants_html(&headers) {
        let session = match admin_ui_page_authed(&st, &headers) {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        return Html(admin_agents_page_html(&session)).into_response();
    }
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    let tunnels = match st.tunnels.all_with_subject() {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_agents/tunnels.all_with_subject", e).into_response(),
    };
    let versions = st.tunnels.bridge_probe_versions().unwrap_or_else(|e| {
        eprintln!("ct-cp: admin_ui_agents: bridge_probe_versions failed: {e}");
        HashMap::new()
    });
    let tokens: Vec<String> = tunnels.iter().map(|(_, t)| t.routing_token.clone()).collect();

    let mut edge_by_token = HashMap::new();
    if let Some(mesh) = &st.observability.edge_mesh {
        match mesh.lookup_by_token_bulk(&tokens) {
            Ok(found) => edge_by_token = found.into_iter().map(|(tok, (edge_id, _))| (tok, edge_id)).collect(),
            Err(e) => eprintln!("ct-cp: admin_ui_agents: edge_mesh bulk lookup failed: {e}"),
        }
    }

    let mut edge_error = None;
    let mut history_enabled = None;
    let mut history_error = None;
    let mut key_policy_error = None;
    let mut edge_status: Option<HashMap<String, EdgeBulkStatusEntry>> = None;
    let mut history: Option<HashMap<String, EdgeHistoryEntry>> = None;
    let mut key_by_prefix: HashMap<String, u64> = HashMap::new();

    if tokens.is_empty() {
        edge_status = Some(HashMap::new());
    } else {
        match edge_admin_json::<Vec<EdgeBulkStatusEntry>>(
            &st,
            "/admin/tunnel-status/bulk",
            Some(serde_json::json!({ "tokens": tokens })),
        )
        .await
        {
            Ok(v) => edge_status = Some(v.into_iter().map(|e| (e.token.clone(), e)).collect()),
            Err(e) => edge_error = Some(e),
        }
    }
    if edge_error.is_none() && !tokens.is_empty() {
        let mut merged = HashMap::new();
        let mut enabled = true;
        let mut failure = None;
        for chunk in tokens.chunks(EDGE_HISTORY_BULK_MAX) {
            match edge_admin_json::<EdgeHistoryBulkResp>(
                &st,
                "/admin/tunnel-history/bulk",
                Some(serde_json::json!({ "tokens": chunk })),
            )
            .await
            {
                Ok(r) if r.enabled => merged.extend(r.entries.into_iter().map(|e| (e.token.clone(), e))),
                Ok(_) => {
                    enabled = false;
                    break;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        match failure {
            Some(e) => history_error = Some(e),
            None => {
                history_enabled = Some(enabled);
                if enabled {
                    history = Some(merged);
                }
            }
        }
        match edge_admin_json::<EdgeAgentKeyStatus>(&st, "/admin/agent-key/status", None).await {
            Ok(k) => {
                for t in k.tunnels {
                    *key_by_prefix.entry(t.hash_prefix).or_default() += t.reasons.values().sum::<u64>();
                }
            }
            Err(e) => key_policy_error = Some(e),
        }
    }

    let rows = build_agent_rows(
        admin_ui_now_secs(),
        &tunnels,
        &versions,
        edge_status.as_ref(),
        history.as_ref(),
        &key_by_prefix,
        &edge_by_token,
    );
    Json(AgentsResp {
        generated_at: admin_ui_now_secs(),
        edge_error,
        history_enabled,
        history_error,
        key_policy_error,
        summary: summarize_agents(&rows),
        agents: rows,
    })
    .into_response()
}

/// HTML for `/admin-ui/agents`: summary bar, "nur mit Herausforderungen" filter, table
/// and the explicit "Was der Server nicht sieht" note. All values are escaped client-side.
fn admin_agents_page_html(session: &crate::admin_identity::AdminSession) -> String {
    let body = r#"<h1>Agenten</h1>
<p class="help">Alle aktivierten ct-Agenten (Tunnel) samt der Herausforderungen, die der Server
aus dem ableitet, was Control-Plane und Edge ohnehin strukturell kennen: Live-Status, Sitzungsverlauf
(Transport, Zeitpunkte, Trennungsgrund), Agent-Key-Zähler und die zwischengespeicherte Agent-Version.
Es werden keine neuen Daten bei den Agenten erhoben.</p>
<div class="card" style="margin:1rem 0">
<strong>Was der Server nicht sieht</strong>
<ul class="help">
<li>Bytes und Verbindungen auf dem <strong>Direktpfad</strong> (P2P): der Edge ist dort nicht im Datenpfad.
&bdquo;Direkt&ldquo; ist nur eine Verfügbarkeitsangabe, keine Messung.</li>
<li><strong>Agent-lokale Fehler</strong> wie Authentifizierungs-, Uhrenabweichungs- oder Credential-Probleme:
sie bleiben beim Agenten (ADR-0016) und tauchen hier nur indirekt auf (z.&nbsp;B. als Offline oder häufige Wiederverbindung).</li>
<li>Payload, Client-IP-Adressen und einzelne Client-Verbindungen &ndash; bewusst nicht Teil dieser Seite.</li>
<li>Die Agent-Version ist nur bekannt, wenn der Besitzer die Bridge-Sonde schon einmal genutzt hat; sonst &bdquo;unbekannt&ldquo;.</li>
</ul></div>
<div id="banners"></div>
<div id="summary" class="kpis"></div>
<p><label><input type="checkbox" id="onlyIssues"> nur mit Herausforderungen</label>
<span id="msg" class="help"></span></p>
<div id="agentsTable" class="help">Lade…</div>
<script>
(function(){
 function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
 var data = null;
 function ago(ts){
  if(!ts) return 'nie';
  var s = Math.max(0, Math.round(Date.now()/1000 - ts));
  if(s < 60) return 'vor ' + s + ' s';
  if(s < 3600) return 'vor ' + Math.floor(s/60) + ' min';
  if(s < 86400) return 'vor ' + Math.floor(s/3600) + ' h';
  return 'vor ' + Math.floor(s/86400) + ' d';
 }
 var TRANSPORT = {relay:'Relay', direct_p2p:'Direkt (angekündigt)', tcp_fallback:'TCP-Fallback'};
 function banners(d){
  var h = '';
  if(d.edge_error) h += '<p class="badge blocked">Edge nicht lesbar: ' + esc(d.edge_error) + ' &ndash; Status aller Agenten unbekannt (nicht &bdquo;offline&ldquo;).</p> ';
  if(d.history_error) h += '<p class="badge warn">Sitzungsverlauf nicht lesbar: ' + esc(d.history_error) + '</p> ';
  if(d.history_enabled === false) h += '<p class="badge warn">Sitzungsverlauf am Edge deaktiviert (CT_EDGE_TUNNEL_HISTORY=off): keine Uptime-, Wiederverbindungs- und Trennungsgrund-Auswertung.</p> ';
  if(d.key_policy_error) h += '<p class="badge warn">Agent-Key-Zähler nicht lesbar: ' + esc(d.key_policy_error) + '</p> ';
  document.getElementById('banners').innerHTML = h;
 }
 function kpi(label, value){ return '<div class="kpi"><div class="label">' + esc(label) + '</div><div class="value">' + esc(value) + '</div></div>'; }
 function summary(s){
  var top = s.top_challenges.length
   ? s.top_challenges.slice(0,3).map(function(c){ return c.label + ' (' + c.count + ')'; }).join(', ')
   : 'keine';
  document.getElementById('summary').innerHTML = kpi('Agenten', s.total) + kpi('Online', s.online) + kpi('Offline', s.offline)
   + (s.unbekannt ? kpi('Unbekannt', s.unbekannt) : '') + kpi('Mit Herausforderungen', s.with_challenges)
   + '<div class="kpi"><div class="label">Häufigste Herausforderungen</div><div class="value" style="font-size:.95rem">' + esc(top) + '</div></div>';
 }
 function render(){
  var only = document.getElementById('onlyIssues').checked;
  var rows = data.agents.filter(function(a){ return !only || a.challenges.length; });
  if(!rows.length){ document.getElementById('agentsTable').innerHTML = '<p class="help">' + (only ? 'Keine Agenten mit Herausforderungen.' : 'Noch keine Agenten registriert.') + '</p>'; return; }
  var html = '<div class="tablewrap"><table class="data"><thead><tr><th>Besitzer / Hostname / Name</th><th>Status</th><th>Transport</th>'
   + '<th>Edge</th><th>Version</th><th>Zuletzt gesehen</th><th class="num">Uptime 24 h</th><th>Herausforderungen</th></tr></thead><tbody>';
  rows.forEach(function(a){
   var dot = a.state === 'online' ? 'live' : 'off';
   var ch = a.challenges.length
    ? a.challenges.map(function(c){ return '<span class="badge warn" title="' + esc(c.evidence) + '">' + esc(c.label) + '</span> <span class="help">' + esc(c.evidence) + '</span>'; }).join('<br>')
    : '<span class="help">&ndash;</span>';
   var up = a.uptime_h24 == null ? '&ndash;' : a.uptime_h24.toFixed(1) + ' %';
   html += '<tr><td><span class="help">' + esc(a.owner) + '</span><br>' + esc(a.hostname || '–') + ' / ' + esc(a.name) + '</td>'
    + '<td data-sort="' + esc(a.state) + '"><span class="status-dot ' + dot + '"></span>' + esc(a.state) + '</td>'
    + '<td>' + (a.transport ? esc(TRANSPORT[a.transport] || a.transport) : '&ndash;') + '</td>'
    + '<td>' + esc(a.edge_id || '–') + '</td>'
    + '<td>' + esc(a.version || 'unbekannt') + '</td>'
    + '<td data-sort="' + (a.last_seen_unix || 0) + '">' + esc(ago(a.last_seen_unix)) + '</td>'
    + '<td class="num" data-sort="' + (a.uptime_h24 == null ? -1 : a.uptime_h24) + '">' + up + '</td>'
    + '<td data-sort="' + a.challenges.length + '">' + ch + '</td></tr>';
  });
  html += '</tbody></table></div>';
  var el = document.getElementById('agentsTable');
  el.innerHTML = html;
  window.ctSortableInit(el);
 }
 document.getElementById('onlyIssues').addEventListener('change', render);
 fetch('/admin-ui/agents').then(function(r){ return r.ok ? r.json() : Promise.reject(r.status); })
  .then(function(d){ data = d; banners(d); summary(d.summary); render(); })
  .catch(function(s){ document.getElementById('msg').textContent = 'Agentenübersicht konnte nicht geladen werden (' + s + ')'; document.getElementById('agentsTable').innerHTML = ''; });
})();
</script>"#;
    admin_page("agents", session, body)
}

#[derive(Serialize, Default)]
struct EdgeHealthSummary {
    /// Whether `CT_CP_EDGE_METRICS_URL` is set at all on this deployment --
    /// every other field is `None` when this is `false`, distinctly from a
    /// scrape that ran and came back empty/failed (see `detail`).
    configured: bool,
    /// The edge's own `/healthz` verdict (#498/#553's real gated-listener
    /// check, reused as-is -- see `edge_health_summary`'s doc), `None` only
    /// when `configured` is `false` or the `/healthz` URL couldn't be derived.
    healthy: Option<bool>,
    /// The edge `/healthz` response body verbatim (which loops it checked, or
    /// why it's unhealthy) -- an operator-facing detail line, not parsed
    /// further here.
    detail: Option<String>,
    active_tunnels: Option<i64>,
    active_agents: Option<i64>,
    relay_bytes_total: Option<i64>,
    tcp_fallback_parked: Option<i64>,
}

#[derive(Serialize)]
struct HealthResp {
    /// Same signal as this process's own `/readyz` (`SqliteLedger::ping`) --
    /// reused directly, not re-derived (see `admin_ui_health`'s doc).
    control_plane_ready: bool,
    edge: EdgeHealthSummary,
}

/// Real HTTP calls against the edge's OWN `/healthz` and `/metrics` (reusing
/// their exact, already-tested underlying data -- #498/#553's gated-listener
/// classifier for `/healthz`, `EdgeState`'s live gauges via
/// `render_edge_metrics` for `/metrics` -- rather than re-deriving either).
/// `/healthz` is derived from [`ObservabilityConfig::edge_metrics_url`] by
/// swapping its `/metrics` suffix for `/healthz`: both routes are served from
/// the SAME `metrics_router` (`crates/edge/src/observe.rs`), so they are
/// always co-located, and no separate config knob exists (or is needed) for
/// the second URL.
async fn edge_health_summary(edge_metrics_url: Option<&str>) -> EdgeHealthSummary {
    let Some(metrics_url) = edge_metrics_url.filter(|s| !s.is_empty()) else {
        return EdgeHealthSummary { configured: false, ..Default::default() };
    };
    let client = edge_admin_http_client();
    let metrics_text = match client.get(metrics_url).timeout(std::time::Duration::from_secs(2)).send().await {
        Ok(r) if r.status().is_success() => r.text().await.ok(),
        Ok(r) => {
            eprintln!("ct-cp: edge_health_summary: /metrics scrape returned {}", r.status());
            None
        }
        Err(e) => {
            eprintln!("ct-cp: edge_health_summary: /metrics scrape failed: {e}");
            None
        }
    };
    let (active_tunnels, active_agents, relay_bytes_total, tcp_fallback_parked) = match &metrics_text {
        Some(body) => (
            crate::service::parse_metric(body, "ct_edge_active_tunnels"),
            crate::service::parse_metric(body, "ct_edge_active_agents"),
            crate::service::parse_metric(body, "ct_edge_relay_bytes_total"),
            crate::service::parse_metric(body, "ct_edge_tcp_fallback_parked"),
        ),
        None => (None, None, None, None),
    };
    let healthz_url = metrics_url.strip_suffix("/metrics").map(|base| format!("{base}/healthz"));
    let (healthy, detail) = match &healthz_url {
        Some(u) => match client.get(u).timeout(std::time::Duration::from_secs(2)).send().await {
            Ok(r) => {
                let ok = r.status().is_success();
                let body = r.text().await.unwrap_or_default();
                (Some(ok), Some(body.trim().to_string()))
            }
            Err(e) => (Some(false), Some(format!("/healthz request failed: {e}"))),
        },
        None => (
            None,
            Some("CT_CP_EDGE_METRICS_URL does not end in /metrics -- cannot derive the edge's /healthz URL".to_string()),
        ),
    };
    EdgeHealthSummary { configured: true, healthy, detail, active_tunnels, active_agents, relay_bytes_total, tcp_fallback_parked }
}

/// `GET /admin-ui/health` (admin-identity-gated, ADR-0025 Decision 6, read-only):
/// one glance at both processes' health -- this control plane's own readiness
/// (`SqliteLedger::ping`, the same check `/readyz` runs) plus the edge's real
/// `/healthz` verdict and a handful of its `/metrics` gauges, aggregated so an
/// admin doesn't have to separately poll two endpoints on two hosts/ports.
async fn admin_ui_health(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    let control_plane_ready = st.ledger.ping().is_ok();
    let edge = edge_health_summary(st.observability.edge_metrics_url.as_deref()).await;
    Json(HealthResp { control_plane_ready, edge }).into_response()
}

/// `GET /admin-ui/system` (admin-identity-gated, read-only): host-level info
/// for the machine this control-plane process is actually running on --
/// hostname, kernel, uptime, load average, CPU count, memory, disk (see
/// [`crate::host_info`] for exactly what's read and why). Operator feedback
/// (2026-08-26): the console showed plenty about the *platform's* state
/// (tunnels, traffic, accounts) but nothing about the *box* it runs on.
/// [`crate::host_info::collect`] does blocking file/subprocess I/O, so it
/// runs on `spawn_blocking` -- same convention `admin_ui_add_domain_hostname`
/// already uses for its own (much slower) subprocess call.
async fn admin_ui_system(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = admin_ui_authed(&st, &headers) {
        return resp;
    }
    let disk_path = st.observability.host_info_disk_path.clone();
    match tokio::task::spawn_blocking(move || crate::host_info::collect(disk_path.as_deref())).await {
        Ok(info) => Json(info).into_response(),
        Err(e) => internal_error("admin_ui_system/spawn_blocking", e).into_response(),
    }
}

// ===== end ADR-0025 Decision 6 =====

// ===== ADR-0025 integration pass: dashboard, accounts, audit pages =====
//
// Brand new paths (no prior JSON contract from an earlier phase to preserve), so
// these are plain HTML-only handlers -- no `wants_html` branch needed.

/// `GET /admin-ui/` (admin-identity-gated): the dashboard home -- an at-a-glance
/// health summary (client-fetched from the already-shipped `GET /admin-ui/health`,
/// Observability phase) plus links to every other section.
async fn admin_ui_dashboard(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    let session = match admin_ui_page_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Html(admin_dashboard_page_html(&session)).into_response()
}

fn admin_dashboard_page_html(session: &crate::admin_identity::AdminSession) -> String {
    // ADR-0025 layout pass: KPI grids replace the old plain .kv rows, and the
    // Sections list is now a grid of clickable cards instead of a bare <ul> --
    // that bullet list of six links was the single biggest piece of the
    // operator's "furchtbar strukturiert" (terribly structured) feedback
    // (2026-08-26). Data flow is unchanged: same /admin-ui/health and
    // /admin-ui/system fetches, just building .kpis markup instead of .kv.
    let body = format!(
        r#"<h1>Admin console</h1>
<p class="help">At-a-glance health for the control plane and its edge (ADR-0025).</p>
<div id="health" class="kpis"><div class="kpi help">Loading…</div></div>
<h2>Host system</h2>
<p class="help">The machine this control-plane process is actually running on -- not the platform's own
traffic/tunnel state (that's everywhere else in this console), just the box underneath it.</p>
<div id="hostSystem" class="kpis"><div class="kpi help">Loading…</div></div>
<h2>Sections</h2>
<div class="cards">
 <a class="seccard" href="/admin-ui/traffic"><div class="icon">{icon_traffic}</div><h3>Traffic monitor</h3><p>Relay bytes and transport per tunnel.</p></a>
 <a class="seccard" href="/admin-ui/accounts"><div class="icon">{icon_accounts}</div><h3>Accounts</h3><p>Credit, block/unblock, delete, subdomain quota.</p></a>
 <a class="seccard" href="/admin-ui/domains"><div class="icon">{icon_domains}</div><h3>Domains</h3><p>Onboard a zone, manage hostnames.</p></a>
 <a class="seccard" href="/admin-ui/admins"><div class="icon">{icon_admins}</div><h3>Admins</h3><p>Who can reach this console.</p></a>
 <a class="seccard" href="/admin-ui/certs"><div class="icon">{icon_certs}</div><h3>Certificates</h3><p>Front-door and per-domain cert expiry.</p></a>
 <a class="seccard" href="/admin-ui/audit"><div class="icon">{icon_audit}</div><h3>Audit log</h3><p>Every privileged action, who and when.</p></a>
 <a class="seccard" href="/admin-ui/pricing-preview"><div class="icon">{icon_pricing}</div><h3>Pricing preview</h3><p>Plan comparison + booking-flow preview. Admin-only, not yet public.</p></a>
</div>
<script>
fetch('/admin-ui/health').then(function(r){{return r.ok?r.json():Promise.reject(r.status);}})
 .then(function(h){{
  var edge = h.edge;
  var edgeBadge = !edge.configured ? '<span class="badge warn">not configured</span>'
    : (edge.healthy ? '<span class="badge ok">healthy</span>' : '<span class="badge blocked">unhealthy</span>');
  var stats = '<div class="kpi"><div class="label">Control plane</div><div class="value">' + (h.control_plane_ready ? 'OK' : 'DOWN') + '</div></div>'
   + '<div class="kpi"><div class="label">Edge</div><div class="value" style="font-size:1.1rem">' + edgeBadge + '</div></div>';
  if(edge.active_tunnels != null){{ stats += '<div class="kpi"><div class="label">Active tunnels</div><div class="value">' + edge.active_tunnels + '</div></div>'; }}
  if(edge.active_agents != null){{ stats += '<div class="kpi"><div class="label">Active agents</div><div class="value">' + edge.active_agents + '</div></div>'; }}
  if(edge.detail){{ stats += '<div class="kpi help" style="grid-column:1/-1">' + String(edge.detail).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;') + '</div>'; }}
  document.getElementById('health').innerHTML = stats;
 }})
 .catch(function(s){{ document.getElementById('health').innerHTML = '<div class="kpi msg err">could not load health (' + s + ')</div>'; }});
fetch('/admin-ui/system').then(function(r){{return r.ok?r.json():Promise.reject(r.status);}})
 .then(function(s){{
  function esc(v){{ return String(v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }}
  function gb(bytes){{ return bytes == null ? null : (bytes / (1024*1024*1024)).toFixed(1) + ' GB'; }}
  function fmtUptime(secs){{
   if(secs == null) return '-';
   var d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600), m = Math.floor((secs % 3600) / 60);
   return (d ? d + 'd ' : '') + (h ? h + 'h ' : '') + m + 'm';
  }}
  var memPct = (s.mem_total_bytes && s.mem_available_bytes != null)
   ? Math.round(100 * (s.mem_total_bytes - s.mem_available_bytes) / s.mem_total_bytes) + '% used'
   : null;
  var diskPct = (s.disk_total_bytes && s.disk_available_bytes != null)
   ? Math.round(100 * (s.disk_total_bytes - s.disk_available_bytes) / s.disk_total_bytes) + '% used'
   : null;
  var html = '<div class="kpi"><div class="label">Hostname</div><div class="value" style="font-size:1.1rem">' + esc(s.hostname || '-') + '</div></div>'
   + '<div class="kpi"><div class="label">Kernel</div><div class="value" style="font-size:.95rem">' + esc(s.kernel || '-') + '</div></div>'
   + '<div class="kpi"><div class="label">Host uptime</div><div class="value">' + fmtUptime(s.uptime_seconds) + '</div></div>'
   + '<div class="kpi"><div class="label">CPUs</div><div class="value">' + s.cpu_count + '</div></div>'
   + '<div class="kpi"><div class="label">Load (1/5/15m)</div><div class="value" style="font-size:1.15rem">' + (s.load_avg_1m != null ? s.load_avg_1m.toFixed(2) + ' / ' + s.load_avg_5m.toFixed(2) + ' / ' + s.load_avg_15m.toFixed(2) : '-') + '</div></div>'
   + '<div class="kpi"><div class="label">Memory' + (memPct ? ' (' + memPct + ')' : '') + '</div><div class="value">' + (gb(s.mem_available_bytes) || '-') + '<span class="unit">free of ' + (gb(s.mem_total_bytes) || '-') + '</span></div></div>'
   + '<div class="kpi"><div class="label">Disk' + (diskPct ? ' (' + diskPct + ')' : '') + '</div><div class="value">' + (gb(s.disk_available_bytes) || '-') + '<span class="unit">free of ' + (gb(s.disk_total_bytes) || '-') + ' -- ' + esc(s.disk_mount || s.disk_path_checked) + '</span></div></div>';
  document.getElementById('hostSystem').innerHTML = html;
 }})
 .catch(function(s){{ document.getElementById('hostSystem').innerHTML = '<div class="kpi msg err">could not load host system info (' + s + ')</div>'; }});
</script>"#,
        icon_traffic = ICON_TRAFFIC,
        icon_accounts = ICON_ACCOUNTS,
        icon_domains = ICON_DOMAINS,
        icon_admins = ICON_ADMINS,
        icon_certs = ICON_CERTS,
        icon_audit = ICON_AUDIT,
        icon_pricing = ICON_PRICING,
    );
    admin_page("dashboard", session, &body)
}

/// `GET /admin-ui/pricing-preview` (admin-identity-gated): the confidential plan/
/// pricing model's preview -- a plan comparison table plus a non-functional
/// "booking flow" mockup, so scimbe can see how a future customer-facing plan
/// page and checkout would look before deciding to launch it for real. The real
/// €/Credit numbers are never committed to this repo (see `crate::pricing`'s doc
/// comment) -- this handler only reads them at request time from the process
/// environment (`docker/deploy/.env.pricing` on the live deployment, unset in
/// every CI run and fresh clone).
async fn admin_ui_pricing_preview(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    let session = match admin_ui_page_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Html(admin_pricing_preview_page_html(&session, &crate::pricing::PricingConfig::from_env())).into_response()
}

fn admin_pricing_preview_page_html(session: &crate::admin_identity::AdminSession, cfg: &crate::pricing::PricingConfig) -> String {
    if !cfg.is_configured() {
        let body = r#"<h1>Pricing preview</h1>
<p class="help">This deployment has no <code>docker/deploy/.env.pricing</code> configured, so
there is nothing to preview yet. The pricing <em>mechanism</em> (this page, the plan-comparison
rendering, the booking-flow mockup below) is ordinary committed code -- the actual €/Credit rates
are deliberately kept out of the repository entirely and only ever exist in that one
git-ignored file, created directly on the server from your own local copy of the model. See
<code>docker/deploy/.env.pricing.example</code> for every variable name this page reads.</p>"#;
        return admin_page("pricing", session, body);
    }

    let fmt_cents = |c: u32| crate::pricing::gross_price_label(c, cfg.vat_mode);
    let cell = |v: Option<String>| v.unwrap_or_else(|| r#"<span class="help">-</span>"#.to_string());

    let mut plans: Vec<serde_json::Value> = Vec::new();
    let mut cols = String::new();
    // Free is always the first column -- it's not an Option<PaidTier>, it always exists.
    cols.push_str(&format!(
        r#"<th>Free</th>"#
    ));
    plans.push(serde_json::json!({
        "name": "Free",
        "price": "0 €/month",
        "credits": "-",
        "tunnels": cfg.free.tunnels.map(|t| t.to_string()).unwrap_or_else(|| "-".to_string()),
        "relay": format!("{} GB/month", cfg.free.relay_free_gb.map(|g| g.to_string()).unwrap_or_else(|| "-".to_string())),
    }));
    let tiers: [(&str, &Option<crate::pricing::PaidTier>); 4] =
        [("Starter", &cfg.starter), ("Medium", &cfg.medium), ("Pro", &cfg.pro), ("Business", &cfg.business)];
    for (name, tier) in tiers {
        let Some(t) = tier else { continue };
        cols.push_str(&format!("<th>{}</th>", escape(name)));
        let price = match (t.price_cents, &t.note) {
            (Some(c), _) => fmt_cents(c),
            (None, Some(note)) => escape(note),
            (None, None) => "-".to_string(),
        };
        // `name`/`price` reach the page through `innerHTML`, so they stay HTML-escaped (the
        // note already is); the JSON encoding itself is done by serde_json.
        plans.push(serde_json::json!({
            "name": escape(name),
            "price": price.replace('"', "&quot;"),
            "credits": t.credits.map(|c| c.to_string()).unwrap_or_else(|| "-".to_string()),
            "tunnels": t.tunnels.map(|n| n.to_string()).unwrap_or_else(|| "-".to_string()),
            "relay": format!("{} GB/month", t.relay_free_gb.map(|g| g.to_string()).unwrap_or_else(|| "-".to_string())),
        }));
    }
    let plans_js = crate::portal::json_for_script(&plans);

    let mut rows = String::new();
    rows.push_str(&format!(
        "<tr><td>Price</td><td>0 €</td>{}</tr>",
        tiers
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .map(|t| format!(
                "<td>{}</td>",
                match (t.price_cents, &t.note) {
                    (Some(c), _) => fmt_cents(c),
                    (None, Some(n)) => escape(n),
                    (None, None) => "-".to_string(),
                }
            ))
            .collect::<String>()
    ));
    rows.push_str(&format!(
        "<tr><td>Monthly credits</td><td>-</td>{}</tr>",
        tiers
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .map(|t| format!("<td>{}</td>", cell(t.credits.map(|c| c.to_string()))))
            .collect::<String>()
    ));
    rows.push_str(&format!(
        "<tr><td>Tunnels</td><td>{}</td>{}</tr>",
        cell(cfg.free.tunnels.map(|t| t.to_string())),
        tiers
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .map(|t| format!("<td>{}</td>", cell(t.tunnels.map(|n| n.to_string()))))
            .collect::<String>()
    ));
    rows.push_str(&format!(
        "<tr><td>Relay free quota</td><td>{}</td>{}</tr>",
        cell(cfg.free.relay_free_gb.map(|g| format!("{g} GB/month"))),
        tiers
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .map(|t| format!("<td>{}</td>", cell(t.relay_free_gb.map(|g| format!("{g} GB/month")))))
            .collect::<String>()
    ));
    // Presentation review finding: "credits" appeared as bare numbers with no
    // unit or worked example, and the AI features they actually pay for were
    // never named anywhere on the page -- both fixed by naming the real rates
    // (already flowing through `cfg`, no numbers of this function's own) as
    // their own rows, not just a bundle size.
    let standard_ai_note = cell(cfg.standard_ai_credits_per_1k_tokens.map(|c| format!("{c} Credits / 1,000 tokens")));
    let whisper_note = cell(cfg.standard_stt_credits_per_minute.map(|c| format!("{c} Credits / minute")));

    let body = format!(
        r#"<h1>Pricing preview</h1>
<p class="help">Admin-only preview of the plan/pricing model -- not shown to real customers yet.
The real numbers live only in this server's <code>docker/deploy/.env.pricing</code>, never
committed. This page is the mechanism only; add <code>workflow-maintainer@gmail.com</code> as an
admin (via the Admins page) to give them the same view.</p>

<div class="card" style="margin-bottom:1.2rem">
 <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem">
  <strong data-lang="de">Vorschau der Kunden-Ansprache</strong><strong data-lang="en" style="display:none">Customer-facing copy preview</strong>
  <div>
   <button class="sec" data-set-lang="de" onclick="return setPageLang('de')">Deutsch</button>
   <button class="sec" data-set-lang="en" onclick="return setPageLang('en')">English</button>
  </div>
 </div>
 <p data-lang="de">Kein Wettbewerber (ngrok, Cloudflare Tunnel, Tailscale) kann Ihren Tunnel-Traffic
  strukturell mitlesen -- Sie können es auch nicht, wir strukturell erst recht nicht (Noise-verschlüsselt
  Ende-zu-Ende). Standard-KI läuft auf eigener, EU-gehosteter Infrastruktur -- Ihre Daten verlassen nie
  unsere Server, kein Auftragsverarbeitungsvertrag mit Dritten nötig.</p>
 <p data-lang="en" style="display:none">No competitor (ngrok, Cloudflare Tunnel, Tailscale) can structurally
  read your tunnel traffic -- Noise-encrypted end to end. Standard AI runs on our own, EU-hosted
  infrastructure -- your data never leaves our servers, no third-party data processing agreement needed.</p>
</div>

<div class="card" style="margin-bottom:1.2rem">
 <strong data-lang="de">Was sind Credits?</strong><strong data-lang="en" style="display:none">What are Credits?</strong>
 <p data-lang="de">Credits sind die Nutzungswährung dieser Plattform -- sie decken KI-Chat-Anfragen
  (Standard-KI, selbst gehostet), Sprachtranskription (Whisper) und Relay-Bandbreite oberhalb des
  Freikontingents ab. Jeder Plan enthält ein monatliches Credit-Guthaben; verbrauchte Credits werden
  nach echter Nutzung abgerechnet, nicht pauschal.</p>
 <p data-lang="en" style="display:none">Credits are this platform's usage currency -- they cover AI chat
  requests (Standard AI, self-hosted), speech transcription (Whisper), and relay bandwidth above the free
  quota. Every plan includes a monthly credit allotment; credits are spent against real usage, not a flat
  fee.</p>
 <div class="kv"><div>Standard-KI (Chat)</div><div>{standard_ai_note}</div></div>
 <div class="kv"><div>Whisper (Transkription)</div><div>{whisper_note}</div></div>
</div>

<div class="tablewrap"><table class="data">
<thead><tr><th></th>{cols}</tr></thead>
<tbody>{rows}</tbody>
</table></div>

<h2 data-lang="de">Buchprozess-Vorschau</h2><h2 data-lang="en" style="display:none">Booking flow preview</h2>
<p class="help" data-lang="de">Ein nicht-funktionaler Entwurf dessen, was ein Kunde sehen würde -- Plan
 auswählen für die Vorschau. Hier ist noch nichts an ein echtes Zahlungssystem angebunden.</p>
<p class="help" data-lang="en" style="display:none">A non-functional mockup of what a customer would
 see -- pick a plan below to preview the review screen. Nothing here is wired to real billing yet.</p>
<div id="bookingPicker" class="cards"></div>
<div id="bookingReview" style="display:none" class="card" style="max-width:28rem">
 <h3 id="reviewPlanName"></h3>
 <div class="kv"><div>Price</div><div id="reviewPrice"></div></div>
 <div class="kv"><div>Monthly credits</div><div id="reviewCredits"></div></div>
 <div class="kv"><div>Tunnels</div><div id="reviewTunnels"></div></div>
 <div class="kv"><div>Relay free quota</div><div id="reviewRelay"></div></div>
 <p class="help" style="margin-top:1rem"><strong>Preview only</strong> -- not wired to real billing yet.</p>
 <button class="sec" disabled title="Preview only">Book now</button>
 <button class="sec" onclick="document.getElementById('bookingReview').style.display='none'">Back</button>
</div>
<script>
function setPageLang(lang){{
 document.querySelectorAll('[data-lang]').forEach(function(el){{
  el.style.display = (el.getAttribute('data-lang') === lang) ? '' : 'none';
 }});
 try {{ localStorage.setItem('ct-pricing-preview-lang', lang); }} catch (e) {{}}
 return false;
}}
(function(){{
 var saved = null;
 try {{ saved = localStorage.getItem('ct-pricing-preview-lang'); }} catch (e) {{}}
 setPageLang(saved === 'en' ? 'en' : 'de');
}})();
var PLANS = {plans_js};
(function(){{
 var picker = document.getElementById('bookingPicker');
 PLANS.forEach(function(p, i){{
  var a = document.createElement('a');
  a.className = 'seccard';
  a.href = '#';
  a.innerHTML = '<h3>' + p.name + '</h3><p>' + p.price + '</p>';
  a.onclick = function(ev){{
   ev.preventDefault();
   document.getElementById('reviewPlanName').textContent = p.name;
   document.getElementById('reviewPrice').textContent = p.price;
   document.getElementById('reviewCredits').textContent = p.credits;
   document.getElementById('reviewTunnels').textContent = p.tunnels;
   document.getElementById('reviewRelay').textContent = p.relay;
   document.getElementById('bookingReview').style.display = 'block';
   return false;
  }};
  picker.appendChild(a);
 }});
}})();
</script>"#,
        cols = cols,
        rows = rows,
        plans_js = plans_js,
        standard_ai_note = standard_ai_note,
        whisper_note = whisper_note,
    );
    admin_page("pricing", session, &body)
}

#[derive(Deserialize)]
struct AccountsPageQuery {
    q: Option<String>,
}

/// `GET /admin-ui/accounts?q=<substring>` (admin-identity-gated): account list +
/// search, wired to the Account Ops phase's per-subject routes. `q` filters by a
/// case-insensitive substring of either the subject or the account id (hex) --
/// server-side, so it works with JS disabled and never ships the full account list
/// to the client just to filter it there.
///
/// The listing itself ([`crate::storage::SqliteLedger::list_accounts`]) is new in
/// this integration pass: the Account Ops phase shipped per-subject credit/block/
/// delete/max-tunnels routes but never a bulk listing to find a subject from in the
/// first place, which this page needs to exist at all -- see this session's final
/// report for why that's flagged as a gap rather than silently worked around.
async fn admin_ui_accounts_page(State(st): State<AdminUiState>, headers: HeaderMap, Query(q): Query<AccountsPageQuery>) -> Response {
    let session = match admin_ui_page_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let rows = match st.ledger.list_accounts() {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_accounts_page/list_accounts", e).into_response(),
    };
    // Resolve every row's email live via Keycloak (see ObservabilityConfig::
    // keycloak_admin's doc for why this isn't a ledger column). Concurrent,
    // not sequential -- same join_all shape edge_tunnel_status_bulk already
    // uses for its own N-calls-per-page-render scrape. A failed/missing
    // lookup for one subject just leaves it out of `emails` (rendered as "-",
    // never blocks the rest of the page).
    let emails: std::collections::HashMap<String, String> = match &st.observability.keycloak_admin {
        Some(cfg) => {
            let client = keycloak_admin_http_client();
            futures::future::join_all(rows.iter().map(|r| {
                let subject = r.subject.clone();
                let client = client.clone();
                async move {
                    let email = crate::keycloak_admin::get_user_email(&client, cfg, &subject).await.ok().flatten();
                    (subject, email)
                }
            }))
            .await
            .into_iter()
            .filter_map(|(s, e)| e.map(|e| (s, e)))
            .collect()
        }
        None => std::collections::HashMap::new(),
    };
    let query = q.q.unwrap_or_default();
    let filter = query.trim().to_ascii_lowercase();
    let filtered: Vec<_> = if filter.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|r| {
                r.subject.to_ascii_lowercase().contains(&filter)
                    || r.account_hex.contains(&filter)
                    || emails.get(&r.subject).map(|e| e.to_ascii_lowercase().contains(&filter)).unwrap_or(false)
            })
            .collect()
    };
    Html(admin_accounts_page_html(&session, &filtered, query.trim(), &emails)).into_response()
}

fn admin_accounts_page_html(
    session: &crate::admin_identity::AdminSession,
    rows: &[crate::storage::AccountSummaryRow],
    query: &str,
    emails: &std::collections::HashMap<String, String>,
) -> String {
    let mut table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>Subject</th><th>Email</th><th>Account id</th><th class="num">Balance</th><th>State</th><th>Plan</th><th class="num">Max tunnels</th><th class="num">Max channels</th><th>Signup device</th><th>Actions</th></tr></thead><tbody>"#,
    );
    if rows.is_empty() {
        table.push_str(r#"<tr><td colspan="10" class="help">No accounts match.</td></tr>"#);
    }
    for r in rows {
        let state_badge = if r.blocked { r#"<span class="badge blocked">blocked</span>"# } else { r#"<span class="badge ok">active</span>"# };
        let block_label = if r.blocked { "Unblock" } else { "Block" };
        let email = emails.get(&r.subject).map(|e| escape(e)).unwrap_or_else(|| r#"<span class="help">-</span>"#.to_string());
        // Anti-abuse (repeat free-account creation, `ct-agent signup`): only accounts
        // created via that path carry a fingerprint at all -- everything else (portal
        // browser signup, admin-provisioned tenants) shows "-" and gets no Clear button,
        // since there's nothing to clear.
        let device_cell = match &r.device_fingerprint {
            Some(fp) => format!(
                r#"<code style="word-break:break-all" title="{full}">{short}…</code>
 <button class="sec" data-subject="{subject}" onclick="return clearDeviceFingerprint(event)">Clear</button>"#,
                full = escape(fp),
                short = escape(&fp.chars().take(12).collect::<String>()),
                subject = escape(&r.subject),
            ),
            None => r#"<span class="help">-</span>"#.to_string(),
        };
        let plan_value = r.plan.as_deref().unwrap_or("");
        let plan_option = |value: &str, label: &str| {
            let selected = if plan_value == value { " selected" } else { "" };
            format!(r#"<option value="{value}"{selected}>{label}</option>"#)
        };
        let plan_options = format!(
            "{}{}{}{}{}",
            plan_option("", "Free"),
            plan_option("starter", "Starter"),
            plan_option("medium", "Medium"),
            plan_option("pro", "Pro"),
            plan_option("business", "Business"),
        );
        table.push_str(&format!(
            r#"<tr>
<td>{subject}</td>
<td>{email}</td>
<td><code style="word-break:break-all">{account}</code></td>
<td class="num">{balance}</td>
<td>{state_badge}</td>
<td>
 <form class="inline" data-subject="{subject}" onsubmit="return setPlan(event)">
  <select name="plan">{plan_options}</select>
  <button type="submit" class="sec">Set</button>
 </form>
</td>
<td class="num">{max_tunnels}</td>
<td class="num">{max_channels}</td>
<td>{device_cell}</td>
<td><div style="display:flex;flex-wrap:wrap;gap:.35rem;align-items:center">
 <form class="inline" data-subject="{subject}" onsubmit="return creditAccount(event)">
  <input type="number" name="amount" min="1" value="100" style="width:5rem">
  <button type="submit" class="sec">Credit</button>
 </form>
 <button class="sec" data-subject="{subject}" data-blocked="{blocked_flag}" onclick="return toggleBlock(event)">{block_label}</button>
 <form class="inline" data-subject="{subject}" onsubmit="return setMaxTunnels(event)">
  <input type="number" name="max" min="1" value="{max_tunnels}" style="width:4rem">
  <button type="submit" class="sec">Set tunnel quota</button>
 </form>
 <form class="inline" data-subject="{subject}" onsubmit="return setMaxChannels(event)">
  <input type="number" name="max" min="1" value="{max_channels}" style="width:4rem">
  <button type="submit" class="sec">Set channel quota</button>
 </form>
 <button class="danger" data-subject="{subject}" onclick="return deleteAccount(event)">Delete</button>
</div></td>
</tr>"#,
            subject = escape(&r.subject),
            email = email,
            account = escape(&r.account_hex),
            balance = r.balance,
            state_badge = state_badge,
            plan_options = plan_options,
            max_tunnels = r.max_tunnels,
            max_channels = r.max_channels,
            device_cell = device_cell,
            blocked_flag = r.blocked,
            block_label = block_label,
        ));
    }
    table.push_str("</tbody></table></div>");

    let body = format!(
        r#"<h1>Accounts</h1>
<p class="help">Every subject with an account, its credit balance, block state, and
tunnel-creation quota. Credit grants call the same durable ledger a payment webhook
credits -- this IS the admin top-up, not a separate mechanism. Email is resolved live
from Keycloak (not stored in the ledger itself) -- shows "-" for a subject whose
Keycloak account no longer exists, or if this deployment has no Keycloak admin API
configured at all.</p>
<form method="get" action="/admin-ui/accounts" class="search-form">
 <label>Search by subject, email, or account id <input type="text" name="q" value="{query}" placeholder="alice@example.com"></label>
 <button type="submit" class="sec">Search</button>
</form>
{table}
<script>
function creditAccount(ev){{
 ev.preventDefault();
 var form = ev.target;
 var subject = form.getAttribute('data-subject');
 var amount = parseInt(form.amount.value, 10);
 if(!amount || amount < 1) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/credit', {{amount: amount}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('credit failed: ' + e.message); }});
 return false;
}}
function toggleBlock(ev){{
 ev.preventDefault();
 var btn = ev.target;
 var subject = btn.getAttribute('data-subject');
 var blocked = btn.getAttribute('data-blocked') === 'true';
 var action = blocked ? 'unblock' : 'block';
 if(action === 'block' && !window.confirm('Block ' + subject + '? This refuses new credit-gated issuance and self-service tunnel creation for this account.')) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/' + action)
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert(action + ' failed: ' + e.message); }});
 return false;
}}
function setPlan(ev){{
 ev.preventDefault();
 var form = ev.target;
 var subject = form.getAttribute('data-subject');
 var plan = form.plan.value;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/plan', {{plan: plan}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('plan update failed: ' + e.message); }});
 return false;
}}
function setMaxTunnels(ev){{
 ev.preventDefault();
 var form = ev.target;
 var subject = form.getAttribute('data-subject');
 var max = parseInt(form.max.value, 10);
 if(!max || max < 1) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/max-tunnels', {{max: max}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('quota update failed: ' + e.message); }});
 return false;
}}
function setMaxChannels(ev){{
 ev.preventDefault();
 var form = ev.target;
 var subject = form.getAttribute('data-subject');
 var max = parseInt(form.max.value, 10);
 if(!max || max < 1) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/max-channels', {{max: max}})
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('quota update failed: ' + e.message); }});
 return false;
}}
function deleteAccount(ev){{
 ev.preventDefault();
 var subject = ev.target.getAttribute('data-subject');
 if(!window.confirm('Permanently delete ' + subject + '? This revokes every tunnel and deletes every channel, topology, network, and pipeline this account owns, plus the ledger row itself. This cannot be undone.')) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/delete')
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('delete failed: ' + e.message); }});
 return false;
}}
function clearDeviceFingerprint(ev){{
 ev.preventDefault();
 var subject = ev.target.getAttribute('data-subject');
 if(!window.confirm('Clear the signup-device fingerprint for ' + subject + '? Only do this after reviewing a real reset request -- it frees one slot under that device\'s free-account cap.')) return false;
 adminApi('POST', '/admin-ui/accounts/' + encodeURIComponent(subject) + '/clear-device-fingerprint')
  .then(function(){{ location.reload(); }})
  .catch(function(e){{ window.alert('clear failed: ' + e.message); }});
 return false;
}}
</script>"#,
        query = escape(query),
        table = table,
    );
    admin_page("accounts", session, &body)
}

/// `GET /admin-ui/audit` (admin-identity-gated): the most recent admin-audit-log
/// entries (Foundation phase's `audit_log::SqliteAuditLog::recent`) -- who did
/// what, to what, and when. Any verified admin may view this (mirrors
/// `admin_ui_list_admins`'s "viewing isn't itself a privileged mutation" posture);
/// only the actions themselves are privileged, not reading the record of them.
async fn admin_ui_audit_page(State(st): State<AdminUiState>, headers: HeaderMap) -> Response {
    let session = match admin_ui_page_authed(&st, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let entries = match st.audit.recent(200) {
        Ok(v) => v,
        Err(e) => return internal_error("admin_ui_audit_page/recent", e).into_response(),
    };
    Html(admin_audit_page_html(&session, &entries)).into_response()
}

fn admin_audit_page_html(session: &crate::admin_identity::AdminSession, entries: &[crate::audit_log::AuditLogEntry]) -> String {
    let mut table = String::from(
        r#"<div class="tablewrap"><table class="data"><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>"#,
    );
    if entries.is_empty() {
        table.push_str(r#"<tr><td colspan="5" class="help">No admin actions recorded yet.</td></tr>"#);
    }
    for e in entries {
        table.push_str(&format!(
            r#"<tr><td data-sort="{at}"><span data-ts="{at}">{at}</span></td><td>{actor}</td><td><code>{action}</code></td><td>{target}</td><td class="help">{detail}</td></tr>"#,
            at = e.at,
            actor = escape(&e.actor_email),
            action = escape(&e.action),
            target = e.target.as_deref().map(escape).unwrap_or_else(|| "-".to_string()),
            detail = e.detail.as_deref().map(escape).unwrap_or_default(),
        ));
    }
    table.push_str("</tbody></table></div>");
    let body = format!(
        r#"<h1>Audit log</h1>
<p class="help">Every privileged admin action recorded immutably -- actor, action, target, and
detail (ADR-0025 Decision 6). The most recent {count} entries, newest first.</p>
{table}"#,
        count = entries.len(),
        table = table,
    );
    admin_page("audit", session, &body)
}

// ===== end ADR-0025 integration pass: dashboard, accounts, audit pages =====

// ===== end ADR-0025 `/admin-ui/*` =====

/// A new tunnel from the create form. #439 follow-up: linked from the UI
/// (`tunnels_html`'s create-another-tunnel form) whenever the caller's owned
/// tunnel count is under their account's real `max_tunnels` — see
/// [`tunnels_page`]. Server-side enforcement (`create_tunnel`'s own
/// owned-count-vs-limit check) stays authoritative either way, so a direct
/// POST past a stale/cached page is still rejected.
#[derive(Deserialize)]
struct CreateTunnelForm {
    name: String,
    /// ADR-0030: a checked box (any value): the hostname is a ct-wrap web application host,
    /// its key origin is claimed with it.
    wrap_web: Option<String>,
}

/// Derive a DNS-safe label from a free-form name: lowercase, alphanumeric and
/// hyphens only, collapsed/trimmed, falling back to `"tunnel"` if empty.
fn dns_label_from(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let trimmed = if trimmed.is_empty() { "tunnel" } else { trimmed };
    trimmed.chars().take(40).collect()
}

/// A short, stable, non-choosable per-account suffix (8 hex chars / 4 bytes of
/// SHA-256(subject)) — the "unique user id" half of the Standard tier's
/// auto-assigned hostname `<name>-<user-id>.<zone>` (see the landing page's
/// subdomain-policy step and the /publish onboarding). 4 bytes (~4 billion
/// values) keeps collisions negligible at real scale — 2 bytes (65536 values)
/// was fine for a demo but not for production: the birthday paradox makes a
/// collision likely well under a thousand accounts.
fn account_suffix(subject: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(subject.as_bytes());
    hex(&digest[..4])
}

/// Standard tier: the public hostname is always auto-assigned from the tunnel
/// name + the caller's account suffix — never user-chosen. Custom/vanity
/// hostnames are a planned paid tier.
fn auto_hostname(zone: &str, name: &str, subject: &str) -> String {
    format!("{}-{}.{}", dns_label_from(name), account_suffix(subject), zone)
}

/// `GET /portal/tunnels` (#27): the caller's tunnel(s). Standard tier: exactly
/// one tunnel per account by default, auto-provisioned right here on first
/// view (with an auto-assigned hostname when DNS is configured) — see the
/// tunnel's Install link for its tokens. #439 follow-up: an account's real
/// `max_tunnels` (default 1, admin-raisable via `POST
/// /admin/accounts/:subject/max-tunnels`) governs whether [`tunnels_html`]'s
/// create-another-tunnel form is real/enabled or disabled-with-quota-copy —
/// custom/vanity hostnames stay a planned paid tier either way (see
/// [`auto_hostname`]).
/// Live per-tunnel status pulled from the edge's `GET /admin/tunnel-status/:token`
/// (`crates/edge/src/admin.rs`) -- monitoring feature v1's connection flag
/// plus the byte-counter follow-up (both 2026-08-01).
#[derive(Deserialize, Clone, Copy)]
struct EdgeTunnelStatus {
    connected: bool,
    #[serde(default)]
    bytes_received: u64,
    #[serde(default)]
    bytes_sent: u64,
}

/// Monitoring feature: `routing_token_hex`'s live status, queried from the edge.
/// Best-effort like [`tunnels_page`]'s existing admission lookup: `None` when
/// `edge_admin` isn't configured or the call fails, so a transient edge/network
/// hiccup just omits the badge rather than failing the whole page. `routing_token`
/// is server-side-only (never rendered) but the edge call itself needs it in the
/// URL path, same trust boundary as every other edge-admin call this file already
/// makes.
async fn edge_tunnel_status(st: &ApiState, routing_token_hex: &str) -> Option<EdgeTunnelStatus> {
    let edge = st.edge_admin.as_ref()?;
    // #936: token in the `x-ct-routing-token` header, not the URL (URL-form fallback only
    // against an edge that predates the header route -- tunnel-status never 404s itself).
    let resp = crate::edge_admin_route::send_edge_admin(
        &edge_admin_http_client(),
        reqwest::Method::GET,
        &edge.url,
        "/admin/tunnel-status",
        routing_token_hex,
        edge.token.as_ref(),
        &[],
        true,
    )
    .await
    .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<EdgeTunnelStatus>().await.ok()
}

/// #776: how many sessions the tunnels page asks the edge for per tunnel -- a card is a
/// glance, not an audit log, and the page already makes one edge call per tunnel for
/// the status badge; this bounds the second one's payload.
const TUNNEL_HISTORY_SESSIONS: usize = 10;

/// #776: a tunnel's connection history as the edge's `GET /internal/tunnel/history/
/// :token_hex?limit=N` (`crates/edge/src/admin.rs`) reports it -- uptime percentages
/// over three windows plus the newest-first session rows. `open` is the edge's own
/// "a session is currently open" flag; the per-row `disconnected_at: None` is what the
/// table itself renders as "open", the flag only steers the empty-table wording.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
struct EdgeTunnelHistory {
    #[serde(default)]
    open: bool,
    #[serde(default)]
    uptime: EdgeUptime,
    #[serde(default)]
    sessions: Vec<EdgeSessionRow>,
}

/// #776: uptime percentages (0..=100) over the edge's 24 h / 7 d / 30 d windows.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq)]
struct EdgeUptime {
    #[serde(default)]
    h24: f64,
    #[serde(default)]
    d7: f64,
    #[serde(default)]
    d30: f64,
}

/// #776: one session row of [`EdgeTunnelHistory`]. Timestamps are unix seconds;
/// `disconnected_at`/`reason` are `None` for the session still running.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
struct EdgeSessionRow {
    #[serde(default)]
    transport: String,
    #[serde(default)]
    connected_at: i64,
    #[serde(default)]
    disconnected_at: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    bytes_in: u64,
    #[serde(default)]
    bytes_out: u64,
}

/// #776: `routing_token_hex`'s connection history (newest `limit` sessions), queried
/// from the edge. Same fail-open contract as [`edge_tunnel_status`]: `None` when
/// `edge_admin` isn't configured, the call fails or times out, or the edge answers
/// non-2xx -- including the 404 an edge with history disabled (or an older edge
/// without the route) returns -- so the card simply has no history block rather than
/// a misleading empty one. Bounded by [`edge_presence_http_client`]'s 2 s timeout, not
/// the general admin client's: the page renders one such call per tunnel and must not
/// let a slow edge turn into a slow page.
async fn edge_tunnel_history(st: &ApiState, routing_token_hex: &str, limit: usize) -> Option<EdgeTunnelHistory> {
    let edge = st.edge_admin.as_ref()?;
    // #936: token in the `x-ct-routing-token` header, not the URL. No URL-form fallback:
    // this route answers 404 itself when the history store is disabled, so a 404 can't be
    // told from an old edge -- it fails open as documented above.
    let resp = crate::edge_admin_route::send_edge_admin(
        &edge_presence_http_client(),
        reqwest::Method::GET,
        &edge.url,
        "/internal/tunnel/history",
        routing_token_hex,
        edge.token.as_ref(),
        &[("limit", limit.to_string())],
        false,
    )
    .await
    .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<EdgeTunnelHistory>().await.ok()
}

/// #763: the edge's answer to "is anybody serving this bridge's channel?", rendered on
/// each Agent-bridges card as "Sidecar: serving (seen N s ago)" / "Sidecar: not
/// connected". `None` (see [`edge_bridge_presence`]) means the edge could not be asked,
/// which renders exactly as before this field existed -- fail open, never "not
/// connected" on a transient edge hiccup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BridgePresence {
    /// Some member OTHER than this deployment's own bridge holder was parked on the
    /// channel within the edge's serving window (`parked_now` on the wire).
    serving: bool,
    /// The freshest such member's age in seconds, when any was seen at all.
    last_seen_secs_ago: Option<u64>,
}

/// One row of the edge's `GET /internal/channel/presence/:channel_hex` (#763,
/// `crates/edge/src/admin.rs`).
#[derive(Deserialize)]
struct EdgePresenceHolder {
    holder: String,
    parked_now: bool,
    last_seen_secs_ago: u64,
}

#[derive(Deserialize)]
struct EdgePresenceList {
    holders: Vec<EdgePresenceHolder>,
}

/// #763: the presence client's own, tighter timeout. The card's whole point is to
/// spare the owner a 45 s dead dial, so its lookup must never itself become a
/// noticeable wait: 2 s, then fail open (the edge answers this from memory, so a real
/// answer takes milliseconds).
fn edge_presence_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| edge_admin_http_client_with(std::time::Duration::from_secs(2))).clone()
}

/// #763: ask the edge who is parked on the channel of the stored bridge `grant_hex`,
/// excluding this deployment's own bridge holder. The grant stored per tunnel binds the
/// PORTAL's holder (it is the grant the owner minted FOR this deployment), so the
/// serving sidecar's own holder is not derivable from it -- hence the list form and
/// the "anyone else" rule, rather than a `(channel, holder)` point lookup.
///
/// Best-effort like [`edge_tunnel_status`]: `None` when `edge_admin`/`bridge` isn't
/// configured, the grant doesn't decode, or the edge doesn't answer (including an
/// older edge without this route -- a 404 fails open too), bounded by
/// [`edge_presence_http_client`]'s timeout.
async fn edge_bridge_presence(st: &ApiState, grant_hex: &str) -> Option<BridgePresence> {
    let edge = st.edge_admin.as_ref()?;
    let own_holder_hex = hex_encode(&st.bridge.as_ref()?.holder.verifying_key().to_bytes());
    let grant = ct_common::channel::SignedChannelGrant::decode(&hex_decode(grant_hex.trim())?).ok()?;
    let channel_hex = hex_encode(&grant.grant.channel.0);
    let endpoint = format!("{}/internal/channel/presence/{channel_hex}", edge.url.trim_end_matches('/'));
    let resp = edge_presence_http_client()
        .get(&endpoint)
        .header("x-ct-admin-token", edge.token.as_ref())
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let list = resp.json::<EdgePresenceList>().await.ok()?;
    let others: Vec<&EdgePresenceHolder> =
        list.holders.iter().filter(|h| !h.holder.eq_ignore_ascii_case(&own_holder_hex)).collect();
    Some(BridgePresence {
        serving: others.iter().any(|h| h.parked_now),
        last_seen_secs_ago: others.iter().map(|h| h.last_seen_secs_ago).min(),
    })
}

/// #763: this deployment's bridge Noise pubkey, hex -- the value a tunnel owner's
/// sidecar must carry as `CT_CHANNEL_BRIDGE_PEER`. One derivation for the page header,
/// the not-connected card and the failed-call page, so they can never disagree.
fn bridge_noise_hex(bridge: &BridgeDialer) -> String {
    hex_encode(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(bridge.noise_private)).as_bytes())
}

/// #763: the exact command that starts the missing sidecar, as a copyable block. Shown
/// wherever the portal has just learned nobody serves the channel (the card, and the
/// result page of a `NoPeer`/`TimedOut` call).
fn bridge_serve_command_html(noise_hex: &str) -> String {
    format!(
        r#"<pre><code>CT_CHANNEL_BRIDGE_PEER={noise_hex} ct-agent channel --serve</code></pre>
<p class="help">Run this on the host of this tunnel's agent (with that agent's usual channel
environment -- its own channel id and <code>CT_CHANNEL_GRANT</code>). The sidecar re-parks on the
edge every 30 s; this page picks it up on the next reload.</p>"#
    )
}

async fn tunnels_page(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let subject = claims.subject;
    let owns_one = match st.tunnels.list_authorized_for_subject(&subject) {
        Ok(rows) => rows.iter().any(|(_, owned)| *owned),
        Err(e) => return internal_error("tunnels_page/list(owns_one)", e).into_response(),
    };
    if !owns_one {
        provision_tunnel(&st, &subject, "site").await;
    }
    // #439 follow-up (operator instruction): the "create another tunnel" form
    // must reflect the account's REAL quota (owned-tunnel count vs. its real
    // max_tunnels, admin-raisable via POST /admin/accounts/:subject/max-tunnels)
    // instead of always being hard-disabled -- so a revoke really does free up
    // a slot for self-service creation. Same account/limit lookup create_tunnel
    // itself already gates on.
    let account = match st.ledger.account_for_subject(&subject) {
        Ok(a) => a,
        Err(e) => return internal_error("tunnels_page/account_for_subject", e).into_response(),
    };
    let max_tunnels = match st.ledger.max_tunnels(&account) {
        Ok(m) => m,
        Err(e) => return internal_error("tunnels_page/max_tunnels", e).into_response(),
    };
    // Share (`/portal/tunnels/:id/grants`) is a Business-plan feature -- see
    // `tunnels_html`'s own doc comment on `share_action`. Best-effort like every
    // other per-request lookup here: a transient DB error just falls back to
    // "not Business", the safe (more restrictive) direction.
    let is_business_plan = st.ledger.plan(&account).ok().flatten().as_deref() == Some("business");
    match st.tunnels.list_authorized_for_subject(&subject) {
        Ok(tunnels) => {
            // #233/#437: fetch each hostname's Rot/Gelb/Grün admission state, and
            // (monitoring v1) its live connection status, alongside its tunnel row
            // -- best-effort per-row (a lookup failure just omits that row's badge
            // rather than failing the whole page, matching this handler's existing
            // tolerance for partial data). Every store lookup is now batched into
            // one query regardless of row count (the admission lookup already was,
            // #351); `edge_tunnel_status`'s HTTP scrape runs concurrently via
            // `join_all` instead of one sequential await per row.
            let hostnames: Vec<&str> =
                tunnels.iter().filter_map(|(t, _)| t.hostname.as_deref()).collect();
            let admissions = st.tunnels.cert_admission_for_hostnames(&hostnames).unwrap_or_default();
            let tunnel_ids: Vec<&str> = tunnels.iter().map(|(t, _)| t.id.as_str()).collect();
            let require_logins = st.tunnels.require_login_batch(&subject, &tunnel_ids).unwrap_or_default();
            let allow_and_pending = st.tunnels.allowlist_and_pending_batch(&subject, &tunnel_ids).unwrap_or_default();
            let topology_links = st.tunnels.topology_link_batch(&subject, &tunnel_ids).unwrap_or_default();
            let rest_bridge_modes = st.tunnels.rest_bridge_mode_batch(&subject, &tunnel_ids).unwrap_or_default();
            // #777: the per-tunnel dead-man alert blocks, pre-rendered by `crate::alerts`.
            let alert_blocks = crate::alerts::card_blocks(&st.tunnels, &subject, &tunnel_ids);
            // #779: owner-scoped like the other batched lookups; a missing entry is unrestricted.
            let access_policies = st.tunnels.access_policy_batch(&subject, &tunnel_ids).unwrap_or_default();
            // #780: the per-tunnel share-link blocks, pre-rendered by `share`.
            let share_blocks = share::card_blocks(&st.tunnels, &subject, &tunnel_ids, &require_logins);
            // #776: the connection history rides in the SAME concurrent join as the
            // status scrape -- two bounded edge calls per tunnel, all in flight at
            // once, never a second sequential round.
            let edge_lookups: Vec<_> = futures::future::join_all(tunnels.iter().map(|(t, _)| {
                futures::future::join(
                    edge_tunnel_status(&st, &t.routing_token),
                    edge_tunnel_history(&st, &t.routing_token, TUNNEL_HISTORY_SESSIONS),
                )
            }))
            .await;
            let mut rows = Vec::with_capacity(tunnels.len());
            for ((t, owned), (status, history)) in tunnels.into_iter().zip(edge_lookups) {
                let admission = t.hostname.as_deref().and_then(|h| admissions.get(h).cloned());
                // #382-follow (Browser-Plane login gate): owner-scoped, so a shared
                // (not-owned) row simply gets the off/empty defaults -- matching the
                // existing owner-only convention for Revoke/Share above.
                let (require_login, allow_any_login) =
                    require_logins.get(&t.id).copied().unwrap_or((false, false));
                let (login_allowlist, pending_requests) =
                    allow_and_pending.get(&t.id).cloned().unwrap_or_default();
                let topology_link = topology_links.get(&t.id).cloned();
                let rest_bridge_mode =
                    rest_bridge_modes.get(&t.id).cloned().unwrap_or_else(|| "off".to_string());
                // #779: looked up before `t` moves into the row below.
                let access_policy = access_policies.get(&t.id).cloned();
                rows.push((
                    t,
                    owned,
                    admission,
                    status,
                    require_login,
                    allow_any_login,
                    login_allowlist,
                    pending_requests,
                    topology_link,
                    rest_bridge_mode,
                    history,
                    access_policy,
                ));
            }
            Html(tunnels_html(
                &rows,
                max_tunnels,
                claims.email.as_deref(),
                is_business_plan,
                &alert_blocks,
                &share_blocks,
                &crate::edge_push::pending_notice(st.tunnels.pending_edge_push_count(&subject).unwrap_or(0)),
            ))
            .into_response()
        }
        Err(e) => internal_error("tunnels_page/list", e).into_response(),
    }
}

/// `GET /portal/agent-bridges` (2026-09-01, llm2 proposal Phase 4; user-facing name
/// "Agent bridges" -- the underlying mechanism is still ct-agent's REST server):
/// the discovery listing for the owner's own `ct-agent channel rest-server`-backed
/// tunnels (toggled per tunnel via `/portal/tunnels/:id/agent-bridge`, see
/// `set_tunnel_rest_bridge`). "Permanent" entries are always shown (with an
/// online/offline badge, same live status source `tunnels_page` already uses);
/// "ephemeral" entries are shown ONLY while their tunnel is currently connected --
/// this store has no notion of live connection state (see
/// `SqliteTunnelStore::rest_bridges_for_subject`'s doc), so the liveness filter
/// lives here, at the one place that already awaits the edge status call anyway.
async fn rest_bridges_page(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let subject = claims.subject;
    let bridges = match st.tunnels.rest_bridges_for_subject(&subject) {
        Ok(b) => b,
        Err(e) => return internal_error("rest_bridges_page/list", e).into_response(),
    };
    let statuses: Vec<_> =
        futures::future::join_all(bridges.iter().map(|(t, _)| edge_tunnel_status(&st, &t.routing_token))).await;
    let mut listed: Vec<(SubjectTunnel, String, Option<EdgeTunnelStatus>, Option<String>)> = Vec::new();
    for ((t, mode), status) in bridges.into_iter().zip(statuses) {
        if mode == "ephemeral" && !status.as_ref().map(|s| s.connected).unwrap_or(false) {
            continue;
        }
        // Agent-bridges-v2: each row's own stored grant (`None` until the owner
        // pastes one via the new grant form below) -- one lookup per row rather
        // than a batch, matching `bridge_grant`'s own single-tunnel shape; this
        // page's row count is bounded by an account's tunnel quota, never large
        // enough for N+1 to matter the way it would on a shared listing.
        let grant = st.tunnels.bridge_grant(&subject, &t.id).unwrap_or(None);
        listed.push((t, mode, status, grant));
    }
    // #763: one bounded presence lookup per row WITH a grant (nothing to look up
    // otherwise), concurrently like the status scrape above -- so the card can say
    // whether a sidecar serves the channel before the owner clicks into a 45 s dead dial.
    let presences: Vec<Option<BridgePresence>> = futures::future::join_all(listed.iter().map(|(_, _, _, grant)| async {
        match grant {
            Some(g) => edge_bridge_presence(&st, g).await,
            None => None,
        }
    }))
    .await;
    let rows: Vec<BridgeRow> = listed
        .into_iter()
        .zip(presences)
        .map(|((t, mode, status, grant), presence)| (t, mode, status, grant, presence))
        .collect();
    let holder_hex = st.bridge.as_ref().map(|b| hex_encode(&b.holder.verifying_key().to_bytes()));
    // #43-follow: a tunnel owner needs BOTH this deployment's holder pubkey (to mint the
    // channel grant) AND its Noise pubkey (for their own CT_CHANNEL_BRIDGE_PEER, so their
    // `channel --serve` process registers the bridge/* tools at all) -- shown here for the
    // first time; previously only the holder half was published, silently leaving every
    // bridge/* call unreachable regardless of a valid grant (found live-testing this page).
    let noise_hex = st.bridge.as_ref().map(bridge_noise_hex);
    Html(rest_bridges_html(&rows, holder_hex.as_deref(), noise_hex.as_deref(), claims.email.as_deref())).into_response()
}

/// One Agent-bridges card's inputs: the tunnel, its bridge mode, the edge's live tunnel
/// status, the stored bridge grant (hex), and -- #763 -- the channel's sidecar presence
/// (`None` = the edge could not be asked; renders as before #763).
type BridgeRow = (SubjectTunnel, String, Option<EdgeTunnelStatus>, Option<String>, Option<BridgePresence>);

/// Agent-bridges-v2's read-only bridge tools this page offers a one-click "refresh"
/// button for -- no arguments, just a labeled call. The three tools that take real
/// input (`bridge/allowlist-add`, `-remove`, `bridge/manifest-install`) get their
/// own structured forms with real fields instead (2026-09-02: replaced the original
/// single generic tool-dropdown + raw-JSON-arguments form these five tools used to
/// share too -- real inputs per action, not one shared JSON box for everything).
const BRIDGE_CALL_TOOLS: &[(&str, &str)] = &[
    ("bridge/status", "Status"),
    ("bridge/config", "Config"),
    ("bridge/channel-members", "Channel members"),
    ("bridge/allowlist-list", "Allow-list"),
    ("bridge/manifest-list", "Registry manifests"),
];

fn rest_bridges_html(
    rows: &[BridgeRow],
    holder_hex: Option<&str>,
    noise_hex: Option<&str>,
    email: Option<&str>,
) -> String {
    let holder_block = match (holder_hex, noise_hex) {
        (Some(holder), Some(noise)) => format!(
            r#"<div class="row"><span class="k">This deployment's bridge holder pubkey</span>
<span class="v"><code>{holder}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{holder}')">Copy</button></span></div>
<div class="row"><span class="k">This deployment's bridge Noise pubkey</span>
<span class="v"><code>{noise}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{noise}')">Copy</button></span></div>
<p class="help">Grant the holder pubkey access to a tunnel's channel from that tunnel's own agent
(<code>ct-agent</code>'s <code>channel/grant</code> tool), then paste the resulting channel id and
<code>CT_CHANNEL_GRANT</code> hex into that tunnel's card below. Separately, start that same agent's
<code>channel --serve</code> with <code>CT_CHANNEL_BRIDGE_PEER=</code>the Noise pubkey above -- without
it, this deployment can join the channel but every bridge tool call still fails, since the agent never
registers the bridge tools for an unrecognized peer.</p>"#
        ),
        _ => r#"<p class="help">This deployment hasn't configured an Agent-bridges dialer identity yet
(<code>CT_BRIDGE_HOLDER_KEY</code>/<code>CT_BRIDGE_NOISE_KEY</code>) -- granting and calling are both
unavailable here until an operator sets them.</p>"#
            .to_string(),
    };
    let list = if rows.is_empty() {
        r#"<p class="help">No agent bridges yet -- enable one from <a href="/portal/tunnels">Tunnels</a>.</p>"#
            .to_string()
    } else {
        rows.iter()
            .map(|(t, mode, status, grant, presence)| {
                let connected = status.as_ref().map(|s| s.connected).unwrap_or(false);
                let dot_class = if connected { "live" } else { "off" };
                let status_label = if connected { "Online" } else { "Offline" };
                let id = escape(&t.id);
                // Agent-bridges-v2 (2026-09-02): the control plane now has its own
                // bridge dialer (`ct_common::channel_dial`), so this card offers a
                // real grant-and-call flow instead of the placeholder text the
                // 2026-09-01 pass above shipped while that dialer didn't exist yet.
                let action_block = if holder_hex.is_none() {
                    String::new()
                } else if let Some(grant_hex) = grant {
                    let short = if grant_hex.len() > 16 { &grant_hex[..16] } else { grant_hex.as_str() };
                    // #763: a grant on file is necessary but not sufficient -- only a
                    // `channel --serve` sidecar on the owner's side actually answers.
                    // When the edge says nobody is parked, the call buttons and the
                    // manifest form are DISABLED (every click would otherwise be a
                    // 45 s rendezvous park running out on a blocking form POST) and
                    // the exact command to start the sidecar is shown instead. `None`
                    // (edge not asked / not answering) keeps today's rendering.
                    let sidecar_absent = matches!(presence, Some(p) if !p.serving);
                    let disabled = if sidecar_absent { " disabled" } else { "" };
                    let sidecar_block = match presence {
                        Some(BridgePresence { serving: true, last_seen_secs_ago }) => format!(
                            r#"<p class="help"><span class="status-dot live"></span>Sidecar: serving{seen}.</p>"#,
                            seen = last_seen_secs_ago.map(|s| format!(" (seen {s} s ago)")).unwrap_or_default()
                        ),
                        Some(BridgePresence { serving: false, last_seen_secs_ago }) => format!(
                            r#"<p class="help"><span class="status-dot off"></span>Sidecar: not connected{seen} --
no <code>ct-agent channel --serve</code> process is parked on this bridge's channel, so every call
below would only wait out the broker's park window and fail. Start it on the agent's host:</p>
{command}"#,
                            seen = last_seen_secs_ago.map(|s| format!(" (last seen {s} s ago)")).unwrap_or_default(),
                            command = bridge_serve_command_html(noise_hex.unwrap_or("&lt;this deployment's bridge Noise pubkey&gt;")),
                        ),
                        None => String::new(),
                    };
                    let refresh_buttons = BRIDGE_CALL_TOOLS
                        .iter()
                        .map(|(name, label)| {
                            format!(
                                r#"<form class="inline" method="post" action="/portal/tunnels/{id}/agent-bridge/call">
 <input type="hidden" name="tool" value="{name}">
 <input type="hidden" name="arguments" value="{{}}">
 <button type="submit" class="btn sec"{disabled}>{label}</button>
</form>"#
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    let call_anyway = if sidecar_absent {
                        "Advanced: call anyway (waits out the 45 s park window if nobody answers)"
                    } else {
                        "Advanced: call any tool directly"
                    };
                    format!(
                        r#"<p class="help">Bridge grant stored (<code>{short}…</code>).</p>
{sidecar_block}
<h2 class="muted">Check status</h2>
<div class="actions">{refresh_buttons}</div>
<p class="help">Managing the allow-list itself? Use the <a href="/portal/channels">Channels</a>
tab's own allow-list form directly -- it's the same underlying list, reached without depending
on this tunnel's agent being dialable at all.</p>
<h2 class="muted">Install a manifest</h2>
<form method="post" action="/portal/tunnels/{id}/agent-bridge/manifest/install">
 <fieldset{disabled}>
 <label>Manifest location <span class="opt">(a URL from the "Registry manifests" list above, or a path on the agent's host)</span>
  <input type="text" name="manifest_location" required placeholder="https://registry.example/manifests/...">
 </label>
 <label>Project name <span class="opt">(a new, unused name to isolate this install as)</span>
  <input type="text" name="project_name" required placeholder="my-agent-tool">
 </label>
 <button type="submit">Install</button>
 </fieldset>
</form>
<p class="help">Refused entirely if the agent itself has set
<code>CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL</code>, regardless of this form.</p>
<details><summary>{call_anyway}</summary>
<form method="post" action="/portal/tunnels/{id}/agent-bridge/call">
 <label>Tool <span class="opt">(e.g. bridge/status)</span>
  <input type="text" name="tool" required>
 </label>
 <label>Arguments <span class="opt">(JSON, optional)</span>
  <input type="text" name="arguments" placeholder="{{}}">
 </label>
 <button type="submit" class="btn sec">Call</button>
</form>
</details>
<details><summary>Replace the stored grant</summary>{grant_form}</details>"#,
                        grant_form = bridge_grant_form_html(&id),
                    )
                } else {
                    format!(
                        r#"<p class="help">No bridge grant stored for this tunnel yet -- paste one to enable calling it from here.</p>
{grant_form}"#,
                        grant_form = bridge_grant_form_html(&id),
                    )
                };
                format!(
                    r#"<div class="tunnel-card">
<h3><span class="status-dot {dot_class}"></span>{name} <span class="badge">{mode_label}</span></h3>
<p class="help">{status_label}</p>
{action_block}
</div>"#,
                    dot_class = dot_class,
                    name = escape(&t.name),
                    mode_label = if mode == "permanent" { "Permanent" } else { "Ephemeral" },
                    status_label = status_label,
                    action_block = action_block,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    page(
        "Agent bridges",
        &format!(
            r#"<h1>Agent bridges</h1>
{holder_block}
{list}
<p><a class="btn sec" href="/portal/tunnels">Back to tunnels</a></p>"#,
            holder_block = holder_block,
            list = list
        ),
        email,
    )
}

/// The `channel id` + `CT_CHANNEL_GRANT` paste form shared by both a tunnel's
/// first grant and its "replace the stored grant" path above.
fn bridge_grant_form_html(id: &str) -> String {
    format!(
        r#"<form method="post" action="/portal/tunnels/{id}/agent-bridge/grant">
 <label>Channel id <span class="opt">(64 hex chars)</span>
  <input type="text" name="channel_id" required pattern="[0-9a-fA-F]{{64}}" maxlength="64">
 </label>
 <label>CT_CHANNEL_GRANT <span class="opt">(hex, from your agent's <code>channel/grant</code> tool)</span>
  <input type="text" name="grant_hex" required>
 </label>
 <button type="submit">Save grant</button>
</form>"#
    )
}

/// Create `name`'s tunnel for `subject` (auto-assigning its hostname when DNS
/// is configured) and run the same edge-authorize + DNS-A-record side effects
/// [`create_tunnel`] does — shared so the Standard tier's auto-provisioned
/// tunnel ([`tunnels_page`]) and a direct `POST /portal/tunnels` behave
/// identically. Errors are logged, not surfaced — a failed auto-provision
/// just leaves the tunnel list empty and the next page view retries it.
async fn provision_tunnel(st: &ApiState, subject: &str, name: &str) {
    // ADR-0025: same admission rule as `create_tunnel` -- otherwise a blocked account
    // deletes its tunnel, reloads /portal/tunnels and is handed a fresh one.
    match st.ledger.account_for_subject(subject).map(|a| st.ledger.is_blocked(&a)) {
        Ok(Ok(false)) => {}
        Ok(Ok(true)) => return,
        Ok(Err(e)) => {
            eprintln!("ct-cp: auto-provisioning for {subject}: is_blocked failed: {e}");
            return;
        }
        Err(e) => {
            eprintln!("ct-cp: auto-provisioning for {subject}: account lookup failed: {e}");
            return;
        }
    }
    let hostname = st
        .dns
        .as_ref()
        .map(|d| auto_hostname(d.client.domain(), name, subject))
        .as_deref()
        .and_then(ct_common::normalize_hostname);
    // The stored/displayed name is the hostname's own (already account-unique)
    // first label when one was assigned -- e.g. "site-a1b2c3d4", not the bare
    // "site" every account would otherwise show identically on its own tunnels
    // page. Falls back to the plain name when no hostname was assigned (no DNS
    // configured -- a Mesh-Plane-only tunnel has no hostname to borrow from).
    let display_name = hostname
        .as_deref()
        .and_then(|h| h.split('.').next())
        .unwrap_or(name);
    // #432: atomic count-check + insert (see create_if_under_owned_limit's own
    // doc) -- auto-provisioning has always been capped at exactly 1 regardless of
    // an account's real (possibly admin-raised) max_tunnels, matching this
    // function's existing "owns_one" caller-side pre-check in tunnels_page;
    // unchanged here, just made race-free. `Ok(None)` means a concurrent request
    // already provisioned one first -- nothing to do, not an error.
    let tunnel = match st.tunnels.create_if_under_owned_limit(subject, display_name, hostname.as_deref(), 1) {
        Ok(crate::storage::CreateTunnelOutcome::Created(t)) => t,
        // OverLimit: a concurrent request provisioned first -- nothing to do, not an
        // error. HostnameTaken: the derived hostname already exists (e.g. an older
        // row); auto-provisioning must not fight it -- the page shows what exists.
        Ok(_) => return,
        Err(e) => {
            eprintln!("ct-cp: auto-provisioning a tunnel for {subject} failed: {e}");
            return;
        }
    };
    authorize_hostname(st, &tunnel).await;
}

/// The edge-authorize + DNS-A-record side effects of giving a tunnel a public
/// hostname (#23 BP4b-c, #38 DL2) — best-effort, logged, never fails the
/// caller's request (the tunnel row already exists either way).
async fn authorize_hostname(st: &ApiState, tunnel: &crate::storage::SubjectTunnel) {
    // Every failure is logged where it happens; the caller of this form wants none of them.
    let _ = try_authorize_hostname(st, tunnel).await;
}

/// [`authorize_hostname`] that also says whether every step that was attempted worked (the first
/// failure, already logged). Not configured is not a failure. A claim that must not leave half of
/// itself behind (ADR-0030, [`claim_names`]) needs the answer.
async fn try_authorize_hostname(st: &ApiState, tunnel: &crate::storage::SubjectTunnel) -> Result<(), String> {
    let Some(host) = tunnel.hostname.as_deref() else {
        return Ok(());
    };
    let mut failed: Option<String> = None;
    // ADR-0025: the enforcer for `POST /admin-ui/hostnames/:host/disable` -- this
    // is the ONE function every path that would (re-)authorize a hostname at the
    // edge already funnels through (auto-provision, admin_provision_tunnel,
    // create_tunnel), so it is the one place the check needs to live. Fails
    // CLOSED on a storage error (skips authorization) rather than open: the whole
    // point of this check is a security control an admin explicitly asked for,
    // and a transient DB hiccup letting a disabled hostname back onto the edge
    // would defeat it silently -- a spurious skip on a healthy, non-disabled
    // hostname self-heals on the next call, which a live block being bypassed
    // does not.
    match st.tunnels.is_hostname_disabled(host) {
        Ok(true) => {
            eprintln!(
                "ct-cp: edge authorize-host SKIPPED for {host} -- hostname is admin-disabled \
                 (ADR-0025); re-enable it via /admin-ui/hostnames/{host}/enable first"
            );
            return Ok(());
        }
        Ok(false) => {}
        Err(e) => {
            eprintln!("ct-cp: is_hostname_disabled check for {host} failed: {e} -- authorize SKIPPED (fail-closed)");
            return Err(format!("is_hostname_disabled check for {host} failed: {e}"));
        }
    }
    // #23 BP4b-c: authorize the hostname at the edge (host -> routing token)
    // so the agent's 'H' bind is accepted under CT_EDGE_REQUIRE_HOST_AUTH.
    if let Some(edge) = &st.edge_admin {
        // #666: routing token via the `x-ct-routing-token` header, not the URL path --
        // see `acme_broker.rs::push_channel_tier`'s identical fix for this same route.
        let endpoint = format!("{}/admin/authorize-host/{}", edge.url.trim_end_matches('/'), host);
        match edge_admin_http_client()
            .post(&endpoint)
            .header("x-ct-admin-token", edge.token.as_ref())
            .header("x-ct-routing-token", tunnel.routing_token.as_str())
            .send()
            .await
        {
            // #71: log success too (not just failures), so tunnel creation's
            // auto-authorize is diagnosable from control-plane logs alone —
            // previously a success was silent and indistinguishable from the
            // edge_admin=None skip below.
            Ok(r) if r.status().is_success() => {
                eprintln!("ct-cp: edge authorize-host for {host} succeeded");
                // edge_mesh Phase 0: record that this deployment's local edge now owns
                // this (token, hostname) pair -- best-effort, never blocks the caller.
                st.edge_mesh.record(&tunnel.routing_token, Some(host));
                // #779: a fresh authorization re-sends the tunnel's access window too, so
                // the edge never serves an authorized hostname without its policy.
                access::push_current_access_policy(st, &tunnel.routing_token).await;
                // #233 follow-up: promote Rot -> Gelb right now instead of waiting up
                // to a full admission-loop tick (found live testing a fresh tunnel --
                // nothing previously did this synchronously despite doc comments
                // elsewhere assuming it already happened here).
                let edge_admin_tuple = Some((edge.url.to_string(), edge.token.to_string()));
                crate::acme_broker::try_promote_rot_to_gelb(&st.tunnels, &st.edge_mesh, &edge_admin_tuple, host)
                    .await;
            }
            Ok(r) => {
                eprintln!("ct-cp: edge authorize-host for {host} returned {}", r.status());
                failed.get_or_insert(format!("edge authorize-host for {host} returned {}", r.status()));
            }
            Err(e) => {
                eprintln!("ct-cp: edge authorize-host for {host} failed: {e}");
                failed.get_or_insert(format!("edge authorize-host for {host} failed"));
            }
        }
    } else {
        // #71: the most likely silent cause — the edge admin API isn't wired, so
        // the hostname is never authorized and the agent's bind is rejected under
        // CT_EDGE_REQUIRE_HOST_AUTH. Say so loudly instead of doing nothing.
        eprintln!(
            "ct-cp: edge authorize-host SKIPPED for {host} — edge admin API not configured \
             (set CT_CP_EDGE_ADMIN_URL + CT_CP_EDGE_ADMIN_TOKEN); the agent's hostname bind \
             will be rejected while CT_EDGE_REQUIRE_HOST_AUTH is on"
        );
    }
    // #38 DL2: auto-create the A record (host -> edge IP) so the hostname is
    // publicly resolvable without a manual DNS step. Both best-effort; logged.
    if let Some(dns) = &st.dns {
        if let Err(e) = dns.client.set_a(host, &dns.edge_ip).await {
            eprintln!("ct-cp: DNS A-record create for {host} failed: {e}");
            failed.get_or_insert(format!("DNS A-record create for {host} failed"));
        }
    }
    failed.map_or(Ok(()), Err)
}

/// ADR-0030: the edge and DNS half of the key origin of a web application host, for the
/// tunnel's own routing token: an A record, then `authorize-host` at the edge, the step that
/// cannot be undone per host last; if it fails the A record is taken away again. `gelb`: the
/// application host is in the Gelb tier, so its key origin is authorized as Gelb too (the next
/// tier push of the admission loop does it anyway). Skipped, like the application host's own
/// claim, for a name an admin disabled (ADR-0025); not configured is not a failure.
async fn publish_key_host(st: &ApiState, key_host: &str, routing_token: &str, gelb: bool) -> Result<(), String> {
    for name in std::iter::once(key_host.to_string()).chain(ct_common::keyhost::app_host(key_host)) {
        match st.tunnels.is_hostname_disabled(&name) {
            Ok(false) => {}
            Ok(true) => {
                eprintln!("ct-cp: key host {key_host} SKIPPED -- {name} is admin-disabled (ADR-0025)");
                return Ok(());
            }
            Err(e) => return Err(format!("is_hostname_disabled check for {name} failed: {e}")),
        }
    }
    let mut dns_set = false;
    if let Some(dns) = &st.dns {
        dns.client.set_a(key_host, &dns.edge_ip).await.map_err(|e| format!("DNS A-record create for {key_host} failed: {e}"))?;
        dns_set = true;
    }
    let Some(edge) = &st.edge_admin else {
        eprintln!("ct-cp: edge authorize-host SKIPPED for key host {key_host} -- edge admin API not configured");
        return Ok(());
    };
    let endpoint = format!("{}/admin/authorize-host/{}", edge.url.trim_end_matches('/'), key_host);
    let mut req = edge_admin_http_client()
        .post(&endpoint)
        .header("x-ct-admin-token", edge.token.as_ref())
        .header("x-ct-routing-token", routing_token);
    if gelb {
        req = req.query(&[("channel_tier", "gelb")]);
    }
    let sent = match req.send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("edge authorize-host for {key_host} returned {}", r.status())),
        Err(e) => Err(format!("edge authorize-host for {key_host} failed: {}", redact_routing_tokens(&e.to_string()))),
    };
    if sent.is_err() && dns_set {
        if let Some(dns) = &st.dns {
            if let Err(e) = dns.client.clear_a(key_host).await {
                eprintln!("ct-cp: DNS A-record delete for {key_host} failed: {e}");
            }
        }
    }
    sent
}

/// ADR-0030: publish the names of a freshly created web application host (the application host
/// and its key origin), or leave nothing: if either half fails, the tunnel is revoked again
/// ([`revoke_tunnel_everywhere`]: row, edge registration, DNS of both names) and the reason is the
/// answer. The key origin goes first, so that the application host's own promotion to the Gelb
/// tier, which pushes the tier for both names, finds the key origin authorized.
async fn claim_names(st: &ApiState, subject: &str, tunnel: &crate::storage::SubjectTunnel) -> Result<(), String> {
    let published = match st.tunnels.key_host_of(&tunnel.id) {
        Ok(Some(k)) => publish_key_host(st, &k, &tunnel.routing_token, false).await,
        Ok(None) => Ok(()),
        Err(e) => Err(format!("key host lookup failed: {e}")),
    };
    let published = match published {
        Ok(()) => try_authorize_hostname(st, tunnel).await,
        Err(e) => Err(e),
    };
    if let Err(e) = published {
        revoke_tunnel_everywhere(st, subject, &tunnel.id).await;
        return Err(format!("the application host and its key origin were not claimed (nothing was kept): {e}"));
    }
    Ok(())
}

/// ADR-0030, for a web application host that has none yet or whose key origin may be half
/// published: claim it (when missing) and publish it. Idempotent -- a repeat re-publishes, which
/// repairs a half that did not make it. `owner`: the caller's subject, `None` for the operator.
/// Returns the key origin; `Err((status, why))` otherwise. A key origin claimed here and not
/// published is taken off again.
async fn add_key_host_flow(st: &ApiState, owner: Option<&str>, tunnel_id: &str) -> Result<String, (StatusCode, String)> {
    use crate::storage::AddKeyHost;
    let (key_host, added) = match st.tunnels.add_key_host(tunnel_id, owner) {
        Ok(AddKeyHost::Added(k)) => (k, true),
        Ok(AddKeyHost::AlreadyHad(k)) => (k, false),
        Ok(AddKeyHost::NotFound) => return Err((StatusCode::NOT_FOUND, "unknown tunnel".to_string())),
        Ok(AddKeyHost::Refused(why)) => return Err((StatusCode::CONFLICT, why)),
        Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("add_key_host: {e}"))),
    };
    let app = ct_common::keyhost::app_host(&key_host).unwrap_or_default();
    let token = st.tunnels.routing_token_for_name(&key_host).ok().flatten().unwrap_or_default();
    let gelb = matches!(st.tunnels.cert_admission_for_hostname(&app), Ok(Some(a)) if a.status == "gelb");
    if let Err(e) = publish_key_host(st, &key_host, &token, gelb).await {
        if added {
            let _ = st.tunnels.clear_key_host(tunnel_id);
        }
        return Err((StatusCode::BAD_GATEWAY, format!("the key origin {key_host} was not published (nothing was kept, repeat the request): {e}")));
    }
    Ok(key_host)
}

/// `POST /portal/tunnels/:id/key-host` (ADR-0030): the owner of a web application host that
/// predates the key origin adds it. Owner-scoped and idempotent, see [`add_key_host_flow`].
async fn add_tunnel_key_host(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match add_key_host_flow(&st, Some(&subject), &id).await {
        Ok(key_host) => {
            if let Some(audit) = &st.audit {
                let _ = audit.record(&subject, "tunnel_key_host", Some(&key_host), Some("via portal"));
            }
            Redirect::to("/portal/tunnels").into_response()
        }
        Err((code, why)) => (code, why).into_response(),
    }
}

/// `POST /admin/tunnels/:id/key-host` (operator-only): the same for any tunnel, for the web
/// application hosts that exist today (runbook "Key origin of a web application host").
async fn admin_add_key_host(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(code) = admin_authed(&headers, st.admin_token) {
        return code.into_response();
    }
    match add_key_host_flow(&st, None, &id).await {
        Ok(key_host) => Json(serde_json::json!({ "key_host": key_host })).into_response(),
        Err((code, why)) => (code, why).into_response(),
    }
}

/// `POST /portal/tunnels`: the caller's own included tunnel is
/// auto-provisioned elsewhere (see [`tunnels_page`]) — this handler is for
/// self-service creation of ADDITIONAL tunnels, once the account's owned
/// count is under its real `max_tunnels`. #439 follow-up: now genuinely
/// linked from the UI (`tunnels_html`'s create-another-tunnel form) whenever
/// that's true, rather than only reachable by a direct POST. Still the sole
/// enforcement point either way: rejects a request over the limit even if
/// posted directly, so a stale/cached page can never bypass the real quota
/// check.
async fn create_tunnel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Form(form): Form<CreateTunnelForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let name = form.name.trim();
    if name.is_empty() {
        return (StatusCode::BAD_REQUEST, "tunnel name required").into_response();
    }
    // `device_fingerprint: None` here degrades `account_for_subject_with_device_cap` to
    // identical behavior to the plain `account_for_subject` this used to call -- the
    // repeat-signup device cap only applies to the `ct-agent signup` path (`me_signup`),
    // which is the only caller that has a fingerprint to report.
    let account = match st.ledger.account_for_subject_with_device_cap(&subject, None, DEVICE_SIGNUP_CAP) {
        Ok(a) => a,
        Err(e) => return internal_error("create_tunnel/account_for_subject", e).into_response(),
    };
    // ADR-0025: the tunnel-creation admission gate for an admin-blocked account --
    // checked before the max-tunnels gate below so a blocked account gets an
    // honest "you are blocked" rather than being told it's merely over its quota.
    // This is the OTHER real admission point the admin console's block action
    // relies on, alongside `SqliteLedger::debit`/`debit_and_record_issuance` --
    // portal-created tunnels never call those (they're free within the account's
    // `max_tunnels`), so without this check here specifically, a blocked account
    // could still self-serve new tunnels.
    match st.ledger.is_blocked(&account) {
        Ok(true) => {
            return (StatusCode::FORBIDDEN, "this account is blocked from creating tunnels").into_response()
        }
        Ok(false) => {}
        Err(e) => return internal_error("create_tunnel/is_blocked", e).into_response(),
    }
    // #214: the Standard tier's default is 1 tunnel per account, but an
    // operator can raise this for a SPECIFIC account (SqliteLedger::
    // set_max_tunnels, via POST /admin/accounts/:subject/max-tunnels) to
    // unlock self-service creation of additional subdomains -- so the gate
    // compares against that account's own limit, not a hardcoded "ever own
    // one at all".
    let max = match st.ledger.max_tunnels(&account) {
        Ok(m) => m,
        Err(e) => return internal_error("create_tunnel/max_tunnels", e).into_response(),
    };
    let hostname = st
        .dns
        .as_ref()
        .map(|d| auto_hostname(d.client.domain(), name, &subject))
        .as_deref()
        .and_then(ct_common::normalize_hostname);
    // Same reasoning as provision_tunnel: show the account-unique hostname
    // label, not the bare user-typed name two different accounts could share.
    let display_name = hostname.as_deref().and_then(|h| h.split('.').next()).unwrap_or(name);
    // #432: the count check and the insert now run as one atomic unit under the
    // store's own writer lock (create_if_under_owned_limit) -- previously a
    // separate list_authorized_for_subject() read followed by create() let two
    // concurrent requests both observe owned_count < max before either commit.
    let wrap = form.wrap_web.is_some();
    let created = match (wrap, hostname.as_deref()) {
        (true, Some(h)) => st.tunnels.create_wrap_host(&subject, display_name, h, Some(max)),
        (true, None) => {
            return (StatusCode::BAD_REQUEST, "a web application needs a public hostname, and this deployment assigns none")
                .into_response()
        }
        (false, h) => st.tunnels.create_if_under_owned_limit(&subject, display_name, h, max),
    };
    let tunnel = match created {
        Ok(crate::storage::CreateTunnelOutcome::Created(t)) => t,
        Ok(crate::storage::CreateTunnelOutcome::HostnameRefused(why)) => return (StatusCode::CONFLICT, why).into_response(),
        Ok(crate::storage::CreateTunnelOutcome::OverLimit) => {
            return (
                StatusCode::FORBIDDEN,
                "the Standard tier includes one tunnel per account; additional tunnels are a planned paid-tier feature (or ask the operator to raise your account's limit)",
            )
                .into_response()
        }
        // Operator bug report (15.08.): this used to hit the UNIQUE(hostname)
        // constraint and render as a bare 500 "internal error".
        Ok(crate::storage::CreateTunnelOutcome::HostnameTaken) => {
            return (
                StatusCode::CONFLICT,
                "that name is already taken by one of your tunnels (hostnames derive \
                 deterministically from the name) -- pick a different name",
            )
                .into_response()
        }
        Err(e) => return internal_error("create_tunnel/create", e).into_response(),
    };
    // Security-hardening pass: new-tunnel-enrollment visibility for admins --
    // best-effort, same posture as every other `audit.record` call site
    // (never blocks the actual action). `None` only when this router was
    // built via the audit-free `portal_api_router` entry point (tests).
    if let Some(audit) = &st.audit {
        let _ = audit.record(&subject, "tunnel_enrolled", tunnel.hostname.as_deref(), Some("via portal"));
    }
    if wrap {
        if let Err(e) = claim_names(&st, &subject, &tunnel).await {
            return (StatusCode::BAD_GATEWAY, e).into_response();
        }
    } else {
        authorize_hostname(&st, &tunnel).await;
    }
    Redirect::to("/portal/tunnels").into_response()
}

/// Anti-abuse (repeat free-account creation): the cap on distinct accounts sharing one
/// `ct-agent signup`-reported device+user fingerprint hash. A plain, publicly-inspectable
/// constant, not a business secret like the pricing numbers -- see the plan's own framing
/// ("the specific cap ... stay simple constants").
const DEVICE_SIGNUP_CAP: u32 = 2;

#[derive(Deserialize)]
struct MeSignupReq {
    name: String,
    /// `sha256(machine_id || "\0" || os_username)`, computed client-side by `ct-agent
    /// signup` -- see its own doc for exactly what feeds the hash. `None` from any
    /// caller that isn't ct-agent's new signup flow; the cap simply doesn't apply then
    /// (`account_for_subject_with_device_cap`'s own fail-open behavior).
    device_fingerprint: Option<String>,
    /// ADR-0030: the hostname is a ct-wrap web application host (`ct-agent expose --web`); its
    /// key origin is claimed with it, or nothing is.
    #[serde(default)]
    wrap_web: bool,
}

#[derive(Serialize)]
struct MeSignupResp {
    routing_token: String,
    hostname: Option<String>,
}

/// `POST /me/signup` (Bearer-JWT-authenticated, `ct-agent signup`'s own entry point):
/// the CLI-driven counterpart to the portal browser's `create_tunnel` -- same admission
/// rules (blocked check, `max_tunnels` gate, atomic owned-limit create, edge-authorize +
/// DNS), reached via the OIDC access token `ct-agent login`'s device-code flow already
/// obtains instead of a portal session cookie. The one thing this path adds over
/// `create_tunnel`: when the caller reports a device fingerprint, a brand-new account is
/// refused past `DEVICE_SIGNUP_CAP` distinct accounts already tied to that same hash
/// (anti-abuse: repeat free-account creation on one machine). Returns the routing token
/// directly so the CLI can start serving with zero manual copy-paste.
async fn me_signup(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<MeSignupReq>,
) -> Result<Json<MeSignupResp>, (StatusCode, String)> {
    let Some(verifier) = &st.verifier else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "OIDC verifier not configured".to_string()));
    };
    let subject = crate::service::subject_of(verifier, &headers)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "tunnel name required".to_string()));
    }
    let account = match st.ledger.account_for_subject_with_device_cap(
        &subject,
        req.device_fingerprint.as_deref(),
        DEVICE_SIGNUP_CAP,
    ) {
        Ok(a) => a,
        Err(LedgerOpError::Ledger(LedgerError::DeviceLimitExceeded)) => {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "this device is already linked to {DEVICE_SIGNUP_CAP} free accounts -- \
                     email support@bunsenbrenner.org to request a reset (see \
                     https://bunsenbrenner.org/device-limit-reached)"
                ),
            ))
        }
        Err(e) => return Err(internal_error("me_signup/account_for_subject_with_device_cap", e)),
    };
    match st.ledger.is_blocked(&account) {
        Ok(true) => return Err((StatusCode::FORBIDDEN, "this account is blocked from creating tunnels".to_string())),
        Ok(false) => {}
        Err(e) => return Err(internal_error("me_signup/is_blocked", e)),
    }
    let max = st.ledger.max_tunnels(&account).map_err(|e| internal_error("me_signup/max_tunnels", e))?;
    let hostname = st
        .dns
        .as_ref()
        .map(|d| auto_hostname(d.client.domain(), name, &subject))
        .as_deref()
        .and_then(ct_common::normalize_hostname);
    let display_name = hostname.as_deref().and_then(|h| h.split('.').next()).unwrap_or(name);
    let created = match (req.wrap_web, hostname.as_deref()) {
        (true, Some(h)) => st.tunnels.create_wrap_host(&subject, display_name, h, Some(max)),
        (true, None) => {
            return Err((StatusCode::BAD_REQUEST, "a web application needs a public hostname, and this deployment assigns none".to_string()))
        }
        (false, h) => st.tunnels.create_if_under_owned_limit(&subject, display_name, h, max),
    };
    let tunnel = match created {
        Ok(crate::storage::CreateTunnelOutcome::Created(t)) => t,
        Ok(crate::storage::CreateTunnelOutcome::HostnameRefused(why)) => return Err((StatusCode::CONFLICT, why)),
        Ok(crate::storage::CreateTunnelOutcome::OverLimit) => {
            return Err((
                StatusCode::FORBIDDEN,
                "the Standard tier includes one tunnel per account; additional tunnels are a planned \
                 paid-tier feature (or ask the operator to raise your account's limit)"
                    .to_string(),
            ))
        }
        Ok(crate::storage::CreateTunnelOutcome::HostnameTaken) => {
            return Err((
                StatusCode::CONFLICT,
                "that name is already taken by one of your tunnels (hostnames derive deterministically \
                 from the name) -- pick a different name"
                    .to_string(),
            ))
        }
        Err(e) => return Err(internal_error("me_signup/create_if_under_owned_limit", e)),
    };
    // Security-hardening pass: same new-tunnel-enrollment visibility as
    // create_tunnel's portal path, tagged so an admin reviewing the log can
    // tell the two self-service entry points apart.
    if let Some(audit) = &st.audit {
        let _ = audit.record(&subject, "tunnel_enrolled", tunnel.hostname.as_deref(), Some("via ct-agent signup"));
    }
    if req.wrap_web {
        claim_names(&st, &subject, &tunnel).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    } else {
        authorize_hostname(&st, &tunnel).await;
    }
    Ok(Json(MeSignupResp { routing_token: tunnel.routing_token, hostname: tunnel.hostname }))
}

/// `GET /device-limit-reached`: a small static page for the anti-abuse device cap's
/// error message to point at (both `ct-agent signup`'s CLI error and this page name the
/// same support address) -- explains the cap and how to request a manual reset. Reset is
/// deliberately NOT self-service; see `admin_ui_clear_device_fingerprint`'s own doc.
async fn device_limit_reached_page() -> Html<&'static str> {
    Html(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>Device limit reached</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:system-ui,sans-serif;max-width:38rem;margin:3rem auto;padding:0 1rem;line-height:1.5">
<h1>Device limit reached</h1>
<p>To keep the Free plan fair for everyone, each device is limited to a small number of
free accounts. If you've hit this limit and have a genuine reason to need another one
(replaced hardware, a shared family/office machine, etc.), email
<a href="mailto:support@bunsenbrenner.org">support@bunsenbrenner.org</a> from the account
email you'd like unblocked, with a short explanation. This isn't automatic -- a person
reviews each request.</p>
</body></html>"#,
    )
}

/// The live side of a tunnel revoke, for the account-deletion cascades: the DB row is
/// already gone, but until the edge hears about it the agent keeps serving (the edge
/// reads `revoked_tokens` only at boot). Best-effort and logged, like
/// [`delete_tunnel`]'s own edge call. DNS is left alone here: a stale A record only
/// points at the edge, which now refuses the hostname.
async fn teardown_revoked_tunnel(
    edge_admin: Option<&(String, String)>,
    edge_mesh: Option<&EdgeMeshHandle>,
    tunnels: &SqliteTunnelStore,
    subject: &str,
    routing_token: &str,
    tunnel_id: &str,
) {
    if let Some(mesh) = edge_mesh {
        mesh.forget(routing_token);
    }
    let Some((edge_url, edge_token)) = edge_admin else {
        return;
    };
    // #936: token in the `x-ct-routing-token` header, not the URL. A push that does not get
    // through is recorded and retried (`edge_push`), not just logged.
    if let Err(why) = crate::edge_push::send_revoke(edge_url, edge_token, routing_token).await {
        eprintln!("ct-cp: edge revoke for tunnel {tunnel_id} failed: {why} -- queued for retry");
        crate::edge_push::remember_failed(tunnels, crate::storage::EDGE_PUSH_REVOKE, routing_token, tunnel_id, Some(subject));
    }
}

/// `POST /portal/tunnels/{id}/delete` (#27): revoke one of the caller's tunnels.
/// Self-scoped: `revoke` only removes a row owned by this subject. When the edge
/// admin API is configured, the revoke is propagated so the live tunnel is torn
/// down and blocked from re-registering (#27 RB4b) — without this, "revoke" only
/// hid the tunnel while the agent kept serving.
async fn delete_tunnel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    revoke_tunnel_everywhere(&st, &subject, &id).await;
    Redirect::to("/portal/tunnels").into_response()
}

/// Revoke `subject`'s tunnel `id` and everything the control plane pushed for it: the row (with
/// the key origin claimed in it, ADR-0030), the edge registration, DNS of the application host
/// and of its key origin. Idempotent; `false` when there was nothing to revoke.
async fn revoke_tunnel_everywhere(st: &ApiState, subject: &str, id: &str) -> bool {
    // #38 DL2: grab the hostnames before revoke so we can clear their DNS afterward.
    let hostname = st.tunnels.tunnel_hostname(subject, id).ok().flatten();
    let key_host = st.tunnels.key_host_of(id).ok().flatten().filter(|_| hostname.is_some());
    // `revoke` returns the removed tunnel's routing token (owner-scoped).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let Ok(Some(routing_token)) = st.tunnels.revoke(subject, id, now) else {
        return false;
    };
    // edge_mesh Phase 0: the tunnel row is gone either way, so its ownership
    // record must not keep claiming an edge still holds this token.
    st.edge_mesh.forget(&routing_token);
    // Auto-delete the A records so a revoked tunnel leaves no orphaned DNS.
    if let Some(dns) = &st.dns {
        for host in hostname.iter().chain(key_host.iter()) {
            if let Err(e) = dns.client.clear_a(host).await {
                eprintln!("ct-cp: DNS A-record delete for {host} failed: {e}");
            }
        }
    }
    if let Some(edge) = &st.edge_admin {
        // The DB row is already gone. A push that does not get through is recorded and
        // retried (`edge_push`) -- until it lands the tunnel may still be serving, which
        // the tunnels page says. #936: token in the `x-ct-routing-token` header. The edge drops
        // every host it authorized for the token, the key origin's too.
        if let Err(why) = crate::edge_push::send_revoke(&edge.url, edge.token.as_ref(), &routing_token).await {
            eprintln!("ct-cp: edge revoke for tunnel {id} failed: {why} -- queued for retry");
            crate::edge_push::remember_failed(&st.tunnels, crate::storage::EDGE_PUSH_REVOKE, &routing_token, id, Some(subject));
        }
    }
    true
}

#[derive(Deserialize)]
struct RenameTunnelForm {
    name: String,
}

/// `POST /portal/tunnels/:id/rename` (2026-09-01, operator ask): a tunnel's
/// display `name` was previously settable only at creation, with no way to
/// relabel an existing one -- as the owned-tunnel list grows, an unchangeable
/// name makes tunnels hard to tell apart. Owner-scoped via
/// `SqliteTunnelStore::rename` itself (unknown id or someone else's tunnel
/// both come back `Ok(false)`, same "existence leaks nothing" posture every
/// other owner-scoped tunnel action here already follows); a blank-after-trim
/// or over-60-char name is rejected rather than silently truncated/ignored.
async fn rename_tunnel(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RenameTunnelForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.rename(&subject, &id, &form.name) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

#[derive(Deserialize)]
struct RestBridgeForm {
    mode: String,
}

/// `POST /portal/tunnels/:id/agent-bridge` (2026-09-01, llm2 proposal Phase 4): the
/// owner-facing toggle for `SqliteTunnelStore::set_rest_bridge_mode` -- three-way
/// (off/ephemeral/permanent), same owner-scoped "existence leaks nothing" posture as
/// `rename_tunnel` above, and the same store call already force-enables the login
/// gate atomically when turning the bridge on (see that function's own doc).
async fn set_tunnel_rest_bridge(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RestBridgeForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.set_rest_bridge_mode(&subject, &id, form.mode.trim()) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

#[derive(Deserialize)]
struct BridgeGrantForm {
    channel_id: String,
    grant_hex: String,
}

/// `POST /portal/tunnels/:id/agent-bridge/grant` (Agent-bridges-v2): the owner
/// pastes the channel id + `CT_CHANNEL_GRANT` hex they minted locally (via
/// their own agent's `channel/grant` tool) admitting THIS deployment's shared
/// bridge identity into the tunnel's channel -- this route never mints a grant
/// itself, only stores what's pasted (`SqliteTunnelStore::set_bridge_grant`'s
/// own doc). Rejected (400) unless the hex actually decodes, its own encoded
/// channel matches the separately-pasted `channel_id` (catches "right grant,
/// wrong tunnel's form" before it's stored), AND its `holder` matches the
/// CONFIGURED bridge identity's own public key -- storing a grant for a
/// different holder than what this deployment will actually dial with would
/// silently never work, and worse, would look successfully saved. Owner-scoped
/// exactly like `set_tunnel_rest_bridge` above -- "existence leaks nothing": an
/// unknown/foreign tunnel id 404s, never a 403.
///
/// **Also self-admits the bridge as a channel member** (fixed 2026-09-02): the
/// bridge signs its own Noise-key attestation with its already-in-process key and
/// calls `add_member` for the pasted `channel_id`, BEFORE the grant is stored --
/// a channel not yet registered under the caller's own account (400, tells them
/// to `channel register` first) never gets a doomed grant saved. Before this fix,
/// pasting a grant only ever stored the hex; the edge resolves admission from the
/// channel's attested member roster, not from a floating grant, so the bridge was
/// never actually admitted no matter how correctly everything else was set up.
async fn set_tunnel_bridge_grant(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<BridgeGrantForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let Some(bridge) = &st.bridge else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "agent bridge dialer not configured on this deployment",
        )
            .into_response();
    };
    // "Existence leaks nothing" (matches every other tunnel route in this file): a
    // non-owner or unknown tunnel id must 404 before ANY other check runs -- in
    // particular before the channel-membership check below, which would otherwise
    // leak a different signal (400 "channel isn't yours") for a tunnel the caller
    // doesn't even own.
    match st.tunnels.owns(&subject, &id) {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(e) => return internal_error("set_tunnel_bridge_grant/owns", e).into_response(),
    }
    let channel_id = match hex_decode(form.channel_id.trim()).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(b) => b,
        None => return (StatusCode::BAD_REQUEST, "channel id must be 64 hex characters").into_response(),
    };
    let grant_hex = form.grant_hex.trim().to_string();
    let grant_bytes = match hex_decode(&grant_hex) {
        Some(b) => b,
        None => return (StatusCode::BAD_REQUEST, "grant must be valid hex").into_response(),
    };
    let grant = match ct_common::channel::SignedChannelGrant::decode(&grant_bytes) {
        Ok(g) => g,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("could not decode grant: {e}")).into_response(),
    };
    if grant.grant.channel.0 != channel_id {
        return (
            StatusCode::BAD_REQUEST,
            "channel id doesn't match the channel encoded in the grant",
        )
            .into_response();
    }
    if grant.grant.holder != bridge.holder.verifying_key().to_bytes() {
        return (
            StatusCode::BAD_REQUEST,
            "grant's holder doesn't match this deployment's published bridge holder pubkey -- \
             mint the grant against the pubkey shown on this page",
        )
            .into_response();
    }
    // 2026-09-02 fix: pasting a grant here used to only validate+store the hex --
    // it never actually admitted the bridge as a member of the channel, so the edge
    // (which resolves admission from the channel's attested member roster, not from
    // a floating grant) refused it no matter how correctly everything else was
    // configured. The bridge identity already lives in-process right here (`bridge`),
    // so it can sign its own attestation and self-admit -- no separate step for the
    // tunnel owner, no private key ever needs to leave this process.
    use ed25519_dalek::Signer;
    let bridge_noise_pubkey = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(bridge.noise_private));
    let bridge_holder_pubkey = bridge.holder.verifying_key().to_bytes();
    let attestation = bridge
        .holder
        .sign(&ct_common::channel::member_noise_attest_bytes(
            &ct_common::channel::ChannelId(channel_id),
            &bridge_holder_pubkey,
            bridge_noise_pubkey.as_bytes(),
        ))
        .to_bytes();
    match st.channels.add_member(
        &ct_common::channel::ChannelId(channel_id),
        &subject,
        &bridge_holder_pubkey,
        bridge_noise_pubkey.as_bytes(),
        &attestation,
    ) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::BAD_REQUEST,
                "this channel isn't registered under your account -- run `ct-agent channel register` for it \
                 first, then paste the grant again"
                    .to_string(),
            )
                .into_response()
        }
        Err(e) => return internal_error("set_tunnel_bridge_grant/add_member", e).into_response(),
    }
    match st.tunnels.set_bridge_grant(&subject, &id, &grant_hex) {
        Ok(true) => Redirect::to("/portal/agent-bridges").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

#[derive(Deserialize)]
struct BridgeCallForm {
    tool: String,
    #[serde(default)]
    arguments: Option<String>,
}

/// `POST /portal/tunnels/:id/agent-bridge/call` (Agent-bridges-v2): dial this
/// tunnel's own agent over the platform's own channel broker (via the grant
/// stored by [`set_tunnel_bridge_grant`]) and invoke one bridge tool, showing
/// the raw JSON-RPC result -- or the dial's own error text -- back to the
/// owner. Owner-scoped exactly like every other tunnel action here -- "existence
/// leaks nothing": an unknown/foreign tunnel id 404s. A tunnel with no stored
/// grant yet also 404s (nothing to dial with); no configured bridge identity on
/// this deployment is a 503, never a panic.
async fn call_tunnel_bridge_tool(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<BridgeCallForm>,
) -> Response {
    let arguments: serde_json::Value = match form.arguments.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, format!("arguments must be valid JSON: {e}")).into_response(),
        },
        None => serde_json::json!({}),
    };
    dial_bridge_tool(st, headers, id, form.tool.trim().to_string(), arguments).await
}

/// Shared by every route that invokes a `bridge/*` tool -- the generic
/// `/agent-bridge/call` form (raw tool name + JSON arguments) and the structured,
/// real-input-field routes below (allow-list add/remove, manifest install). Owner-
/// scoped exactly like every other tunnel action here -- "existence leaks nothing":
/// an unknown/foreign tunnel id 404s. A tunnel with no stored grant yet also 404s
/// (nothing to dial with); no configured bridge identity on this deployment is a
/// 503, never a panic.
async fn dial_bridge_tool(
    st: ApiState,
    headers: HeaderMap,
    id: String,
    tool: String,
    arguments: serde_json::Value,
) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let subject = claims.subject.clone();
    let Some(bridge) = st.bridge.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "agent bridge dialer not configured on this deployment",
        )
            .into_response();
    };
    let grant_hex = match st.tunnels.bridge_grant(&subject, &id) {
        Ok(Some(g)) => g,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                "no bridge grant stored for this tunnel yet -- paste one on the Agent bridges page first",
            )
                .into_response()
        }
        Err(e) => return internal_error("dial_bridge_tool/bridge_grant", e).into_response(),
    };
    let grant_bytes = match hex_decode(grant_hex.trim()) {
        Some(b) => b,
        None => return internal_error("dial_bridge_tool/decode", "stored bridge grant is not valid hex").into_response(),
    };
    let grant = match ct_common::channel::SignedChannelGrant::decode(&grant_bytes) {
        Ok(g) => g,
        Err(e) => return internal_error("dial_bridge_tool/grant_decode", e).into_response(),
    };
    let claims_email = claims.email;
    let noise_hex = bridge_noise_hex(&bridge);
    match ct_common::channel_dial::dial_and_call(
        bridge.broker_addr,
        bridge.relay_addr,
        grant,
        bridge.holder.as_ref(),
        &bridge.noise_private,
        &tool,
        arguments,
    )
    .await
    {
        Ok(result) => {
            // #781: a successful `bridge/status`/`bridge/config` reply is the only place
            // the fleet page can learn the agent version / readiness from, so cache it
            // here -- best-effort, a cache write failure never fails the call itself.
            if let Err(e) = st.tunnels.record_bridge_probe(&subject, &id, &tool, &result, fleet::unix_now()) {
                eprintln!("ct-cp portal: dial_bridge_tool/record_bridge_probe: {e}");
            }
            Html(bridge_call_result_html(&id, &tool, Ok(&result), &noise_hex, claims_email.as_deref())).into_response()
        }
        Err(e) => Html(bridge_call_result_html(&id, &tool, Err(&e), &noise_hex, claims_email.as_deref())).into_response(),
    }
}

#[derive(Deserialize)]
struct BridgeManifestInstallForm {
    manifest_location: String,
    project_name: String,
}

/// `POST /portal/tunnels/:id/agent-bridge/manifest/install` -- a real
/// manifest-picker + project-name input pair instead of the generic call form's
/// raw JSON, dispatching to `bridge/manifest-install`. The agent's own
/// `CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL` opt-out (if set) still refuses this
/// at the agent, regardless of what this route allows through.
async fn install_bridge_manifest(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<BridgeManifestInstallForm>,
) -> Response {
    let manifest_location = form.manifest_location.trim().to_string();
    let project_name = form.project_name.trim().to_string();
    if manifest_location.is_empty() || project_name.is_empty() {
        return (StatusCode::BAD_REQUEST, "manifest_location and project_name are both required").into_response();
    }
    dial_bridge_tool(
        st,
        headers,
        id,
        "bridge/manifest-install".to_string(),
        serde_json::json!({ "manifest_location": manifest_location, "project_name": project_name }),
    )
    .await
}

// ---- #763 structured bridge-result rendering ------------------------------------------
//
// Every value below comes from the owner's agent over the channel and is untrusted: it is
// passed through `escape` before it reaches the page, including the values that end up
// inside a `copyText(...)` onclick. The customer `page()` stylesheet has no table rules
// (`table.data` lives in the admin shell only), so the tables carry inline styles that
// borrow the page's own tokens.

const BRIDGE_TABLE_STYLE: &str = "width:100%;border-collapse:collapse;font-size:.89rem";
const BRIDGE_TH_STYLE: &str = "text-align:left;padding:.5rem .6rem;border-bottom:1px solid var(--border);\
color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.04em";
const BRIDGE_TD_STYLE: &str = "padding:.5rem .6rem;border-bottom:1px solid #21262d;vertical-align:top";

/// One table from already-rendered (escaped) header and cell HTML.
fn bridge_table_html(headers: &[&str], rows: &[Vec<String>]) -> String {
    let head = headers
        .iter()
        .map(|h| format!(r#"<th style="{BRIDGE_TH_STYLE}">{h}</th>"#))
        .collect::<String>();
    let body = rows
        .iter()
        .map(|cells| {
            let tds = cells.iter().map(|c| format!(r#"<td style="{BRIDGE_TD_STYLE}">{c}</td>"#)).collect::<String>();
            format!("<tr>{tds}</tr>")
        })
        .collect::<String>();
    format!(
        r#"<div style="overflow-x:auto"><table style="{BRIDGE_TABLE_STYLE}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"#
    )
}

/// A JSON value as one table cell: strings as `<code>`, everything else as compact JSON.
fn bridge_json_cell_html(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => format!("<code>{}</code>", escape(s)),
        other => escape(&other.to_string()),
    }
}

/// A JSON value as plain text: booleans as on/off, strings bare, everything else compact JSON.
fn bridge_json_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Bool(true) => "on".to_string(),
        serde_json::Value::Bool(false) => "off".to_string(),
        serde_json::Value::String(s) => escape(s),
        other => escape(&other.to_string()),
    }
}

/// The first 16 characters of a long hex string plus a Copy button carrying the whole
/// value. The value is JS-string-escaped BEFORE the HTML escape so a quote in it can
/// neither leave the attribute nor the JS literal.
fn bridge_short_hex_html(full: &str) -> String {
    let short: String = full.chars().take(16).collect();
    let ellipsis = if full.chars().count() > 16 { "…" } else { "" };
    let js = full.replace('\\', "\\\\").replace('\'', "\\'");
    format!(
        r#"<code>{short}{ellipsis}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{js}')">Copy</button>"#,
        short = escape(&short),
        js = escape(&js),
    )
}

/// The pretty-printed reply behind a "Raw JSON" disclosure -- always present, so nothing the
/// structured view leaves out is lost.
fn bridge_raw_json_html(v: &serde_json::Value) -> String {
    format!(
        "<details><summary>Raw JSON</summary><pre><code>{}</code></pre></details>",
        escape(&serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()))
    )
}

/// The per-tool structured view of one successful bridge call, always followed by the raw
/// JSON. Unknown tools and replies of an unexpected shape get the raw block alone.
fn bridge_result_body_html(id: &str, tool: &str, v: &serde_json::Value) -> String {
    let structured = match tool {
        "bridge/status" => bridge_status_html(v),
        "bridge/config" => bridge_config_html(v),
        "bridge/channel-members" => bridge_members_html(v),
        "bridge/allowlist-list" => bridge_allowlist_html(v),
        "bridge/manifest-list" => bridge_manifest_list_html(id, v),
        "bridge/manifest-install" => bridge_install_report_html(v),
        _ => None,
    };
    format!("{}{}", structured.unwrap_or_default(), bridge_raw_json_html(v))
}

/// `bridge/status`: every top-level field as a key/value row.
fn bridge_status_html(v: &serde_json::Value) -> Option<String> {
    let obj = v.as_object()?;
    let rows = obj
        .iter()
        .map(|(k, val)| {
            format!(
                r#"<div class="row"><span class="k">{}</span><span class="v">{}</span></div>"#,
                escape(k),
                bridge_json_cell_html(val)
            )
        })
        .collect::<String>();
    Some(format!("<div>{rows}</div>"))
}

/// `bridge/config`: which of the sidecar's optional features are on, and for each that is
/// off, the exact sidecar setting that turns it on. Every env var here is set on the
/// agent's `channel --serve` sidecar, never in this portal. Keys not listed render with an
/// empty hint; keys not sent (older agents send fewer) are simply absent.
fn bridge_config_hint_html(key: &str, value: &serde_json::Value) -> &'static str {
    let off = matches!(value, serde_json::Value::Bool(false)) || value.as_str() == Some("none");
    let on = matches!(value, serde_json::Value::Bool(true));
    match key {
        "manifest_registry_configured" if off => {
            "Set <code>CT_MANIFEST_REGISTRY_URL</code> (the <code>https://</code> base URL of the manifest registry) \
             on the sidecar -- needed for the manifest list."
        }
        "cp_url_configured" if off => {
            "Set <code>CT_AGENT_CP_URL</code> (this plane's API base URL) on the sidecar -- needed for channel \
             members and the allow-list."
        }
        "channel_id_configured" if off => {
            "Set <code>CT_CHANNEL_ID</code> (or <code>CT_GRANT_CHANNEL</code>) on the sidecar."
        }
        "oidc_credential" if off => {
            "Run <code>ct-agent login</code> where the sidecar runs (or mount the token file and set \
             <code>CT_AGENT_LOGIN_TOKEN_FILE</code>, or set <code>CT_OIDC_TOKEN</code>) -- needed for channel \
             members and the allow-list."
        }
        "manifest_trust_allowlist_configured" if off => {
            "Set <code>CT_MANIFEST_TRUST_ALLOWLIST</code> or <code>CT_MANIFEST_TRUST_ALLOWLIST_FILE</code> \
             (the publisher pubkeys the agent trusts) on the sidecar -- needed for installs."
        }
        "manifest_work_dir_configured" if off => {
            "Set <code>CT_MANIFEST_WORK_DIR</code> on the sidecar -- needed for installs."
        }
        "docker_available" if off => {
            "The sidecar has no <code>docker</code> CLI, so compose manifests cannot be installed from it \
             (binary manifests can)."
        }
        "manifest_install_disabled" if on => {
            "The agent's owner opted out of remote installs via \
             <code>CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL</code>; installs from here are refused."
        }
        _ => "",
    }
}

/// `bridge/config`: a Feature / State / How to enable table.
fn bridge_config_html(v: &serde_json::Value) -> Option<String> {
    let obj = v.as_object()?;
    let rows = obj
        .iter()
        .map(|(k, val)| {
            vec![
                format!("<code>{}</code>", escape(k)),
                bridge_json_text(val),
                bridge_config_hint_html(k, val).to_string(),
            ]
        })
        .collect::<Vec<_>>();
    Some(bridge_table_html(&["Feature", "State", "How to enable"], &rows))
}

/// A list of objects as a table whose columns are the union of their keys in first-seen
/// order. `None` when any element is not an object.
fn bridge_objects_table_html(items: &[serde_json::Value]) -> Option<String> {
    let mut columns: Vec<&str> = Vec::new();
    for item in items {
        for k in item.as_object()?.keys() {
            if !columns.contains(&k.as_str()) {
                columns.push(k);
            }
        }
    }
    let rows = items
        .iter()
        .map(|item| {
            columns
                .iter()
                .map(|c| item.get(*c).map(bridge_json_cell_html).unwrap_or_default())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let headers = columns.iter().map(|c| escape(c)).collect::<Vec<_>>();
    Some(bridge_table_html(&headers.iter().map(String::as_str).collect::<Vec<_>>(), &rows))
}

/// `bridge/channel-members`: a bare array of members, or `{"members": [...]}`.
fn bridge_members_html(v: &serde_json::Value) -> Option<String> {
    let items = v.as_array().or_else(|| v.get("members")?.as_array())?;
    if items.is_empty() {
        return Some(r#"<p class="help">No members.</p>"#.to_string());
    }
    bridge_objects_table_html(items)
}

/// `bridge/allowlist-list`: `{"emails": [...]}` as a list.
fn bridge_allowlist_html(v: &serde_json::Value) -> Option<String> {
    let emails = v.get("emails")?.as_array()?;
    if emails.is_empty() {
        return Some(r#"<p class="help">No e-mails allow-listed.</p>"#.to_string());
    }
    let items = emails.iter().map(|e| format!("<li>{}</li>", bridge_json_cell_html(e))).collect::<String>();
    Some(format!("<ul>{items}</ul>"))
}

/// Where an install of one listed manifest should fetch it from: the entry's own
/// `manifest_url`, else `{registry_url}/manifests/{manifest_id}` when the registry is known,
/// else the bare id (the agent resolves it against its own registry).
fn bridge_manifest_location(entry: &serde_json::Value, registry_url: Option<&str>) -> String {
    if let Some(url) = entry.get("manifest_url").and_then(serde_json::Value::as_str) {
        return url.to_string();
    }
    let id = entry.get("manifest_id").and_then(serde_json::Value::as_str).unwrap_or_default();
    match registry_url {
        Some(base) if !id.is_empty() => format!("{}/manifests/{id}", base.trim_end_matches('/')),
        _ => id.to_string(),
    }
}

/// The inline install form for one listed manifest (empty when there is nothing to locate).
fn bridge_manifest_install_form_html(id: &str, location: &str) -> String {
    if location.is_empty() {
        return String::new();
    }
    format!(
        r#"<form class="inline" method="post" action="/portal/tunnels/{id}/agent-bridge/manifest/install">
 <input type="hidden" name="manifest_location" value="{location}">
 <input type="text" name="project_name" required placeholder="new-project-name" size="18">
 <button type="submit" class="btn sec">Install</button>
</form>"#,
        location = escape(location),
    )
}

/// `bridge/manifest-list`: a bare array, or `{"registry_url": ..., "manifests": [...]}`, as a
/// table with one install form per entry.
fn bridge_manifest_list_html(id: &str, v: &serde_json::Value) -> Option<String> {
    let items = v.as_array().or_else(|| v.get("manifests")?.as_array())?;
    let registry_url = v.get("registry_url").and_then(serde_json::Value::as_str);
    if items.is_empty() {
        return Some(r#"<p class="help">The registry has no manifests yet.</p>"#.to_string());
    }
    let id = escape(id);
    let text = |entry: &serde_json::Value, key: &str| entry.get(key).map(bridge_json_cell_html).unwrap_or_default();
    let short_hex = |entry: &serde_json::Value, key: &str| {
        entry.get(key).and_then(serde_json::Value::as_str).map(bridge_short_hex_html).unwrap_or_default()
    };
    let mut rows = Vec::with_capacity(items.len());
    for entry in items {
        entry.as_object()?;
        rows.push(vec![
            text(entry, "name"),
            text(entry, "version"),
            text(entry, "installer_kind"),
            text(entry, "guardrail_verdict"),
            short_hex(entry, "publisher_pubkey"),
            short_hex(entry, "manifest_id"),
            text(entry, "published_at"),
            bridge_manifest_install_form_html(&id, &bridge_manifest_location(entry, registry_url)),
        ]);
    }
    let headers = ["Name", "Version", "Kind", "Verdict", "Publisher", "Manifest id", "Published", "Install"];
    Some(format!(
        r#"{table}
<p class="help">Installs run on the agent's host under its own trust allow-list; the project name must be new
and unused there.</p>"#,
        table = bridge_table_html(&headers, &rows),
    ))
}

/// One "exit N, M ms" cell from an install step's `{exit_code, duration_ms}` object.
fn bridge_step_text(v: Option<&serde_json::Value>) -> String {
    let Some(step) = v else { return String::new() };
    match (step.get("exit_code"), step.get("duration_ms")) {
        (Some(code), Some(ms)) => format!("exit {}, {} ms", escape(&code.to_string()), escape(&ms.to_string())),
        _ => bridge_json_text(step),
    }
}

/// `bridge/manifest-install`: the agent's InstallReport, tagged by `status`.
fn bridge_install_report_html(v: &serde_json::Value) -> Option<String> {
    let field = |key: &str| v.get(key).map(bridge_json_cell_html).unwrap_or_default();
    let rows = |extra: Vec<(&'static str, String)>| {
        let mut all = vec![
            ("Manifest id", field("manifest_id")),
            ("Publisher", field("publisher_pubkey")),
            ("Project name", field("project_name")),
        ];
        all.extend(extra);
        let cells = all
            .into_iter()
            .filter(|(_, val)| !val.is_empty())
            .map(|(k, val)| vec![k.to_string(), val])
            .collect::<Vec<_>>();
        bridge_table_html(&["Field", "Value"], &cells)
    };
    match v.get("status").and_then(serde_json::Value::as_str)? {
        "ok" => {
            let table = rows(vec![
                ("Compose up", bridge_step_text(v.get("compose_up"))),
                ("Verify", bridge_step_text(v.get("verify"))),
                ("Sandbox", field("sandbox")),
            ]);
            let stdout = v
                .get("captured_stdout")
                .and_then(serde_json::Value::as_str)
                .map(|s| format!("<h2 class=\"muted\">Captured output</h2><pre><code>{}</code></pre>", escape(s)))
                .unwrap_or_default();
            Some(format!(r#"<p class="help"><strong>Installed.</strong></p>{table}{stdout}"#))
        }
        "failed" => {
            let step = v.get("step").map(bridge_json_text).unwrap_or_default();
            let detail = v.get("detail").map(bridge_json_text).unwrap_or_default();
            let table = rows(vec![("Sandbox", field("sandbox"))]);
            Some(format!(
                r#"<p class="help"><strong>Install failed at step {step}.</strong></p><p class="help">{detail}</p>{table}"#
            ))
        }
        "rejected" => {
            let reason = v.get("reason").map(bridge_json_text).unwrap_or_default();
            let table = rows(Vec::new());
            Some(format!(r#"<p class="help"><strong>Install rejected: {reason}</strong></p>{table}"#))
        }
        _ => None,
    }
}

/// The one hint that goes with a tool refusal, chosen by the agent's message text (first
/// match wins): each names exactly the setting to fix on the agent's `channel --serve`
/// sidecar. An unrecognised message gets no hint rather than a wrong one.
fn bridge_tool_error_hint_html(message: &str, noise_hex: &str) -> String {
    let hint = if message.contains("CT_MANIFEST_REGISTRY_URL") {
        "No manifest registry is configured on the sidecar. Set <code>CT_MANIFEST_REGISTRY_URL</code> to the \
         registry's <code>https://</code> base URL there and restart it."
            .to_string()
    } else if message.contains("CT_OIDC_TOKEN") || message.contains("ct-agent login") {
        "The sidecar has no plane login. Run <code>ct-agent login</code> on its host, or mount the token file \
         and set <code>CT_AGENT_LOGIN_TOKEN_FILE</code>, or set <code>CT_OIDC_TOKEN</code>."
            .to_string()
    } else if message.contains("CT_AGENT_CP_URL") {
        "Set <code>CT_AGENT_CP_URL</code> on the sidecar to this plane's API base URL.".to_string()
    } else if message.contains("not this agent's configured bridge peer") {
        format!(
            "The sidecar's <code>CT_CHANNEL_BRIDGE_PEER</code> does not equal this deployment's bridge Noise \
             pubkey <code>{}</code>. Restart it with that value.",
            escape(noise_hex)
        )
    } else if message.contains("CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL") {
        "The agent's owner opted out of remote installs (<code>CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL</code> \
         is set on the sidecar)."
            .to_string()
    } else if message.contains("CT_MANIFEST_TRUST_ALLOWLIST") {
        "Set the trust allow-list on the sidecar: <code>CT_MANIFEST_TRUST_ALLOWLIST</code> or \
         <code>CT_MANIFEST_TRUST_ALLOWLIST_FILE</code> (the publisher pubkeys it may install from)."
            .to_string()
    } else if message.contains("CT_MANIFEST_WORK_DIR") {
        "Set the work directory on the sidecar: <code>CT_MANIFEST_WORK_DIR</code>.".to_string()
    } else if message.contains("unknown tool") {
        "This agent's version does not offer this tool; upgrade <code>ct-agent</code> on the sidecar.".to_string()
    } else {
        return String::new();
    };
    format!(r#"<p class="help">{hint}</p>"#)
}

/// Render one bridge-tool call's outcome as a small standalone portal page. A success
/// gets the per-tool structured view of [`bridge_result_body_html`] (raw JSON always
/// kept behind a disclosure); a failure the [`ct_common::channel_dial::DialError`]'s
/// own `Display` text. #763: the two failures that mean "nobody served the channel" --
/// `NoPeer` (admitted, park window ran out partnerless) and `TimedOut` (a bounded phase,
/// in practice the same park, exceeded its deadline) -- additionally get one paragraph
/// naming the missing sidecar and the command that starts it (`noise_hex` is this
/// deployment's bridge Noise pubkey, its `CT_CHANNEL_BRIDGE_PEER`); a `ToolError` (the
/// agent answered, and refused) shows the agent's own message plus the one sidecar
/// setting it points at ([`bridge_tool_error_hint_html`]); every other error stays the
/// dialer's text alone, uninterpreted.
fn bridge_call_result_html(
    id: &str,
    tool: &str,
    result: Result<&serde_json::Value, &ct_common::channel_dial::DialError>,
    noise_hex: &str,
    email: Option<&str>,
) -> String {
    use ct_common::channel_dial::DialError;
    let (heading, body) = match result {
        Ok(v) => ("Result", bridge_result_body_html(id, tool, v)),
        Err(DialError::ToolError { message, .. }) => (
            "The agent refused the call",
            format!(
                r#"<p class="help">{message}</p>
{hint}"#,
                message = escape(message),
                hint = bridge_tool_error_hint_html(message, noise_hex),
            ),
        ),
        Err(e @ (DialError::NoPeer | DialError::TimedOut)) => (
            "Call failed",
            format!(
                r#"<p class="help">{err}</p>
<p class="help"><strong>No sidecar answered.</strong> This deployment was admitted to the
bridge's channel, but no <code>ct-agent channel --serve</code> process for this tunnel's agent
was parked on the other side within the broker's park window, so the call had nobody to reach.
The bridge grant is fine; what is missing is the serving sidecar on the agent's host:</p>
{command}"#,
                err = escape(&e.to_string()),
                command = bridge_serve_command_html(noise_hex),
            ),
        ),
        Err(e) => ("Call failed", format!("<p class=\"help\">{}</p>", escape(&e.to_string()))),
    };
    page(
        "Agent bridges",
        &format!(
            r#"<h1>{heading}: <code>{tool}</code></h1>
<p class="help">Tunnel <code>{id}</code></p>
{body}
<p><a class="btn sec" href="/portal/agent-bridges">Back to Agent bridges</a></p>"#,
            heading = heading,
            id = escape(id),
            tool = escape(tool),
            body = body,
        ),
        email,
    )
}

/// `POST /portal/tunnels/:id/reclaim-cert-slot` (#233): the customer's
/// explicit re-request after a lapsed claim window — the only way a lapsed
/// hostname re-enters the Gelb queue (never automatic, per the admission
/// broker's design: a lapse must cost the same as starting over, at the
/// back of the queue). Owner-scoped via the existing `tunnel_hostname`
/// lookup; a no-op (redirect, no error surfaced) for a stranger's tunnel id
/// or a hostname that isn't actually `lapsed` — [`SqliteTunnelStore::reclaim_cert_slot`]
/// itself already guards both.
async fn reclaim_cert_slot(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    if let Some(hostname) = st.tunnels.tunnel_hostname(&subject, &id).ok().flatten() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Err(e) = st.tunnels.reclaim_cert_slot(&subject, &hostname, now) {
            eprintln!("ct-cp: reclaim-cert-slot for {hostname} failed: {e}");
        }
    }
    Redirect::to("/portal/tunnels").into_response()
}

#[derive(Deserialize)]
struct CertClaimOptOutForm {
    /// Present (any value) when the portal checkbox was checked; absent when
    /// unchecked -- standard HTML checkbox-form semantics, not a boolean field.
    enabled: Option<String>,
}

/// `POST /portal/tunnels/:id/cert-claim-opt-out` (CADS-Tunnel#758): the owner's
/// own opt-out from the Gelb claim/lapse cycle -- "stop offering me a 48h window
/// I was never going to claim." Available to every plan (no gate, unlike
/// tunnel-sharing) -- this reduces load on the operator's own queue, not a paid
/// feature. Owner-scoped, same "existence leaks nothing" 404 posture as every
/// other tunnel toggle in this file.
async fn set_cert_claim_opt_out(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CertClaimOptOutForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.set_cert_claim_opt_out(&subject, &id, form.enabled.is_some()) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel".to_string()).into_response(),
        Err(e) => internal_error("set_cert_claim_opt_out", e).into_response(),
    }
}

/// `GET /portal/tunnels/:id/install` (#28): render the tokens (and how to use
/// them) to bring an agent up for one of the caller's own tunnels. A fresh,
/// single-use join token is minted per request and embedded via an env var.
/// The one-line installer (`/install.sh`/`/install.ps1`, #75) isn't live yet,
/// so its copy-paste blocks are deliberately not shown here for now.
///
/// The token is a secret: it is shown once to the authenticated owner and never
/// logged, cached or persisted anywhere in cleartext.
/// The Mesh-Plane tunnel rendezvous address (`host:mesh_edge_port`) a freshly
/// built `ct-agent` should point `CT_AGENT_EDGE` at — derived from the portal's
/// own public base URL (same host the edge's :443 front door and :4433 Mesh
/// Plane both serve) plus this deployment's real mesh edge port (`/network-info`,
/// [`crate::service::NetworkInfoResp`]), so the Install page never hardcodes or
/// guesses a port that could drift from the actual deployment.
/// Strip the scheme + any trailing slash from a portal base URL down to a bare
/// `host[:port]` -- the common first step for deriving any Mesh-Plane/Agent-Fabric
/// rendezvous address from the portal's own public origin (shared by
/// [`edge_host_port`] and [`channel_deployment`]).
fn portal_host(portal_base: &str) -> &str {
    portal_base
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
}

/// #512: the ONE source for the released ct-agent tag this repo points users at —
/// the repo-root `CT_AGENT_RELEASE` file, embedded at compile time. A release bump
/// is a one-file change; the help-site example's Dockerfile/compose defaults are
/// asserted against this same source by the install-page test, so the pin
/// scatter that caused the #502 class (seven pins, four values) cannot re-grow
/// around the user-facing install surfaces. (The wasm/relay-node/e2e build pins
/// are deliberately NOT tied to this: they are API-drift-gated, see #507.)
pub(crate) fn ct_agent_release_tag() -> &'static str {
    include_str!("../../../CT_AGENT_RELEASE").trim()
}

pub(crate) fn edge_host_port(portal_base: &str) -> String {
    format!("{}:{}", portal_host(portal_base), crate::service::NetworkInfoResp::from_env().mesh_edge_port)
}

/// How many unredeemed join tokens the Install page leaves outstanding per account: each view
/// mints a fresh one, so older ones are dropped beyond this many.
const INSTALL_PAGE_PENDING_JOIN_TOKENS: u32 = 10;

async fn install_page(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let subject = claims.subject;
    // Authorized = owner OR grantee (#29): a shared-with subject may also install
    // an agent for the tunnel. `None` when unknown or the caller isn't authorized.
    let routing_token = match st.tunnels.routing_token_if_authorized(&subject, &id) {
        Ok(Some(t)) => t,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such tunnel").into_response(),
        Err(e) => return internal_error("install_page/routing_token_if_authorized", e).into_response(),
    };
    // Best-effort: a Mesh-Plane-only tunnel (no DNS configured) has no
    // hostname, and this must never fail the page over that -- only the
    // env block's CT_AGENT_HOSTNAME line is affected, not the tunnel's
    // actual tokens above.
    let hostname = st.tunnels.hostname_if_authorized(&subject, &id).ok().flatten();
    if let Some((status, msg)) = crate::service::blocked_account_refusal(&st.ledger, &subject) {
        return (status, msg).into_response();
    }
    // Mint a fresh single-use join token bound to the customer (subject as tenant).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let token = match st.enrollment.issue_join_token_keeping_newest(&TenantId(subject.clone()), now, INSTALL_PAGE_PENDING_JOIN_TOKENS) {
        Ok(t) => hex(&t.0),
        Err(e) => return internal_error("install_page/issue_join_token", e).into_response(),
    };
    let edge_host = edge_host_port(&st.portal_base);
    // #502-class audit finding (2026-08-14): this used to clone CADS-Tunnel and build
    // its `-p ct-agent` GIT DEPENDENCY -- pinned at a v0.3.0-era rev, months behind
    // the released agent (missing the #16 UDP fallback, the whole v0.4.x line, and
    // the #494 first-contact fix). Every self-service install got a stale agent that
    // LOOKED broken for its first minute. Build the standalone release tag instead;
    // bump this tag alongside releases.
    let tag = ct_agent_release_tag();
    let build_cmd = format!(
        "git clone https://github.com/scimbe/ct-agent.git && cd ct-agent && git checkout {tag}\ndocker run --rm -v \"$PWD\":/work -w /work rust:1-slim \\\n  cargo build --release --locked -p ct-agent --bin ct-agent\n# binary is now at ./target/release/ct-agent -- no Rust toolchain needed on your machine\n# (or skip the build: download a prebuilt binary from https://github.com/scimbe/ct-agent/releases/tag/{tag})"
    );
    let build_cmd = build_cmd.as_str();
    // Only this tunnel's own already-assigned hostname -- never a value the
    // caller supplies -- so the agent never has to copy it by hand from the
    // tunnels list, and can never accidentally (or otherwise) end up with a
    // hostname it doesn't actually own in its own .env. Omitted entirely for
    // a Mesh-Plane-only tunnel (no DNS configured, so no hostname exists).
    // #721: a tunnel with an assigned hostname exists to serve real public HTTPS
    // traffic -- that only happens via the Browser Plane (`register_host`, edge/state.rs),
    // which only ever runs when CT_AGENT_MODE=browser. Without this line, `ct-agent
    // onboard` still succeeds (Mesh-Plane registration is real, DB shows Connected/Gelb)
    // but the edge's SNI routing table never gets an entry for the host, so every real
    // browser connection fails with "no tunnel registered for host" -- reproduced live
    // for a self-service tunnel that used this page's env block as-is.
    let hostname_line = hostname
        .as_deref()
        .map(|h| format!("\nCT_AGENT_MODE=browser   # this tunnel has a public hostname -- serve it over the Browser Plane, not just Mesh-Plane channels\nCT_AGENT_HOSTNAME={h}   # this tunnel's own assigned hostname -- for CT_AGENT_MODE=browser and `ct-agent certificate`"))
        .unwrap_or_default();
    // #113-ui-issuer: also in the SAME .env this page already has the reader `source`
    // before running the agent -- so `ct-agent login` (Agent-Fabric channels) needs
    // nothing typed beyond the command itself, no separate value to look up or copy.
    // CT_OIDC_ISSUER is a public realm URL, not a credential -- safe to bake in
    // directly, same trust level as CT_AGENT_CP_URL/CT_AGENT_EDGE above. Omitted
    // entirely (not a broken placeholder) when OIDC isn't configured at all.
    let oidc_issuer_line = st
        .oidc_issuer
        .as_deref()
        .map(|iss| format!("\nCT_OIDC_ISSUER={iss}   # only needed for `ct-agent login` (Agent-Fabric channels, optional)"))
        .unwrap_or_default();
    let env_block = format!(
        "CT_AGENT_JOIN_TOKEN={jt}\nCT_AGENT_TOKEN={rt}\nCT_AGENT_ID={id}\nCT_AGENT_CP_URL={cp}\nCT_AGENT_EDGE={edge}\nCT_AGENT_EDGE_CERT_URL={cp}{hostname_line}{oidc_issuer_line}\nCT_AGENT_ORIGIN=127.0.0.1:8080   # <- change to your own service's host:port",
        jt = token,
        rt = routing_token,
        id = id,
        cp = st.portal_base,
        edge = edge_host,
    );
    let run_cmd = "set -a; source .env; set +a\n./target/release/ct-agent onboard";
    // Windows/PowerShell has no `source` concept, so `.env` isn't picked up on
    // its own -- ct-agent has no built-in dotenv support (only reads live
    // process env vars, confirmed: no dotenv-family crate in this workspace),
    // so the bash step's `source .env` is doing real, necessary work of
    // exporting each line into the shell that PowerShell needs an equivalent
    // for. The `.env` file content itself stays the SAME single source of
    // truth above (not duplicated here) -- only this run step gets a second,
    // OS-appropriate form. `.exe` under `target\release\` is the standard
    // Cargo cross-compile convention (this repo has no Windows CI/build docs
    // that say otherwise).
    let run_cmd_ps = "Get-Content .env | ForEach-Object {\n  if ($_ -match '^\\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {\n    $value = $matches[2] -replace '\\s+#.*$', ''\n    [System.Environment]::SetEnvironmentVariable($matches[1], $value.Trim(), 'Process')\n  }\n}\n.\\target\\release\\ct-agent.exe onboard";
    // #113-ui-issuer: Agent-Fabric channels (`ct-agent channel register`/`allowlist`)
    // need a separate OIDC bearer token, obtained via `ct-agent login`. CT_OIDC_ISSUER
    // now rides in the SAME .env block above (sourced before this ever runs), so
    // nothing here needs to repeat or re-derive it -- just the bare command. Omitted
    // entirely (no broken/empty section) when OIDC isn't configured on this
    // deployment at all.
    let channel_login_section = if st.oidc_issuer.is_some() {
        r#"<h2>Optional: log in for Agent-Fabric channels</h2>
<p class="help">Only needed if this agent will also use
<a href="https://github.com/scimbe/ct-agent/blob/main/docs/channel.md">channels</a>
(<code>channel register</code>/<code>channel allowlist</code>) -- plain tunnelling above needs
none of this. Run once, on the same machine, after sourcing the <code>.env</code> above
(it already carries <code>CT_OIDC_ISSUER</code>):</p>
<div class="code-block">
 <div class="code-block-head"><span>shell</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
 <pre><code>./target/release/ct-agent login</code></pre>
</div>
<p class="help">Prints a URL + short code -- open it in any browser and authorize. The token is
then stored and refreshed automatically; <code>channel register</code>/<code>allowlist</code> pick
it up with no further setup.</p>
"#
        .to_string()
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Install an agent</h1>
<p class="help">Save this <strong>on the machine you want to expose</strong> &mdash;
the <em>origin</em>: the server or device running the service you are tunnelling,
not the device you are reading this on. The agent connects out to the relay and
serves your origin through it (no inbound firewall port needed).</p>

<h2>Save your tunnel's tokens into a <code>.env</code> file</h2>
<p class="k"><strong>Single-use join token — shown only once; reopen this Install page for a fresh one.</strong></p>
<p class="help">Minted ready to use &mdash; accepted immediately, no separate approval step. Save this
as <code>.env</code> <strong>next to the binary, on the machine you want to expose</strong>.</p>
<div class="code-block">
 <div class="code-block-head"><span>.env</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
 <pre><code>{env_block}</code></pre>
</div>

<details>
 <summary>How to bring your tunnel up with these tokens</summary>
 <p class="help">For doing it yourself by hand, step by step. If you'd rather have an AI agent do
 this part for you instead, use the Claude Code prompt on the
 <a href="/#get-started">landing page</a> — it downloads, builds, and runs all of this on its own.</p>
 <h3>1. Build <code>ct-agent</code> (Docker, no Rust toolchain needed)</h3>
 <div class="code-block">
  <div class="code-block-head"><span>shell</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{build_cmd}</code></pre>
 </div>
 <h3>2. Run it</h3>
 <div class="tab-row">
  <button type="button" class="tab-btn active" onclick="showTab(this,'run-bash')">bash</button>
  <button type="button" class="tab-btn" onclick="showTab(this,'run-powershell')">PowerShell</button>
 </div>
 <div class="code-block" id="run-bash" data-tab="bash">
  <div class="code-block-head"><span>bash</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{run_cmd}</code></pre>
 </div>
 <div class="code-block" id="run-powershell" data-tab="powershell" style="display:none">
  <div class="code-block-head"><span>PowerShell</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{run_cmd_ps}</code></pre>
 </div>
 <p class="help">That's it &mdash; <code>ct-agent</code> redeems the join token, binds your tunnel's
 routing token, and starts serving your origin through the relay end-to-end encrypted. A one-line
 installer is planned but not ready yet (#75). See the
 <a href="https://github.com/scimbe/CADS-Tunnel/blob/main/docs/onboarding/quickstart.md">onboarding guide</a>
 for troubleshooting.</p>
</details>

{channel_login_section}
<a class="btn sec" href="/portal/tunnels">Back to tunnels</a>"#,
    );
    Html(page("install", &body, claims.email.as_deref())).into_response()
}

/// A subject to grant tunnel access to.
#[derive(Deserialize)]
struct GrantForm {
    grantee: String,
}

/// Map a grant-management result: `NotOwner` (or unknown tunnel) -> 404 so a
/// non-owner cannot even probe a tunnel's sharing; DB errors -> 500.
fn grant_err(e: GrantError) -> Response {
    match e {
        GrantError::NotOwner => (StatusCode::NOT_FOUND, "no such tunnel").into_response(),
        GrantError::Db(e) => internal_error("grant_err", e).into_response(),
    }
}

/// `GET /portal/tunnels/:id/grants` (#29): list the subjects a tunnel is shared
/// with + an add form. Owner-only.
async fn grants_page(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.list_grants(&claims.subject, &id) {
        Ok(grantees) => Html(grants_html(&id, &grantees, claims.email.as_deref())).into_response(),
        Err(e) => grant_err(e),
    }
}

/// `POST /portal/tunnels/:id/grants` (#29): grant a subject access. Owner-only.
async fn add_grant(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<GrantForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    if let Some((status, msg)) = crate::service::blocked_account_refusal(&st.ledger, &subject) {
        return (status, msg).into_response();
    }
    let grantee = form.grantee.trim();
    if grantee.is_empty() {
        return (StatusCode::BAD_REQUEST, "grantee required").into_response();
    }
    if !crate::portal::is_safe_identifier(grantee) {
        return (StatusCode::BAD_REQUEST, "malformed grantee").into_response();
    }
    match st.tunnels.grant_capped(
        &subject,
        &id,
        grantee,
        crate::service::owner_cap("CT_CP_MAX_GRANTS_PER_TUNNEL", crate::service::DEFAULT_MAX_GRANTS_PER_TUNNEL),
    ) {
        Ok(crate::storage::AddOutcome::Added) => Redirect::to(&format!("/portal/tunnels/{id}/grants")).into_response(),
        // Unknown tunnel and not-the-owner stay indistinguishable (404), as before.
        Ok(crate::storage::AddOutcome::NotOwner) => grant_err(GrantError::NotOwner),
        Ok(crate::storage::AddOutcome::OverLimit) => {
            (StatusCode::FORBIDDEN, "this tunnel is already shared with the maximum number of subjects").into_response()
        }
        Err(e) => grant_err(e),
    }
}

/// `POST /portal/tunnels/:id/grants/:grantee/delete` (#29): revoke a grant. Owner-only.
async fn delete_grant(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path((id, grantee)): Path<(String, String)>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.revoke_grant(&subject, &id, &grantee) {
        Ok(_) => Redirect::to(&format!("/portal/tunnels/{id}/grants")).into_response(),
        Err(e) => grant_err(e),
    }
}

fn grants_html(id: &str, grantees: &[String], email: Option<&str>) -> String {
    let rows = if grantees.is_empty() {
        "<p class=\"k\">Not shared with anyone yet.</p>".to_string()
    } else {
        grantees
            .iter()
            .map(|g| {
                // The grantee goes into the action as ONE percent-encoded path segment, so a
                // `/`, `?`, `#` or `..` in a stored value cannot redirect the Revoke click
                // to another route. A value no encoding can express (`.`/`..`) is listed
                // without a button rather than with a wrong one.
                let revoke = match crate::portal::segment_url(&format!("/portal/tunnels/{}/grants/", escape(id)), g, "/delete") {
                    Some(action) => format!(
                        r#"
 <form class="inline" method="post" action="{action}">
  <button class="sec" type="submit">Revoke</button></form>"#
                    ),
                    None => String::new(),
                };
                format!(r#"<div class="row"><span class="v">{g}</span>{revoke}</div>"#, g = escape(g))
            })
            .collect::<String>()
    };
    let body = format!(
        r#"<h1>Share this tunnel</h1>
<p class="k">Grant other signed-in subjects access to this tunnel.</p>
{rows}
<h2>Add a subject</h2>
<form method="post" action="/portal/tunnels/{id}/grants">
 <input type="text" name="grantee" placeholder="subject" required>
 <button type="submit">Grant</button>
</form>
<a class="btn sec" href="/portal/tunnels">Back to tunnels</a>"#,
        id = escape(id),
    );
    page("share tunnel", &body, email)
}

/// Rot/Gelb/Grün status badge + (when applicable) the persistent private-key
/// disclosure and queue/claim details for one tunnel's row (#233). Returns
/// an empty string for a Mesh-Plane-only tunnel (no hostname, so no
/// admission state at all) — nothing new to show, today's row is unaffected.
fn cert_tier_html(id: &str, admission: &crate::storage::CertAdmission) -> String {
    match admission.status.as_str() {
        // Deliberately does not repeat the phrase "privaten Schlüssel" here (even
        // to reassure) -- it must appear ONLY in the Gelb warning, so a customer
        // (or a test) scanning for that exact phrase gets an unambiguous signal
        // of which tier they are actually in.
        // Grün is the settled, final state -- its dot is solid, not pulsing (nothing
        // left in flux). Rot/Gelb are both transitional (still being set up, or
        // time-limited), so their dot pulses -- same "pulse means still in motion"
        // rule as the connection-status dot in `page()`.
        "gruen" => r#"<div class="tier tier-gruen"><i class="tier-dot"></i>Grün &mdash; eigenes, vollständig eigenständiges
 Zertifikat aktiv.</div>"#
            .to_string(),
        "rot" => {
            r#"<div class="tier tier-rot"><i class="tier-dot pulse"></i>Rot &mdash; Ihre Subdomain wird gerade eingerichtet.</div>"#
                .to_string()
        }
        _ /* gelb */ => {
            let disclosure = r#"<p class="help">Solange <strong>Gelb</strong> aktiv ist, wird Ihre Subdomain
 über ein gemeinsam genutztes Zertifikat ausgeliefert &mdash; der Betreiber besitzt in dieser Phase
 auch den privaten Schlüssel dieses Zertifikats. Sobald Ihr eigenes Zertifikat ausgestellt ist
 (Status Grün), gilt das nicht mehr.</p>"#;
            match admission.claim_state.as_str() {
                "offered" => {
                    let deadline_note = match admission.claim_deadline {
                        Some(d) => {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|dur| dur.as_secs() as i64)
                                .unwrap_or(0);
                            let hours_left = ((d - now).max(0)) / 3600;
                            format!(" &mdash; noch ca. {hours_left}h Zeit, das eigene Zertifikat zu erhalten")
                        }
                        None => String::new(),
                    };
                    format!(
                        r#"<div class="tier tier-gelb"><i class="tier-dot pulse"></i>Gelb &mdash; Sie sind an der Reihe{deadline_note}.</div>{disclosure}"#
                    )
                }
                "lapsed" => format!(
                    r#"<div class="tier tier-gelb"><i class="tier-dot pulse"></i>Gelb &mdash; die Frist ist abgelaufen.</div>{disclosure}
<form class="inline" method="post" action="/portal/tunnels/{id}/reclaim-cert-slot">
 <button class="sec" type="submit">Erneut anfragen</button></form>{opt_out_form}"#,
                    opt_out_form = cert_claim_opt_out_form_html(id, admission.cert_claim_opt_out),
                ),
                _ if admission.cert_claim_opt_out => {
                    format!(
                        r#"<div class="tier tier-gelb"><i class="tier-dot pulse"></i>Gelb &mdash; bleibt dauerhaft (Opt-out).</div>{disclosure}{opt_out_form}"#,
                        opt_out_form = cert_claim_opt_out_form_html(id, true),
                    )
                }
                _ => {
                    let position_note = match admission.queue_position {
                        Some(p) => format!(" &mdash; Warteschlangenposition {}", p + 1),
                        None => String::new(),
                    };
                    format!(
                        r#"<div class="tier tier-gelb"><i class="tier-dot pulse"></i>Gelb &mdash; bereits erreichbar{position_note}.</div>{disclosure}{opt_out_form}"#,
                        opt_out_form = cert_claim_opt_out_form_html(id, false),
                    )
                }
            }
        }
    }
}

/// CADS-Tunnel#758: the owner-facing opt-out checkbox for the Gelb claim/lapse cycle,
/// shared by every non-`offered` Gelb branch above (an open 48h offer is left alone --
/// opting out mid-window doesn't retroactively cancel it, same "no surprise mid-flight
/// state change" posture [`crate::storage::SqliteTunnelStore::set_cert_claim_opt_out`]
/// documents).
fn cert_claim_opt_out_form_html(id: &str, checked: bool) -> String {
    format!(
        r#"<form class="inline" method="post" action="/portal/tunnels/{id}/cert-claim-opt-out">
 <label><input type="checkbox" name="enabled" value="1"{checked_attr}> Bleib dauerhaft auf dem gemeinsamen Zertifikat (kein eigenes Grün)</label>
 <button class="sec" type="submit">Update</button>
</form>"#,
        checked_attr = if checked { " checked" } else { "" },
    )
}

/// Render a byte count the way a tunnel owner reads it -- `0 B`/`512 B`/`3.4 KB`/
/// `1.2 GB`, one decimal past the first three-digit boundary, never more.
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// #776: unix seconds as `YYYY-MM-DD HH:MM` in UTC, for the connection-history table.
/// Server-side on purpose: the portal's [`page`] shell has no `[data-ts]` script the
/// admin console's shell has, and a history is read across time zones anyway (the
/// header says UTC). Proleptic-Gregorian civil-from-days (Howard Hinnant's algorithm),
/// so no chrono dependency for a display concern; negative inputs clamp to the epoch.
pub(crate) fn utc_ymd_hm(secs: i64) -> String {
    let secs = secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute) = (rem / 3_600, (rem % 3_600) / 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// #776: a session length in the coarse units a card reader wants -- `3 h 12 m`,
/// `12 m`, `2 d 5 h`; anything under a minute reads `&lt; 1 m` rather than `0 m`.
fn human_duration(secs: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    if secs < MINUTE {
        "&lt; 1 m".to_string()
    } else if secs < HOUR {
        format!("{} m", secs / MINUTE)
    } else if secs < DAY {
        format!("{} h {} m", secs / HOUR, (secs % HOUR) / MINUTE)
    } else {
        format!("{} d {} h", secs / DAY, (secs % DAY) / HOUR)
    }
}

/// #776: an uptime percentage as the card shows it -- `100 %` when whole, `98.4 %`
/// otherwise; clamped to 0..=100 (the edge already promises that range, this just
/// keeps a bad payload from rendering `-3 %` or `NaN %`).
fn human_pct(pct: f64) -> String {
    let pct = if pct.is_finite() { pct.clamp(0.0, 100.0) } else { 0.0 };
    if (pct - pct.round()).abs() < 0.05 {
        format!("{:.0} %", pct.round())
    } else {
        format!("{pct:.1} %")
    }
}

/// #776: the per-card "Connection history" block -- the edge's uptime line plus a
/// small newest-first table of the last sessions. Only called when the edge
/// answered ([`edge_tunnel_history`] returned `Some`); every value passes through
/// [`escape`], the transport/reason strings are edge-supplied text.
fn tunnel_history_html(history: &EdgeTunnelHistory) -> String {
    let uptime = format!(
        "Uptime 24 h / 7 d / 30 d: {} / {} / {}",
        human_pct(history.uptime.h24),
        human_pct(history.uptime.d7),
        human_pct(history.uptime.d30),
    );
    let body = tunnel_history_sessions_html(history);
    format!(
        r#"<details class="history"><summary class="row"><span class="k">Connection history</span></summary>
<p class="help">{uptime}</p>
{body}
</details>"#
    )
}

/// #776/#778: the sessions table alone (or the "nothing recorded" line when there are
/// no rows) -- the card's disclosure above and the uptime page (`uptime.rs`) share
/// this one renderer, so a row is formatted in exactly one place.
fn tunnel_history_sessions_html(history: &EdgeTunnelHistory) -> String {
    if history.sessions.is_empty() {
        let copy = if history.open {
            "Connected now; no completed sessions recorded yet."
        } else {
            "No sessions recorded yet."
        };
        format!(r#"<p class="help">{copy}</p>"#)
    } else {
        let rows = history
            .sessions
            .iter()
            .map(|s| {
                let duration = match s.disconnected_at {
                    Some(end) => human_duration(u64::try_from(end.saturating_sub(s.connected_at)).unwrap_or(0)),
                    None => "open".to_string(),
                };
                format!(
                    "<tr><td>{started}</td><td>{duration}</td><td>{transport}</td><td>{bytes_in} / {bytes_out}</td><td>{reason}</td></tr>",
                    started = utc_ymd_hm(s.connected_at),
                    transport = escape(&s.transport),
                    bytes_in = human_bytes(s.bytes_in),
                    bytes_out = human_bytes(s.bytes_out),
                    reason = s.reason.as_deref().map(escape).unwrap_or_else(|| "&ndash;".to_string()),
                )
            })
            .collect::<String>();
        format!(
            r#"<table class="history"><thead><tr><th>Started (UTC)</th><th>Duration</th><th>Transport</th><th>Bytes in / out</th><th>Reason</th></tr></thead>
<tbody>{rows}</tbody></table>"#
        )
    }
}

/// Browser-Plane login gate section (#382-follow): a checkbox to require a
/// Keycloak login (checked against this tunnel's own email allow-list) before
/// its public content is served, and -- while enabled -- the allow-list itself
/// with add/remove forms. Owner-scoped by construction: only called for owned
/// rows (see `tunnels_html`).
fn login_gate_html(id: &str, require_login: bool, allow_any_login: bool, login_allowlist: &[String], pending_requests: &[(String, String, i64)]) -> String {
    let checked = if require_login { " checked" } else { "" };
    let allowlist_section = if require_login {
        // #501: the self-service complement -- while this is on, the access list below
        // is ignored and ANY signed-in account passes the gate. Rendered first so the
        // owner reads the mode before the list it overrides.
        let any_checked = if allow_any_login { " checked" } else { "" };
        let any_note = if allow_any_login {
            r#"<p class="help">Any signed-in account may enter -- the access list below is ignored while this is on.</p>"#
        } else {
            ""
        };
        let allow_any_form = format!(
            r#"<form method="post" action="/portal/tunnels/{id}/allow-any-login">
 <label><input type="checkbox" name="enabled"{any_checked}> Allow any signed-in account</label>
 <button type="submit">Update</button></form>{any_note}"#
        );
        let items = login_allowlist
            .iter()
            .map(|email| {
                let action = crate::portal::segment_url(&format!("/portal/tunnels/{id}/login-allowlist/"), email, "/remove");
                let email = escape(email);
                match action {
                    Some(action) => format!(
                        r#"<li>{email} <form class="inline fade-out-submit" method="post" action="{action}">
 <button class="sec" type="submit">Remove</button></form></li>"#
                    ),
                    None => format!("<li>{email}</li>"),
                }
            })
            .collect::<String>();
        let empty_note = if login_allowlist.is_empty() {
            r#"<p class="help">No one is allowed in yet -- add an email below.</p>"#
        } else {
            ""
        };
        // Self-service access requests (#382-follow, issue #18): a visitor who
        // hit the gate's own "not on the access list" page can now leave a
        // real request instead of a dead end -- surfaced here, right next to
        // the allow-list it's asking to join, with one click to grant it
        // (reuses the exact same add-to-allowlist form/route the manual entry
        // below already posts to) or dismiss it.
        let requests_section = if pending_requests.is_empty() {
            String::new()
        } else {
            let items = pending_requests
                .iter()
                .map(|(email, note, _requested_at)| {
                    let email_esc = escape(email);
                    let note_html = if note.is_empty() {
                        String::new()
                    } else {
                        format!(r#" <span class="k">&mdash; {}</span>"#, escape(note))
                    };
                    // The request's e-mail comes from an anonymous visitor: it is one
                    // percent-encoded path segment in the Dismiss action.
                    let dismiss = match crate::portal::segment_url(&format!("/portal/tunnels/{id}/access-requests/"), email, "/dismiss") {
                        Some(action) => format!(
                            r#"
 <form class="inline fade-out-submit" method="post" action="{action}">
  <button class="sec" type="submit">Dismiss</button></form>"#
                        ),
                        None => String::new(),
                    };
                    format!(
                        r#"<li>{email_esc}{note_html}
 <form class="inline" method="post" action="/portal/tunnels/{id}/login-allowlist">
  <input type="hidden" name="email" value="{email_esc}">
  <button class="sec" type="submit">Grant</button></form>{dismiss}</li>"#
                    )
                })
                .collect::<String>();
            format!(r#"<div class="row"><p class="help">Pending access requests:</p><ul class="login-allowlist">{items}</ul></div>"#)
        };
        format!(
            r#"<div class="row">{allow_any_form}<ul class="login-allowlist">{items}</ul>{empty_note}
<form class="inline" method="post" action="/portal/tunnels/{id}/login-allowlist">
 <input type="email" name="email" placeholder="invite@example.com" required>
 <button class="sec" type="submit">Add to access list</button>
</form></div>{requests_section}"#
        )
    } else {
        String::new()
    };
    format!(
        r#"<div class="row"><form class="inline" method="post" action="/portal/tunnels/{id}/require-login">
 <label><input type="checkbox" name="enabled" value="1"{checked}> Require login to access this tunnel</label>
 <button class="sec" type="submit">Update</button>
</form></div>{allowlist_section}"#
    )
}

/// One row of `GET /portal/tunnels`: the tunnel itself, whether the caller owns
/// it, its cert-admission tier, live connection status, and (owner-only) its
/// Browser-Plane login-gate state -- whether it's required, the allow-list, and
/// any pending self-service access requests (#382-follow, issue #18). Named
/// (clippy's `type_complexity`, found running clippy across the whole crate for
/// this same change) rather than left as an inline 7-tuple.
type TunnelRow = (
    crate::storage::SubjectTunnel,
    bool,
    Option<crate::storage::CertAdmission>,
    Option<EdgeTunnelStatus>,
    bool,
    bool, // #501: allow_any_login
    Vec<String>,
    Vec<(String, String, i64)>,
    Option<String>, // the topology id this tunnel is linked to, if any
    String,         // rest_bridge_mode: "off" | "ephemeral" | "permanent"
    Option<EdgeTunnelHistory>, // #776: edge connection history; None = edge not asked/answered
    Option<ct_common::access_window::AccessPolicy>, // #779: the owner's access window; None = unrestricted
);

fn tunnels_html(
    tunnels: &[TunnelRow],
    max_tunnels: u32,
    email: Option<&str>,
    is_business_plan: bool,
    // #777: pre-rendered dead-man alert block per tunnel id (`crate::alerts::card_blocks`).
    alert_blocks: &HashMap<String, String>,
    // #780: pre-rendered share-link block per tunnel id (`share::card_blocks`).
    share_blocks: &HashMap<String, String>,
    // Pre-rendered notice about edge pushes not yet confirmed (empty = none).
    pending_notice: &str,
) -> String {
    // #439 follow-up: owned_count is derived from the SAME rows the page just
    // fetched live from the store (list_authorized_for_subject), not a cached
    // value -- so a revoke that already committed (delete_tunnel -> revoke())
    // before this render is reflected immediately: revoke frees a slot on the
    // very next GET /portal/tunnels.
    let owned_count = tunnels.iter().filter(|(_, owned, ..)| *owned).count() as u32;
    let rows = tunnels
        .iter()
        .map(|(t, owned, admission, status, require_login, allow_any_login, login_allowlist, pending_requests, topology_link, rest_bridge_mode, history, access_policy)| {
            let host = t
                .hostname
                .as_deref()
                .map(|h| format!(" · <code>{}</code>", escape(h)))
                .unwrap_or_default();
            let id = escape(&t.id);
            // Owner-only actions are hidden on shared tunnels; an authorized
            // grantee can still install an agent for it. Sharing is a
            // Business-plan feature -- shown so every owner knows it exists,
            // real (linking to the existing /grants page) only once the
            // account's plan is actually "business" (`admin_ui_set_plan`),
            // disabled with the same explanation otherwise. No separate
            // "Enterprise" tier exists in this codebase -- Business is already
            // the top one (see `ai_usage::PREMIUM_AI_PLANS`).
            //
            // Share used to be a bare <span class="btn sec disabled">: the
            // page's own CSS only ever styles `a.btn`/`button` (never a plain
            // `.btn` class alone), so it rendered with none of Install/Revoke's
            // padding, background, or border -- three actions meant to read as
            // one button group instead looked visibly misaligned. A real
            // disabled <button> picks up the page's existing `button:disabled`
            // rule for free and needs no new CSS.
            let share_action = if is_business_plan {
                format!(r#"<a class="btn sec" href="/portal/tunnels/{id}/grants">Share</a>"#)
            } else {
                r#"<button type="button" class="btn sec" disabled title="Sharing tunnels is a Business-plan feature">Share</button>"#
                    .to_string()
            };
            let owner_actions = if *owned {
                format!(
                    r#"<div class="actions">
 <a class="btn sec" href="/portal/tunnels/{id}/install">Install</a>
 <a class="btn sec" href="/portal/tunnels/{id}/uptime">Uptime &amp; usage</a>
 {share_action}
 <form class="inline fade-out-submit confirm-revoke" method="post" action="/portal/tunnels/{id}/delete">
  <button class="btn danger" type="submit" title="Permanently deletes this tunnel. This cannot be undone via self-service today.">Revoke</button></form>
</div>"#
                )
            } else {
                format!(
                    r#"<div class="actions">
 <a class="btn sec" href="/portal/tunnels/{id}/install">Install</a>
 <span class="k">(shared with you)</span>
</div>"#
                )
            };
            let tier = admission.as_ref().map(|a| cert_tier_html(&id, a)).unwrap_or_default();
            // Monitoring feature: live connection status + byte counters, best-effort
            // -- absent (edge unreachable, or CT_CP_EDGE_ADMIN_URL not configured)
            // renders nothing rather than a misleading "offline"/"0 B".
            let status_badge = match status {
                Some(s) if s.connected => r#" <span class="tier"><i class="status-dot live"></i>Connected</span>"#.to_string(),
                Some(_) => r#" <span class="tier"><i class="status-dot off"></i>Not connected</span>"#.to_string(),
                None => String::new(),
            };
            // #517/ADR-0025 Decision 3 wording, reused verbatim from the admin Traffic
            // monitor page (admin_traffic_page_html): the edge structurally can only see
            // bytes that pass through the relay, never a direct P2P leg's traffic -- so
            // this counter is labeled "via relay", not a bare "sent"/"received" that would
            // read as total traffic and go silently wrong the moment a tunnel offloads to
            // a direct path.
            let bytes_line = match status {
                Some(s) if s.bytes_received > 0 || s.bytes_sent > 0 => format!(
                    r#"<div class="row"><span class="k" title="Edge-measured relay-plane bytes only -- a direct P2P leg's traffic isn't counted here.">↓ {} received via relay · ↑ {} sent via relay</span></div>"#,
                    human_bytes(s.bytes_received),
                    human_bytes(s.bytes_sent),
                ),
                _ => String::new(),
            };
            // #776: the edge's connection history, same absent-renders-nothing rule as
            // the status badge and byte counters above (no edge_admin, edge down, or
            // history disabled on the edge -> no block at all, never an empty table).
            let history_section = history.as_ref().map(tunnel_history_html).unwrap_or_default();
            // Browser-Plane login gate (#382-follow): owner-only, and only shown for
            // a tunnel that actually has public content to protect (a hostname).
            let login_gate = if *owned && t.hostname.is_some() {
                login_gate_html(&id, *require_login, *allow_any_login, login_allowlist, pending_requests)
            } else {
                String::new()
            };
            // #780: share links -- same owner-with-hostname condition as the login gate
            // they depend on, rendered directly after it.
            let share_section = if *owned && t.hostname.is_some() {
                share_blocks.get(&t.id).cloned().unwrap_or_default()
            } else {
                String::new()
            };
            // Topology link (owner's own framing: Agent-Fabric channels build a
            // topology, this tunnel gives Browser-Plane access into it). Options are
            // populated client-side from the SAME session-cookie-authed `/me/topologies`
            // fetch `/portal/topologies` already uses (see `topology_portal_router`'s
            // own doc comment) -- this file has no topology store of its own to query
            // server-side, and doesn't need one for a plain owner-vs-owner list.
            let topology_section = if *owned {
                let current = topology_link.as_deref().unwrap_or("");
                format!(
                    r#"<div class="row"><span class="k">Topology:</span>
 <form class="inline" method="post" action="/portal/tunnels/{id}/link-topology">
  <select name="topology_id" class="topology-select" data-current="{current}"><option value="">(not linked)</option></select>
  <button type="submit" class="sec">Set</button>
 </form></div>"#,
                    current = escape(current),
                )
            } else {
                String::new()
            };
            // Rename (2026-09-01, operator ask): `name` was previously settable
            // only at creation time -- owner-only, mirrors the topology-link
            // form's own inline-form-in-a-card shape immediately above.
            let rename_section = if *owned {
                format!(
                    r#"<div class="row"><span class="k">Name:</span>
 <form class="inline" method="post" action="/portal/tunnels/{id}/rename">
  <input type="text" name="name" value="{name}" required maxlength="60" size="24">
  <button type="submit" class="sec">Rename</button>
 </form></div>"#,
                    name = escape(&t.name),
                )
            } else {
                String::new()
            };
            // scimbe/ct-agent#524: the bound agent key (fingerprint, reset). Owner-only; the
            // page itself says "nothing bound" when no agent has enrolled.
            let agent_key_section = if *owned {
                format!(r#"<div class="row"><span class="k">Agent key:</span> <a href="/portal/tunnels/{id}/agent-key">show / reset</a></div>"#)
            } else {
                String::new()
            };
            // Agent bridge (2026-09-01, llm2 proposal Phase 4): owner-only three-way
            // toggle, mirrors rename_section's inline-form shape immediately above.
            // Turning it on force-enables the login gate atomically (see
            // `set_rest_bridge_mode`'s doc) -- deliberately no client-side warning
            // about that here, since the server-side guarantee must hold regardless
            // of what a form happens to say.
            let rest_bridge_section = if *owned {
                let opt = |value: &str, label: &str| {
                    let selected = if rest_bridge_mode == value { " selected" } else { "" };
                    format!(r#"<option value="{value}"{selected}>{label}</option>"#)
                };
                format!(
                    r#"<div class="row"><span class="k">Agent bridge:</span>
 <form class="inline" method="post" action="/portal/tunnels/{id}/agent-bridge">
  <select name="mode">{off_opt}{eph_opt}{perm_opt}</select>
  <button type="submit" class="sec">Update</button>
 </form>
 <span class="help">Enables force login. See <a href="/portal/agent-bridges">Agent bridges</a>.</span></div>"#,
                    off_opt = opt("off", "Off"),
                    eph_opt = opt("ephemeral", "Ephemeral"),
                    perm_opt = opt("permanent", "Permanent"),
                )
            } else {
                String::new()
            };
            // #777: dead-man alert block -- owner-only, like the login gate above.
            let alert_section = if *owned { alert_blocks.get(&t.id).cloned().unwrap_or_default() } else { String::new() };
            // #779: access window -- owner-only, and only for a tunnel with public
            // content to gate (a hostname), same rule as the login gate above.
            let access_section = if *owned && t.hostname.is_some() {
                access::card_block_now(&id, access_policy.as_ref())
            } else {
                String::new()
            };
            // data-search: lowercased name+hostname, read by the search box's JS
            // filter below -- client-side (an account's own tunnel count is small,
            // no round trip needed) and independent of what's actually displayed
            // (escape() already HTML-escapes it, so this is safe as an attribute
            // value even though it's built from user-supplied tunnel names).
            let search_key = escape(
                &format!("{} {}", t.name, t.hostname.as_deref().unwrap_or_default()).to_lowercase(),
            );
            // Collapsible per-card (2026-08-31 live ask): a card's install/revoke
            // actions, byte counters, cert tier, and login-gate block are real
            // detail, not identity -- native <details> gives per-card
            // collapse/expand with zero JS and starts CLOSED with no `open`
            // attribute needed, matching "start all collapsed" for free. The
            // outer .tunnel-card <div> and its data-search attribute are left
            // exactly where they were (search/removal-animation JS both still
            // target `.tunnel-card` unchanged) -- only what used to be its flat
            // children now nests one level deeper, inside <details>.
            format!(
                r#"<div class="tunnel-card" data-search="{search_key}">
<details class="tunnel-details"><summary class="row"><span class="v">{name}{host}{status_badge}</span></summary>
{owner_actions}{bytes_line}{history_section}{tier}{login_gate}{share_section}{topology_section}{rename_section}{agent_key_section}{rest_bridge_section}{alert_section}{access_section}
</details></div>"#,
                name = escape(&t.name),
            )
        })
        .collect::<String>();
    // #439 follow-up: the create-another-tunnel form now reflects the
    // account's REAL quota state instead of always being hard-disabled.
    // `create_tunnel` (POST /portal/tunnels) already enforces the same
    // owned_count < max_tunnels check server-side (#432's atomic
    // create_if_under_owned_limit) -- this form is what makes that real,
    // already-working endpoint actually discoverable/usable, not a new
    // creation path. `CreateTunnelForm { name: String }` is exactly the
    // `<input name="name">` shape posted below.
    let create_form = if owned_count < max_tunnels {
        format!(
            r#"<h2>Create another tunnel</h2>
<p class="help">You're using {owned_count} of {max_tunnels} tunnels included in your plan.</p>
<form method="post" action="/portal/tunnels">
 <label>Name
  <input type="text" name="name" placeholder="e.g. my-api" required>
 </label>
 <label><input type="checkbox" name="wrap_web" value="1"> Web application behind <code>ct-agent expose --web</code>
  <span class="opt">(also claims its key host <code>&lt;name&gt;-keys</code>)</span></label>
 <button type="submit">Create</button>
</form>"#
        )
    } else {
        format!(
            r#"<h2>Create another tunnel</h2>
<p class="help">You've used all {max_tunnels} tunnel{plural} included in your plan. More tunnels
may become available for your account &mdash; contact the operator if you need another one now.</p>
<form aria-disabled="true">
 <label>Name
  <input type="text" placeholder="e.g. my-api" disabled>
 </label>
 <button type="submit" disabled>Create</button>
</form>"#,
            plural = if max_tunnels == 1 { "" } else { "s" }
        )
    };
    // ADR-0025 layout pass: a quota summary bar above the grid pulls the
    // owned/max numbers (previously buried in the "Create another tunnel"
    // paragraph further down) up to where they're immediately visible. The
    // tunnel-grid pass (2026-08-26) also tried a two-up card layout; reverted
    // same day on live feedback -- tunnel cards vary a lot in height depending
    // on their own state (login gate expanded, allow-list size), so side by
    // side just looked broken, not deliberate. Still single-column, just wider.
    let quota_pct = owned_count.checked_mul(100).and_then(|n| n.checked_div(max_tunnels)).map(|p| p.min(100)).unwrap_or(100);
    let quota_bar = format!(
        r#"<div class="quota-bar"><span class="q-l">Using <strong>{owned_count}</strong> of <strong>{max_tunnels}</strong> tunnel{plural} included in your plan</span>
<div class="quota-track"><div class="quota-fill" style="width:{quota_pct}%"></div></div></div>"#,
        plural = if max_tunnels == 1 { "" } else { "s" },
    );
    // Search box (2026-08-26 live ask): only worth showing once there's more
    // than a couple tunnels to search through. Client-side filter over the
    // data-search attribute already on each .tunnel-card -- an account's own
    // tunnel count is always small (quota-bounded), so no server round trip.
    let search_box = if tunnels.len() > 2 {
        r#"<div class="search" style="margin-bottom:1rem;max-width:320px">
 <input type="text" id="tunnelSearch" placeholder="Search tunnels..." autocomplete="off"
  oninput="document.querySelectorAll('.tunnel-card').forEach(function(c){var q=this.value.trim().toLowerCase();c.style.display=(!q||(c.getAttribute('data-search')||'').indexOf(q)!==-1)?'':'none';}.bind(this))">
</div>"#
    } else {
        ""
    };
    // Expand/collapse-all toggle (2026-08-31 live ask, same firing as the
    // per-card <details> above): a plain two-state button, tracked in its own
    // `data-expanded` attribute rather than inferred by inspecting every card
    // each click -- cheaper and unambiguous even if a user has hand-toggled a
    // few cards individually before clicking it (this always sets every card to
    // the SAME state, it doesn't try to guess "mostly open vs. mostly closed").
    let toggle_all = if tunnels.is_empty() {
        String::new()
    } else {
        r#"<button type="button" id="toggleAllTunnels" class="btn sec" data-expanded="false"
 style="margin-bottom:1rem" onclick="
var willExpand=this.dataset.expanded!=='true';
document.querySelectorAll('.tunnel-details').forEach(function(d){d.open=willExpand;});
this.dataset.expanded=willExpand?'true':'false';
this.textContent=willExpand?'Collapse all':'Expand all';
">Expand all</button>"#
            .to_string()
    };
    // Populate every `.topology-select` (owned tunnels only, so nothing renders --
    // and this fetch never fires -- for an account with no tunnel of its own) from
    // the caller's own topologies, fetched exactly the way `/portal/topologies`
    // itself already does: a plain client-side `fetch('/me/topologies')`, satisfied
    // by the browser's ambient portal session cookie (dual-auth, see
    // `topology_portal_router`'s doc comment) -- no bearer token this page could
    // hold, and no new server-side topology-store dependency for this file.
    let topology_select_script = if owned_count > 0 {
        r#"<script>
(function(){
 function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
 var selects = document.querySelectorAll('.topology-select');
 if(!selects.length) return;
 fetch('/me/topologies').then(function(r){ return r.ok ? r.json() : Promise.reject(r.status); })
  .then(function(topologies){
   selects.forEach(function(sel){
    (topologies || []).forEach(function(t){
     var o = document.createElement('option');
     o.value = t.id; o.textContent = t.id;
     sel.appendChild(o);
    });
    if(sel.dataset.current) sel.value = sel.dataset.current;
   });
  })
  .catch(function(){ /* best-effort -- an owner with no topologies yet, or a transient
                         fetch failure, just leaves every select at "(not linked)" */ });
})();
</script>"#
            .to_string()
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Your tunnels</h1>
{pending_notice}
{quota_bar}
{create_form}
<p class="help">Included in every tier: <strong>one</strong> tunnel with an automatically
assigned hostname (e.g. <code>site-a1b2c3d4.bunsenbrenner.org</code>) &mdash; already set up for
you below, nothing to configure. Click <strong>Install</strong> to get its tokens.</p>
{search_box}
{toggle_all}
<div class="tunnel-grid">
{rows}
</div>
{topology_select_script}
<h2>Next steps</h2>
<ol class="steps">
 <li>Click <strong>Install</strong> on your tunnel above to get its tokens.</li>
 <li>Run the shown command <strong>on the machine you want to expose</strong> (the
 <em>origin</em> &mdash; e.g. your server or laptop running the service), not on
 the device you are browsing from.</li>
 <li>Done &mdash; requests reach your origin through the relay, end-to-end
 encrypted; the operator never sees your payload.</li>
</ol>"#,
    );
    page("your tunnels", &body, email)
}

use ct_common::hex::encode as hex;

/// Redact routing-token-shaped substrings (#90): a routing token is a 32-byte
/// value rendered as 64 lowercase-hex chars, and it appears in the edge-revoke URL
/// path — so a `reqwest` error's `Display` (which embeds the request URL) would leak
/// it into control-plane logs. Replace any maximal run of ≥64 lowercase-hex chars
/// with a marker before logging, so the secret never reaches the log regardless of
/// where in the error chain the URL surfaces.
pub(crate) fn redact_routing_tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 64 {
            out.push_str("<redacted-token>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        if matches!(c, '0'..='9' | 'a'..='f') {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Shared page chrome: dark card layout, a title and body. `body` is trusted
/// (built from escaped parts by the caller).
///
/// Brand tokens match the landing page (bunsenbrenner.org's own hero/nav) --
/// see docs/design/tokens.md. #337's own pass unified this page, the Keycloak
/// login form, and the account console to EACH OTHER, but never cross-checked
/// against the landing page's actual established identity (warm orange
/// `--accent`, teal `--accent2`, serif headings, the pulsing live-dot motif) --
/// so the "unified" result was still just generic dark-mode blue/green,
/// disconnected from the one surface with a real brand. Fixed here.
/// #492: the signed-in session's e-mail, shown in the nav next to "Sign out" so
/// it's never ambiguous which account a page is acting as -- easy to lose track
/// of when switching between several test/demo accounts. `email` comes straight
/// from the session cookie's own verified-email claim ([`crate::portal::SessionClaims`]),
/// never a fresh lookup, so this can never fail or block: `None` (no verified
/// email on this session, or OIDC not configured in this deployment mode) simply
/// omits the line entirely, same "absent renders nothing rather than a
/// misleading state" rule the connection-status badge already follows
/// ([`tunnels_html`]).
pub(crate) fn page(title: &str, body: &str, email: Option<&str>) -> String {
    let signed_in_as = email
        .map(|e| format!(r#"<span class="signed-in-as">Signed in as <strong>{}</strong></span>"#, escape(e)))
        .unwrap_or_default();
    // ct-wrap: the "Services" pages exist only in a build with the feature; without it the
    // navigation is byte for byte the one from before.
    let services_link = if cfg!(feature = "ct-wrap") { r#"<a href="/portal/services">Services</a>"# } else { "" };
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CADS-Tunnel — {title}</title>
<style>
 :root{{--bg:#0e1116;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
       --accent:#d98a4f;--accent-hover:#e39a63;--accent-ink:#20130a;
       --accent2:#5fb8ab;--accent2-hover:#7cc9bd;
       --serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}}
 body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      display:flex;min-height:100vh;align-items:flex-start;justify-content:center;padding:3rem 1rem}}
 /* ADR-0025 layout pass (operator feedback 2026-08-26): widened from 640px so
    /portal/tunnels can lay tunnels out as a real grid (.tunnel-grid below)
    instead of a cramped single column -- simpler pages (account, install)
    just get more breathing room, nothing about their own layout changes. */
 .card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:2rem;max-width:860px;width:100%;
      animation:cardIn .32s ease-out}}
 @keyframes cardIn{{from{{opacity:0;transform:translateY(6px)}}to{{opacity:1;transform:translateY(0)}}}}
 /* Additive only -- does not touch the existing .tunnel-card rule below (kept
    exactly as-is: no max-height/overflow-y on the resting card, see the
    only_the_access_list_scrolls_internally_not_the_whole_tunnel_card test). */
 /* Single column, not a multi-up grid (tried and reverted, live operator feedback
    2026-08-26): a tunnel's card height varies a lot with its own state (require-
    login expanded, allow-list size, pending requests) -- placed side by side, two
    very different heights just look broken rather than like a deliberate layout.
    Still gets real benefit from the wider .card (860px, was 640px) below. */
 .tunnel-grid{{display:flex;flex-direction:column;gap:1rem}}
 .quota-bar{{background:#131820;border:1px solid var(--border);border-radius:12px;padding:.9rem 1.2rem;
      display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-bottom:1.4rem}}
 .quota-bar .q-l{{font-size:.85rem;color:var(--muted)}}
 .quota-bar .q-l strong{{color:var(--text)}}
 .quota-track{{width:110px;height:6px;background:#21262d;border-radius:99px;overflow:hidden;flex:0 0 auto}}
 .quota-fill{{height:100%;background:var(--accent2);border-radius:99px}}
 @keyframes checkIn{{0%{{opacity:0;transform:scale(.85)}}60%{{opacity:1;transform:scale(1.03)}}100%{{transform:scale(1)}}}}
 @keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.35}}}}
 h1,h2{{font-family:var(--serif);font-weight:600;letter-spacing:-.01em}}
 h1{{font-size:1.55rem;margin:.1rem 0 1.1rem}} h2{{font-size:1.05rem;color:var(--muted);margin:1.5rem 0 .6rem}}
 .row{{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem 1rem;padding:.5rem 0;border-bottom:1px solid #21262d;
      transition:background .15s ease;animation:rowIn .28s ease-out backwards}}
 .row:hover{{background:#1c222b}}
 @keyframes rowIn{{from{{opacity:0;transform:translateX(-4px)}}to{{opacity:1;transform:translateX(0)}}}}
 /* A light stagger across the first several rows reads as a deliberate reveal
    rather than the whole list popping in at once -- capped so a long tunnel
    list doesn't end with a visibly-delayed tail. */
 .row:nth-child(1){{animation-delay:0ms}} .row:nth-child(2){{animation-delay:30ms}}
 .row:nth-child(3){{animation-delay:60ms}} .row:nth-child(4){{animation-delay:90ms}}
 .row:nth-child(n+5){{animation-delay:120ms}}
 .k{{color:var(--muted);flex-shrink:0}} .v{{overflow-wrap:break-word;min-width:0}}
 /* Aggressive mid-word breaking belongs only to genuinely unbreakable content
    (a long token/hex id, no natural break points) -- applying it to the whole
    .v span broke readable prose (a tunnel's name, hostname, and live-status
    label, all packed into one .v span) mid-word once the card had less spare
    width than the old page ever gave it. Live-reported 2026-08-26. */
 .v code{{word-break:break-all}}
 /* Nav redesign (2026-09-01, operator ask: the old flat run-on of inline links +
    the account-email line + the logout link had no grouping, so adding one more
    section link (Agent bridges) started wrapping mid-phrase -- the logout link's
    two words landing on separate lines. Two flex groups (primary sections vs. the
    account cluster) wrap as whole units instead, and each stays on one line via
    white-space:nowrap
    on its own links -- a crowded viewport now drops the account cluster to its
    own row rather than fracturing a single link's words across two. */
 nav{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;
     gap:.4rem 1.2rem;margin-bottom:1.6rem;padding-bottom:.9rem;border-bottom:1px solid var(--border)}}
 .nav-links{{display:flex;flex-wrap:wrap;gap:.15rem}}
 nav a{{color:var(--muted);text-decoration:none;font-size:.84rem;font-weight:600;white-space:nowrap;
       padding:.4rem .65rem;border-radius:7px;transition:background .15s ease,color .15s ease}}
 .nav-links a{{color:var(--accent2)}}
 .nav-links a:hover{{background:#1c222b;color:var(--accent2-hover)}}
 .nav-account{{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}}
 nav .signed-in-as{{display:inline-flex;align-items:center;gap:.35rem;color:var(--muted);
      font-size:.78rem;white-space:nowrap;background:#1c222b;border:1px solid var(--border);
      border-radius:99px;padding:.32rem .8rem .32rem .65rem}}
 nav .signed-in-as strong{{color:var(--text);font-weight:600}}
 /* Sign out reads as a distinct, less-frequent action -- an outline pill instead
    of the same weight as a primary section tab, so the eye doesn't scan it as
    "one more section" among Tunnels/Channels/etc. */
 .nav-signout{{color:var(--muted)!important;border:1px solid var(--border)}}
 .nav-signout:hover{{background:#1c222b;color:var(--text)!important;border-color:#3d444d}}
 a.btn,button{{background:var(--accent);color:var(--accent-ink);border:0;border-radius:8px;padding:.5rem 1rem;
      font:inherit;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block;position:relative;overflow:hidden;
      transition:background .15s ease,transform .08s ease,opacity .15s ease,box-shadow .2s ease}}
 a.btn:hover,button:hover{{background:var(--accent-hover)}} a.btn:active,button:active{{transform:scale(.96)}}
 a.btn:focus-visible,button:focus-visible{{outline:none;box-shadow:0 0 0 3px rgba(217,138,79,.35)}}
 /* A quick diagonal shine sweep on the primary CTA only -- one small, tasteful
    flourish rather than motion everywhere; skipped entirely for .sec/.danger
    so secondary actions stay visually quiet. */
 a.btn::before,button::before{{content:"";position:absolute;inset:0;
      background:linear-gradient(115deg,transparent 20%,rgba(255,255,255,.35) 45%,transparent 70%);
      transform:translateX(-120%);transition:transform .5s ease}}
 a.btn:hover::before,button:hover::before{{transform:translateX(120%)}}
 a.btn.sec::before,button.sec::before,a.btn.danger::before,button.danger::before{{display:none}}
 a.btn.sec,button.sec{{background:#21262d;border:1px solid var(--border);color:var(--text);font-weight:500}}
 a.btn.sec:hover,button.sec:hover{{background:#30363d}}
 a.btn.danger,button.danger{{background:#3d1418;border:1px solid #6e2530;color:#ff9a9a}}
 a.btn.danger:hover,button.danger:hover{{background:#5a1c22}}
 .deleted-check{{animation:checkIn .45s ease-out}}
 /* 2026-08-31: per-card collapse, a native disclosure widget -- starts closed
    with no `open` attribute, toggled per-card by the browser for free and
    all-at-once by #toggleAllTunnels above. The summary element keeps the .row
    flex layout it already had as a plain div; only the pointer cursor is new
    (some UA stylesheets don't set one on it by default). */
 .tunnel-details>summary{{cursor:pointer;list-style:none}}
 .tunnel-details>summary::-webkit-details-marker{{display:none}}
 /* The caret lives inside .v (an existing flex item), not as a sibling of it --
    .row's own justify-content:space-between would otherwise shove a sibling
    pseudo-element off to the far edge instead of sitting next to the text. */
 .tunnel-details>summary .v::before{{content:"▸";display:inline-block;width:1em;color:var(--muted);
      transition:transform .15s ease}}
 .tunnel-details[open]>summary .v::before{{transform:rotate(90deg)}}
 /* The connection-status indicator (was a raw 🟢/⚪ emoji before this pass) --
    same pulsing-dot motif the landing page uses for its own "live" markers. A
    dead/idle tunnel doesn't pulse (no activity to signal); a live one does. */
 .status-dot{{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:.45rem;vertical-align:middle}}
 .status-dot.live{{background:var(--accent2);animation:pulse 1.6s ease-in-out infinite}}
 .status-dot.off{{background:var(--muted)}}
 /* Each tunnel is its own self-contained card, not just another row in one
    long flat list -- previously every tunnel's rows (including its OWN
    access list, when "Require login" is on) ran together with nothing but a
    faint row divider between them, which read as one shared list across all
    tunnels rather than each tunnel owning its own (it never was shared --
    login_allowlist_list is already scoped per tunnel id -- the bug was purely
    that the boundary between tunnels wasn't visible). */
 /* No resting max-height: a fixed cap (640px historically) let long cards --
    require-login + allowlist + pending requests + the Gelb notice easily exceed
    it on a phone -- BLEED over the neighbouring card (overflow is visible at
    rest by design; only .leaving clips). The collapse-to-0 removal animation
    gets its from-value measured in JS (scrollHeight) right before .leaving is
    added, so it stays smooth without any cap. */
 .tunnel-card{{border:1px solid var(--border);border-radius:10px;padding:.2rem 1rem;margin:0 0 1rem;
      background:#131820;animation:cardIn .3s ease-out backwards;
      transition:opacity .2s ease,transform .2s ease,max-height .25s ease,margin .25s ease,padding .25s ease}}
 .tunnel-card:nth-of-type(1){{animation-delay:0ms}} .tunnel-card:nth-of-type(2){{animation-delay:50ms}}
 .tunnel-card:nth-of-type(3){{animation-delay:100ms}} .tunnel-card:nth-of-type(n+4){{animation-delay:150ms}}
 .tunnel-card .row:last-child{{border-bottom:0}}
 .tunnel-card .actions{{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;padding:.6rem 0}}
 /* Progressive enhancement: a form with this class fades/collapses its
    ancestor .tunnel-card or <li> out before letting the (unmodified) POST
    proceed -- see the script at the bottom of `page()`. Without JS the form
    just submits immediately, same as before. */
 .leaving{{opacity:0!important;transform:translateX(8px) scale(.98)!important;max-height:0!important;
      padding-top:0!important;padding-bottom:0!important;margin:0!important;overflow:hidden;pointer-events:none}}
 /* Only the access-list itself scrolls internally when it gets long -- not the
    whole .tunnel-card (that used to have its own overflow-y:auto, which
    clipped/scrolled the entire card, tokens/buttons and all, instead of just
    this list). 220px comfortably shows ~3-4 rows (each <li> caps at 60px)
    before it starts scrolling. */
 .login-allowlist{{max-height:220px;overflow-y:auto}}
 .login-allowlist li{{animation:rowIn .22s ease-out backwards;max-height:60px;
      transition:opacity .2s ease,transform .2s ease,max-height .2s ease,padding .2s ease,margin .2s ease}}
 .login-allowlist li:nth-child(1){{animation-delay:0ms}} .login-allowlist li:nth-child(2){{animation-delay:25ms}}
 .login-allowlist li:nth-child(n+3){{animation-delay:50ms}}
 @media (prefers-reduced-motion: reduce){{ *{{animation:none!important;transition:none!important}} }}
 input,select{{background:#0d1117;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:.5rem;font:inherit;
      transition:border-color .15s ease}}
 input:focus,select:focus{{outline:none;border-color:var(--accent2)}}
 code{{background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:.15rem .4rem}}
 form.inline{{display:inline}}
 label{{display:block;margin:.85rem 0;font-size:.9rem}}
 label input:not([type=checkbox]):not([type=radio]){{display:block;margin-top:.3rem;width:100%;max-width:360px}}
 /* Checkboxes/radios must stay inline with their label text (e.g. "Require
    login to access this tunnel") -- the block-level rule above was written
    for text inputs nested `<label>Name<input></label>`-style and previously
    matched checkboxes too, forcing them onto their own line above the text. */
 label input[type=checkbox],label input[type=radio]{{width:auto;margin:0 .4rem 0 0;vertical-align:middle}}
 .help{{color:#8b949e;font-size:.82rem;display:block}} label .help{{margin-top:.35rem}}
 p.help{{margin:.2rem 0 1rem}} .opt{{color:#8b949e;font-weight:400}}
 ol.steps{{color:#8b949e;font-size:.86rem;margin:.2rem 0;padding-left:1.2rem}}
 ol.steps li{{margin:.35rem 0}} ol.steps strong{{color:#e6edf3}}
 .warn{{background:#3d1e00;border:1px solid #7d4e00;color:#f0c674;border-radius:8px;padding:.7rem .9rem;margin:1rem 0;font-size:.88rem;line-height:1.6}}
 .tier{{font-size:.85rem;margin:.2rem 0 .1rem}} .tier-rot{{color:#f85149}} .tier-gelb{{color:#f0c674}} .tier-gruen{{color:#3fb950}}
 .tier-dot{{display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin-right:.45rem;vertical-align:middle}}
 .tier-dot.pulse{{animation:pulse 1.6s ease-in-out infinite}}
 /* #776: per-card session-history disclosure and its sessions table (the phrase itself stays out of CSS so page tests can assert its absence). */
 details.history>summary{{cursor:pointer}}
 table.history{{width:100%;border-collapse:collapse;font-size:.82rem;margin:.2rem 0 .6rem}}
 table.history th{{text-align:left;color:#8b949e;font-weight:500;padding:.25rem .5rem .25rem 0;border-bottom:1px solid #30363d}}
 table.history td{{padding:.25rem .5rem .25rem 0;border-bottom:1px solid #21262d;white-space:nowrap}}
 .warn code{{background:#2a1500;border-color:#7d4e00}} h2.muted{{color:#6e7681}}
 .btn.disabled,button:disabled,input:disabled{{opacity:.45;cursor:not-allowed;pointer-events:none}}
 .code-block{{margin:.6rem 0 1rem;border:1px solid #30363d;border-radius:8px;overflow:hidden;background:#0d1117}}
 .code-block-head{{display:flex;justify-content:space-between;align-items:center;gap:.8rem;background:#161b22;
  padding:.45rem .5rem .45rem .8rem;border-bottom:1px solid #30363d}}
 .code-block-head span{{font-size:.78rem;color:#8b949e}}
 .code-block pre{{margin:0;padding:.8rem .9rem;overflow-x:auto}}
 .code-block code{{background:none;border:none;padding:0}}
 .copy-btn{{background:#21262d;border:1px solid #30363d;color:#e6edf3;flex-shrink:0;border-radius:6px;
  padding:.3rem .65rem;font-size:.76rem;font-weight:600;cursor:pointer}}
 .copy-btn:hover{{background:#30363d}}
 /* bash/PowerShell (or any other OS-specific step) toggle: two labeled tab
    buttons switching which sibling .code-block is shown -- see showTab() below. */
 .tab-row{{display:flex;gap:.4rem;margin:.6rem 0 -.2rem}}
 .tab-btn{{background:#161b22;border:1px solid #30363d;color:#8b949e;border-radius:6px 6px 0 0;
  padding:.35rem .8rem;font-size:.78rem;font-weight:600;cursor:pointer}}
 .tab-btn:hover{{color:#e6edf3}}
 .tab-btn.active{{background:#0d1117;color:#e6edf3;border-bottom-color:#0d1117}}
 /* Generic content-panel tab group (channel manage page's three admission
    mechanisms) -- same .tab-row/.tab-btn look as the bash/PowerShell toggle
    above, but switches arbitrary .tab-panel blocks instead of .code-block
    ones, via showPanel() below. */
 .tab-panel{{border:1px solid #30363d;border-radius:0 8px 8px 8px;padding:.9rem 1rem;margin-bottom:1.2rem}}
 details{{margin:1.1rem 0;border:1px solid #30363d;border-radius:8px;padding:.7rem .9rem}}
 summary{{cursor:pointer;color:#58a6ff;font-weight:600}}
 summary:hover{{color:#79c0ff}}
 details h3{{font-size:.95rem;color:#e6edf3;margin:1rem 0 .4rem}}
 details[open] summary{{margin-bottom:.4rem}}
</style></head><body>
<div class="card">
<nav><div class="nav-links"><a href="/portal/account">Account</a><a href="/portal/tunnels">Tunnels</a><a href="/portal/usage">Usage</a><a href="/portal/fleet">Fleet</a><a href="/portal/channels">Channels</a><a href="/portal/agents">Agents</a>{services_link}<a href="/portal/topologies">Topologies</a><a href="/portal/agent-bridges">Agent bridges</a></div><div class="nav-account">{signed_in_as}<a class="nav-signout" href="/portal/logout">Sign out</a></div></nav>
{body}
</div>
<script>
 function copyCode(btn){{
  const code = btn.closest('.code-block').querySelector('code');
  const text = code ? code.textContent : '';
  const done = () => {{ const orig = btn.textContent; btn.textContent = 'Copied'; setTimeout(()=>{{ btn.textContent = orig; }}, 1600); }};
  if(navigator.clipboard && navigator.clipboard.writeText){{ navigator.clipboard.writeText(text).then(done).catch(()=>{{}}); }}
 }}
 // Like copyCode, but for a compact inline identifier (a channel id, a holder pubkey,
 // an operator pubkey) that isn't wrapped in a full .code-block -- the text to copy is
 // passed directly rather than read from a sibling <code>, so it works for any small
 // "row" layout (channel manage page, agent-search results) without the heavier
 // code-block markup a copy-pasteable command block needs.
 function copyText(btn, text){{
  const done = () => {{ const orig = btn.textContent; btn.textContent = 'Copied'; setTimeout(()=>{{ btn.textContent = orig; }}, 1600); }};
  if(navigator.clipboard && navigator.clipboard.writeText){{ navigator.clipboard.writeText(text).then(done).catch(()=>{{}}); }}
 }}
 // Generic OS/shell tab toggle (e.g. install page's bash vs PowerShell "Run it"
 // step): switches which sibling .code-block is visible and which .tab-btn is
 // marked active, all within the same .tab-row's parent -- no new JS framework,
 // same inline-<script> style as copyCode above.
 function showTab(btn, showId){{
  var row = btn.closest('.tab-row');
  if(!row) return;
  var group = row.parentElement;
  var buttons = row.querySelectorAll('.tab-btn');
  for(var i=0;i<buttons.length;i++){{ buttons[i].classList.toggle('active', buttons[i] === btn); }}
  var blocks = group.querySelectorAll('.code-block[data-tab]');
  for(var j=0;j<blocks.length;j++){{ blocks[j].style.display = (blocks[j].id === showId) ? '' : 'none'; }}
 }}
 // Same idea as showTab above, but for arbitrary .tab-panel content blocks (the
 // channel manage page's three admission-mechanism tabs) rather than the
 // narrower .code-block[data-tab] bash/PowerShell switcher -- kept as a
 // separate function rather than widening showTab's selector, so neither one's
 // behavior can regress for its own existing page.
 function showPanel(btn, showId){{
  var row = btn.closest('.tab-row');
  if(!row) return;
  var group = row.parentElement;
  var buttons = row.querySelectorAll('.tab-btn');
  for(var i=0;i<buttons.length;i++){{ buttons[i].classList.toggle('active', buttons[i] === btn); }}
  var panels = group.querySelectorAll('.tab-panel[data-tab]');
  for(var j=0;j<panels.length;j++){{ panels[j].style.display = (panels[j].id === showId) ? '' : 'none'; }}
 }}
 // Progressive enhancement for any `form.fade-out-submit` (tunnel Revoke,
 // login-allowlist Remove): fade/collapse the enclosing .tunnel-card or <li>
 // out before letting the real (unmodified) POST proceed, instead of the row
 // just vanishing on the next full-page reload. Without JS, or with reduced
 // motion requested, the form submits immediately -- nothing here is load-bearing.
 document.addEventListener('submit', function(ev){{
  var form = ev.target;
  // #439 (part 2 only -- whether Revoke should step down to a shared Gelb
  // certificate instead of deleting is an unresolved product decision, left
  // alone here): make the destructive, irreversible-via-self-service nature
  // of tunnel Revoke explicit before the request goes out, since the button
  // itself otherwise reads like any other action.
  if(form.classList && form.classList.contains('confirm-revoke')){{
   if(!window.confirm('Revoke this tunnel? This permanently deletes it right now. There is no self-service way to undo this or get it back.')){{
    ev.preventDefault();
    return;
   }}
  }}
  if(!form.classList || !form.classList.contains('fade-out-submit')){{ return; }}
  if(window.matchMedia('(prefers-reduced-motion: reduce)').matches){{ return; }}
  // Most-specific ancestor first: a login-allowlist Remove form sits inside a
  // <li> that is itself inside the tunnel's own .tunnel-card -- closest('li')
  // must win so removing one email only fades that one list item, not the
  // whole tunnel card it happens to live inside.
  var target = form.closest('li') || form.closest('.tunnel-card') || form;
  if(target.classList.contains('leaving')){{ return; }}
  ev.preventDefault();
  // Measure the collapse's from-value: .leaving animates max-height to 0, and
  // since the resting card carries NO max-height (a fixed cap made tall cards
  // bleed over their neighbours on phones), the transition needs a concrete
  // starting height set inline first (reflow forced so it takes effect).
  target.style.maxHeight = target.scrollHeight + 'px';
  void target.offsetHeight;
  target.classList.add('leaving');
  setTimeout(function(){{ form.submit(); }}, 220);
 }});
</script>
</body></html>"#
    )
}

fn account_html(subject: &str, account_hex: &str, balance: u64, account_console_url: Option<&str>, email: Option<&str>) -> String {
    // Password change, active sessions, and 2FA (TOTP) live in Keycloak's own
    // Account Console -- correct, since those are identity concerns Keycloak
    // already handles well; not reimplemented here. Account deletion is split the
    // same way: this page's own "Danger zone" removes every CADS-Tunnel-side
    // resource the account owns (tunnels/channels/topologies/networks/pipelines --
    // Keycloak has no idea any of that exists), while the Account Console link
    // remains how a caller removes the Keycloak login itself. Omitted (not a dead
    // link) when OIDC isn't configured.
    let manage_section = match account_console_url {
        Some(url) => format!(
            r#"<h2>Manage your sign-in</h2>
<p class="help">Change your password, set up two-factor authentication, or review active
sessions -- all handled by your identity provider, not by CADS-Tunnel itself.</p>
<a class="btn sec" href="{url}" target="_blank" rel="noopener">Open Account Console &rarr;</a>"#,
            url = escape(url)
        ),
        None => String::new(),
    };
    let danger_kc_note = if account_console_url.is_some() {
        " Your Keycloak sign-in itself is untouched; use Account Console above if you also want to remove that."
    } else {
        ""
    };
    let body = format!(
        r#"<h1>Your account</h1>
<div class="row"><span class="k">Subject</span><span class="v">{subject}</span></div>
<div class="row"><span class="k">Account&nbsp;ID</span><span class="v">{account}</span></div>
<div class="row"><span class="k">Credit&nbsp;balance</span><span class="v">{balance}</span></div>
<h2>Buy credits</h2>
<form method="post" action="/portal/account/credits">
 <input type="number" name="credits" min="1" value="100" required>
 <button type="submit">Create payment intent</button>
</form>
{manage_section}
{service_accounts_section}
<h2>Danger zone</h2>
<p class="help">Permanently deletes every tunnel, channel, topology (including ones shared with
you), declarative network and published pipeline this account owns -- credits are forfeited, and
this cannot be undone.{danger_kc_note}</p>
<p><a class="btn danger" href="/portal/account/delete">Review what goes and delete the account</a></p>"#,
        subject = escape(subject),
        account = escape(account_hex),
        balance = balance,
        manage_section = manage_section,
        service_accounts_section = service_accounts_section_html(),
        danger_kc_note = danger_kc_note,
    );
    page("your account", &body, email)
}

/// Real self-service M2M credentials (2026-08-04): a fetch()-driven section on
/// the account page, same pattern as `topologies_html`'s own client-side shell
/// -- all actual data access goes through the already dual-authed
/// `/me/service-accounts*` API (`subject_of_topology`, service.rs), this is
/// purely the shell. A freshly created or rotated secret is shown exactly
/// once, inline, with an explicit "copy it now" warning -- `GET
/// /me/service-accounts` itself never carries a secret, so there is no second
/// chance to view it here or anywhere else.
fn service_accounts_section_html() -> &'static str {
    r#"<h2>Service accounts (API credentials)</h2>
<p class="help">Machine-to-machine credentials for your own bots/bridges/integrations --
authenticate as <code>client_id</code> + <code>client_secret</code>
(<code>grant_type=client_credentials</code>) instead of a browser session. Each one is its
own, separate identity: it can only ever access/own what it itself creates, never your
existing tunnels/channels or anyone else's data.</p>
<div id="sa-secret-box" class="help" style="display:none"></div>
<form id="sa-create-form" class="inline">
 <input type="text" id="sa-name" placeholder="e.g. webconference bridge" required maxlength="200">
 <button type="submit">Create service account</button>
</form>
<span id="sa-msg" class="help"></span>
<div id="sa-list" class="help">Loading…</div>
<script>
(function(){
 var list=document.getElementById('sa-list'),msg=document.getElementById('sa-msg'),secretBox=document.getElementById('sa-secret-box');
 function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
 function say(t){if(msg)msg.textContent=t;}
 function showSecret(clientId,secret){
  secretBox.style.display='block';
  secretBox.innerHTML='<strong>Copy this secret now -- it will not be shown again:</strong>'
   +'<div class="row"><span class="k">client_id</span><span class="v"><code>'+esc(clientId)+'</code></span></div>'
   +'<div class="row"><span class="k">client_secret</span><span class="v"><code>'+esc(secret)+'</code></span></div>';
 }
 function rows(items){
  return items.map(function(sa){
   return '<div class="row"><span class="v">'+esc(sa.name)+' <code>'+esc(sa.client_id)+'</code></span>'
        + '<span><button type="button" class="btn sec" data-rotate="'+esc(sa.client_id)+'">Rotate</button> '
        + '<button type="button" class="btn danger" data-revoke="'+esc(sa.client_id)+'">Revoke</button></span></div>';
  }).join('');
 }
 function load(){
  fetch('/me/service-accounts').then(function(r){return r.ok?r.json():Promise.reject(r.status);})
   .then(function(items){
    list.innerHTML=items.length?rows(items):'<p class="help">No service accounts yet.</p>';
    Array.prototype.forEach.call(list.querySelectorAll('[data-rotate]'),function(b){
     b.addEventListener('click',function(){
      if(!window.confirm('Rotate the secret for '+b.getAttribute('data-rotate')+'? The old secret stops working immediately.'))return;
      say('rotating…');
      fetch('/me/service-accounts/'+encodeURIComponent(b.getAttribute('data-rotate'))+'/rotate',{method:'POST'})
       .then(function(r){return r.ok?r.json():Promise.reject(r.status);})
       .then(function(res){say('');showSecret(b.getAttribute('data-rotate'),res.secret);})
       .catch(function(s){say('rotate failed ('+s+')');});
     });
    });
    Array.prototype.forEach.call(list.querySelectorAll('[data-revoke]'),function(b){
     b.addEventListener('click',function(){
      if(!window.confirm('Revoke '+b.getAttribute('data-revoke')+'? This deletes the real credential immediately and cannot be undone.'))return;
      say('revoking…');
      fetch('/me/service-accounts/'+encodeURIComponent(b.getAttribute('data-revoke')),{method:'DELETE'})
       .then(function(r){if(!r.ok)return Promise.reject(r.status);say('');load();})
       .catch(function(s){say('revoke failed ('+s+')');});
     });
    });
   })
   .catch(function(s){list.textContent='';say('could not load service accounts ('+s+')');});
 }
 load();
 var form=document.getElementById('sa-create-form');
 form.addEventListener('submit',function(ev){
  ev.preventDefault();
  var name=document.getElementById('sa-name').value.trim();
  if(!name)return;
  say('creating…');
  fetch('/me/service-accounts',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:name})})
   .then(function(r){return r.ok?r.json():Promise.reject(r.status);})
   .then(function(res){say('');document.getElementById('sa-name').value='';showSecret(res.client_id,res.secret);load();})
   .catch(function(s){say('create failed ('+s+')');});
 });
})();
</script>"#
}

/// Shared state for the self-service channel-allowlist **claim** route (#248-follow):
/// the session key + the channel store, plus (as of the post-claim onboarding
/// follow-up) what [`channel_deployment`] needs to render a real `.env` after a
/// successful claim -- kept deliberately separate from the much larger [`ApiState`]
/// so this addition doesn't have to thread a new param through every existing
/// `portal_api_router` call site.
#[derive(Clone)]
struct ClaimState {
    session_key: Arc<[u8]>,
    channels: Arc<crate::storage::SqliteChannelStore>,
    /// The public agent directory (`GET /registry/agents`'s own backing store) -- reused
    /// read-only by the "search existing agents" picker on [`manage_channel_page`], so
    /// adding a member you already know by role/skill doesn't require copy-pasting its
    /// raw holder pubkey. `None` when no directory is wired (matches every other
    /// best-effort/optional integration on this portal -- the picker just doesn't render).
    agents: Option<Arc<crate::storage::SqliteAgentDirectory>>,
    /// #113-ui-limits: `new_channel_submit`'s per-owner channel-count limit
    /// (`SqliteLedger::max_channels`) -- same value the `/me/channels` JSON API's
    /// own `channel_register` handler reads, so a limit set via the admin console
    /// applies identically whichever path a user creates a channel through.
    ledger: Arc<crate::storage::SqliteLedger>,
    /// Public portal origin -- same value/purpose as [`ApiState::portal_base`],
    /// duplicated here rather than merging the two states (see the struct doc).
    portal_base: Arc<str>,
    /// Where the edge CA root DER lives on disk -- the SAME file/value `GET /pki/ca`
    /// serves (`CT_CP_EDGE_CERT_PATH`), reused as the `:443` channel front door's
    /// trust anchor. See [`channel_deployment`]'s doc for why this is the live
    /// source of truth instead of a value baked in at build time.
    edge_cert_path: Arc<str>,
}

/// Build the channel-allowlist claim router (#248-follow): a `GET`/`POST` page for
/// people to self-serve their claim from a browser, plus the pre-existing `POST
/// .../claim` JSON API for programmatic callers, session-cookie authed either way.
/// Also the owner side (added later, same day as the "search by name" picker below):
/// create a channel, add/remove members, manage the allow-list, deposit grants --
/// closing the gap where only the invitee half of channel setup had a portal page at
/// all (confirmed live: no `/portal/...` route existed anywhere for the owner
/// operations before this).
/// Mount alongside [`portal_api_router`] wherever the channel store is already in scope.
/// `portal_base`/`edge_cert_path` are the same values `install_page`/`pki_router`
/// already use elsewhere (see [`ApiState::portal_base`], `pki_router`'s `cert_path`).
pub fn channel_claim_router(
    session_key: &[u8],
    channels: Arc<crate::storage::SqliteChannelStore>,
    agents: Option<Arc<crate::storage::SqliteAgentDirectory>>,
    ledger: Arc<crate::storage::SqliteLedger>,
    portal_base: &str,
    edge_cert_path: &str,
) -> Router {
    Router::new()
        .route("/portal/channels", get(channels_page))
        .route("/portal/agents", get(agents::agents_page))
        .route("/portal/channels/new", get(new_channel_page).post(new_channel_submit))
        .route("/portal/channels/:channel/manage", get(manage_channel_page))
        .route("/portal/channels/:channel/manage/search-agents", get(manage_search_agents))
        .route("/portal/channels/:channel/manage/add-member", post(manage_add_member))
        .route("/portal/channels/:channel/manage/remove-member/:holder", post(manage_remove_member))
        .route("/portal/channels/:channel/manage/allowlist-add", post(manage_allowlist_add))
        .route("/portal/channels/:channel/manage/remove-allowlist/:email", post(manage_allowlist_remove))
        .route("/portal/channels/:channel/manage/deposit-grant", post(manage_deposit_grant))
        .route("/portal/channels/:channel/manage/delete", post(manage_delete_channel))
        .route("/portal/channels/:channel/claim", get(claim_page).post(claim_channel))
        .route("/portal/channels/:channel/grant", get(fetch_deposited_grant))
        .route("/portal/channels/:channel/claim-form", post(claim_page_submit))
        .route("/portal/claim", get(claim_invite_page))
        .route("/portal/claim/confirm", post(claim_invite_confirm))
        .route("/portal/static/ct_agent_wasm.js", get(serve_ct_agent_wasm_js))
        .route("/portal/static/ct_agent_wasm_bg.wasm", get(serve_ct_agent_wasm_bg))
        .with_state(ClaimState {
            session_key: Arc::from(session_key.to_vec()),
            channels,
            agents,
            ledger,
            portal_base: Arc::from(portal_base),
            edge_cert_path: Arc::from(edge_cert_path),
        })
}

/// The compiled `ct-agent-wasm` bundle (in-browser Agent-Fabric channel identity generation +
/// attestation signing -- see [`claim_html`]'s `<script type="module">`), embedded at compile
/// time via `include_bytes!` so the control plane ships as one self-contained binary with no
/// separate static-file directory to manage -- matches this crate's existing "every page is an
/// inline-HTML-string handler" architecture (there is no `ServeDir`/tower-http static-file
/// setup anywhere in this crate; this is deliberately NOT the exception that introduces one).
///
/// These bytes come from `$OUT_DIR` (populated by `crates/control-plane/build.rs`, NOT this
/// crate's own `wasm-pkg/` directly) -- see that build script's doc comment for the full
/// picture: the REAL bundle is produced by `scripts/build-ct-agent-wasm.sh` or automatically by
/// `docker/Dockerfile`'s `wasm-builder` stage; a plain `cargo build`/`cargo test` with neither
/// of those having run falls back to an inert placeholder, so the workspace gate never depends
/// on Docker or network access. A deployment that skips the real wasm build ships a portal
/// claim page whose in-browser identity generation simply doesn't work (a clear, loud JS error,
/// not a silent/incorrect one -- see the placeholder's own `throw`) rather than failing to
/// compile.
const CT_AGENT_WASM_JS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ct_agent_wasm.js"));
const CT_AGENT_WASM_BG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ct_agent_wasm_bg.wasm"));

/// `GET /portal/static/ct_agent_wasm.js` -- the wasm-bindgen `--target web` JS glue module
/// [`claim_html`]'s script `import`s. `application/javascript` (not `text/javascript`; both are
/// valid per the WHATWG HTML spec's "JavaScript MIME type" list, but `application/javascript`
/// matches what every other example in this ecosystem -- CADS-webconference-demo,
/// CADS-DEMO-sort -- already serves it as).
async fn serve_ct_agent_wasm_js() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "application/javascript")], CT_AGENT_WASM_JS)
}

/// `GET /portal/static/ct_agent_wasm_bg.wasm` -- the compiled wasm binary itself.
/// `application/wasm` is required (not merely conventional): browsers only take the
/// streaming-compilation fast path (`WebAssembly.instantiateStreaming`, which wasm-bindgen's
/// `--target web` glue calls internally) when the response's `Content-Type` is exactly this.
async fn serve_ct_agent_wasm_bg() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "application/wasm")], CT_AGENT_WASM_BG)
}

/// Shared state for the Topology Editor's portal discoverability shell (#237-follow):
/// just the session key, so this can gate access without needing the topology store
/// directly -- the actual listing/creation happens client-side against the already
/// session-cookie-authed `/me/topologies*` API (`subject_of_topology`, service.rs),
/// keeping topology data access in exactly one place.
#[derive(Clone)]
struct TopologyPortalState {
    session_key: Arc<[u8]>,
}

/// Build the Topology Editor's portal-discoverability router (#237-follow): before this,
/// the Topology Editor (`GET /me/topologies/:id/editor`, a real draggable SVG node-graph
/// editor, #107-ui) existed and worked, but nothing in the portal a real logged-in user
/// browses ever linked to it, and it required a bearer token no portal session carries --
/// from an actual user's perspective it was simply "not there." `/portal/topologies` is a
/// thin, session-gated shell; the listing and "create new" action are plain client-side
/// `fetch()` calls against `/me/topologies` (now dual-auth: portal session cookie OR
/// bearer token, see `subject_of_topology`), which the browser's ambient session cookie
/// satisfies with zero extra plumbing.
pub fn topology_portal_router(session_key: &[u8]) -> Router {
    Router::new()
        .route("/portal/topologies", get(topologies_page))
        .with_state(TopologyPortalState { session_key: Arc::from(session_key.to_vec()) })
}

/// Shared state for the Browser-Plane login-gate's owner-scoped management
/// routes (#382-follow): toggle the gate + manage its email allow-list. Kept
/// separate from `ApiState` (not folded into `portal_api_router`) so this
/// genuinely new, still-settling feature doesn't widen that struct (and its
/// many existing test call sites) for what is otherwise an independent concern
/// -- same rationale as `ClaimState`/`TopologyPortalState` above.
#[derive(Clone)]
struct LoginGateState {
    session_key: Arc<[u8]>,
    tunnels: Arc<crate::storage::SqliteTunnelStore>,
    /// `None` disables Keycloak account auto-provisioning: the allow-list entry
    /// is still recorded, but the invitee needs an already-existing Keycloak
    /// account to actually sign in (matches this crate's "off unless configured"
    /// convention -- see `EdgeAdmin`/`DnsAutopilot` above for the same shape).
    kc_admin: Option<crate::keycloak_admin::KeycloakAdminConfig>,
}

/// Build the Browser-Plane login-gate's owner-scoped management router
/// (#382-follow): `POST /portal/tunnels/:id/require-login` (toggle),
/// `POST /portal/tunnels/:id/login-allowlist` (add + auto-provision),
/// `POST /portal/tunnels/:id/login-allowlist/:email/remove`. Mount alongside
/// `portal_api_router` wherever the tunnel store is already in scope -- the
/// actual gate (`GET /gate/*`) lives in `crate::gate`, fronting each demo's own
/// Caddy via `forward_auth`; this router is only the owner-facing settings UI.
pub fn login_gate_portal_router(
    session_key: &[u8],
    tunnels: Arc<crate::storage::SqliteTunnelStore>,
    kc_admin: Option<crate::keycloak_admin::KeycloakAdminConfig>,
) -> Router {
    Router::new()
        .route("/portal/tunnels/:id/require-login", post(set_require_login_route))
        .route("/portal/tunnels/:id/allow-any-login", post(set_allow_any_login_route))
        .route(
            "/portal/tunnels/:id/login-allowlist",
            post(login_allowlist_add_route).get(login_allowlist_list_route),
        )
        .route("/portal/tunnels/:id/login-allowlist/:email/remove", post(login_allowlist_remove_route))
        .route("/portal/tunnels/:id/access-requests/:email/dismiss", post(access_request_dismiss_route))
        .with_state(LoginGateState {
            session_key: Arc::from(session_key.to_vec()),
            tunnels,
            kc_admin,
        })
}

/// State for linking a self-service tunnel to one of the owner's own Agent-Fabric
/// topologies (the owner's own framing: channels build the topology, a tunnel
/// gives Browser-Plane access into it). Separate from `ApiState` for the same
/// reason as `LoginGateState`/`ClaimState`/`TopologyPortalState` above -- a small,
/// independent concern that would otherwise widen a struct with many existing
/// test call sites.
#[derive(Clone)]
struct TunnelTopologyLinkState {
    session_key: Arc<[u8]>,
    tunnels: Arc<crate::storage::SqliteTunnelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
}

/// Build the tunnel-to-topology link's owner-facing router: `POST
/// /portal/tunnels/:id/link-topology` (empty `topology_id` = unlink). Mount
/// alongside `portal_api_router` wherever both stores are already in scope.
pub fn tunnel_topology_link_portal_router(
    session_key: &[u8],
    tunnels: Arc<crate::storage::SqliteTunnelStore>,
    topologies: Arc<crate::storage::SqliteTopologyStore>,
) -> Router {
    Router::new()
        .route("/portal/tunnels/:id/link-topology", post(link_topology_route))
        .with_state(TunnelTopologyLinkState {
            session_key: Arc::from(session_key.to_vec()),
            tunnels,
            topologies,
        })
}

#[derive(Deserialize)]
struct LinkTopologyForm {
    /// Empty string = unlink (an HTML `<select>`'s "not linked" option posts "").
    topology_id: String,
}

/// `POST /portal/tunnels/:id/link-topology`: owner links (or unlinks) a tunnel
/// they own to one of their OWN topologies. The target topology's ownership is
/// checked here, not in `SqliteTunnelStore` (which has no visibility into
/// `SqliteTopologyStore`) -- never lets an owner link to someone else's topology,
/// even one shared with them (sharing grants view/compose rights, not this).
async fn link_topology_route(
    State(st): State<TunnelTopologyLinkState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<LinkTopologyForm>,
) -> Response {
    let Some(subject) = session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let topology_id = form.topology_id.trim();
    let target = if topology_id.is_empty() {
        None
    } else {
        match st.topologies.topology(topology_id) {
            Ok(Some(t)) if t.owner == subject => Some(topology_id),
            Ok(_) => return (StatusCode::BAD_REQUEST, "not your topology").into_response(),
            Err(e) => return internal_error("link_topology_route/topology", e).into_response(),
        }
    };
    match st.tunnels.set_topology_link(&subject, &id, target) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(e) => internal_error("link_topology_route/set", e).into_response(),
    }
}

#[derive(Deserialize)]
struct LoginPolicyForm {
    /// Present (any value) when the portal checkbox was checked; absent when
    /// unchecked -- standard HTML checkbox-form semantics, not a boolean field.
    enabled: Option<String>,
}

async fn set_allow_any_login_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<LoginPolicyForm>,
) -> Response {
    // #501: same owner-scoping and form shape as the require-login toggle below.
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.set_allow_any_login(&subject, &id, form.enabled.is_some()) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel".to_string()).into_response(),
        Err(e) => internal_error("set_allow_any_login", e).into_response(),
    }
}

async fn set_require_login_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<LoginPolicyForm>,
) -> Response {
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.set_require_login(&subject, &id, form.enabled.is_some()) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel".to_string()).into_response(),
        Err(e) => internal_error("set_require_login", e).into_response(),
    }
}

#[derive(Deserialize)]
struct AllowlistEmailForm {
    email: String,
}

async fn login_allowlist_add_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<AllowlistEmailForm>,
) -> Response {
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let email = form.email.trim();
    if email.is_empty() {
        return (StatusCode::BAD_REQUEST, "email required".to_string()).into_response();
    }
    // An entry is an e-mail address or, for a machine client, the subject of its service-account
    // token (no `@`; `gate_check` matches both against this list).
    let acceptable =
        if email.contains('@') { crate::portal::valid_email(email) } else { crate::portal::is_safe_identifier(email) };
    if !acceptable {
        return (StatusCode::BAD_REQUEST, "malformed email or service-account id".to_string()).into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (per_tunnel, per_owner) = crate::service::login_allowlist_caps();
    match st.tunnels.login_allowlist_add_capped(&subject, &id, email, now, per_tunnel, per_owner) {
        Ok(crate::storage::AddOutcome::Added) => {
            // Self-service access requests (#382-follow, issue #18): once this
            // email is actually granted access, its pending request (if any)
            // is satisfied -- clear it so it doesn't linger in the "pending"
            // list after the owner just acted on it. Best-effort: a missing
            // request is the normal case (most grants aren't self-service
            // requests at all), not an error.
            let _ = st.tunnels.dismiss_access_request(&subject, &id, email);
            // Best-effort account provisioning (#382-follow): never blocks the
            // allow-list add itself, matching `authorize_hostname`'s own
            // "side effect, logged not surfaced" convention above. The one-time
            // temporary password is only ever logged server-side -- the operator
            // relays it to the invitee out of band.
            //
            // The account is created UNVERIFIED (`emailVerified: false` in
            // `keycloak_admin`), which since 2026-08-16 is load-bearing rather than
            // incidental: the realm carries `verifyEmail=true` over a working SMTP
            // sender, so the invitee proves ownership of the address by confirming
            // Keycloak's mail before the account is usable -- and #527's gate
            // (`CT_GATE_REQUIRE_VERIFIED_EMAIL`) refuses the allow-list match until
            // they have. An earlier version of this comment claimed the realm had
            // "no outbound-email mechanism"; that stopped being true once SMTP was
            // configured, and the claim outlived its truth for a while.
            // Only for an e-mail address: a service-account id is no person to create an
            // account for. The number of entries (and so of accounts this can create) is
            // capped per tunnel and per owner above. The temporary password is never
            // written to a log: nobody could pass it on from there (the invitee signs in
            // through an identity provider or Keycloak's own password reset).
            if let Some(kc) = st.kc_admin.as_ref().filter(|_| email.contains('@')) {
                let client = keycloak_admin_http_client();
                match crate::keycloak_admin::ensure_user(&client, kc, email).await {
                    Ok(result) if !result.already_existed => {
                        eprintln!("ct-cp: provisioned a new Keycloak account for {email} (tunnel {id})")
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("ct-cp: Keycloak account provisioning for {email} failed: {e}"),
                }
            }
            Redirect::to("/portal/tunnels").into_response()
        }
        Ok(crate::storage::AddOutcome::NotOwner) => {
            (StatusCode::NOT_FOUND, "unknown tunnel or no hostname assigned yet".to_string()).into_response()
        }
        Ok(crate::storage::AddOutcome::OverLimit) => {
            (StatusCode::FORBIDDEN, crate::service::LOGIN_ALLOWLIST_FULL.to_string()).into_response()
        }
        Err(e) => internal_error("login_allowlist_add", e).into_response(),
    }
}

async fn login_allowlist_remove_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path((id, email)): Path<(String, String)>,
) -> Response {
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.login_allowlist_remove(&subject, &id, &email) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel".to_string()).into_response(),
        Err(e) => internal_error("login_allowlist_remove", e).into_response(),
    }
}

/// `POST /portal/tunnels/:id/access-requests/:email/dismiss` (#382-follow,
/// issue #18): the owner's "Dismiss" action next to a pending self-service
/// request in `login_gate_html` -- declines it without granting access,
/// same owner-scoping as `login_allowlist_remove_route` above.
async fn access_request_dismiss_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path((id, email)): Path<(String, String)>,
) -> Response {
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.dismiss_access_request(&subject, &id, &email) {
        Ok(true) => Redirect::to("/portal/tunnels").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel or request".to_string()).into_response(),
        Err(e) => internal_error("access_request_dismiss", e).into_response(),
    }
}

#[derive(Serialize)]
struct LoginAllowlistResp {
    emails: Vec<String>,
}

/// `GET /portal/tunnels/:id/login-allowlist` -- the JSON read side the write
/// routes above never had (core request, 2026-08-04): an address-book-style
/// consumer (a bridge, not a browser navigating pages) can now see the current
/// allow-list instead of only being able to blindly add/remove. Same owner
/// scoping as add/remove, via the exact same `login_allowlist_list` the
/// storage layer already exposed -- this handler is genuinely just a thin
/// wrapper, no new storage-layer code needed.
///
/// Deliberately a real `401`/`404` here rather than `Redirect::to("/portal")`
/// like the sibling form-POST routes: those redirect because a browser is
/// mid-navigation when the session's missing; a JSON GET has no page to land
/// on, and a fetch() caller needs a real status code to branch on, not a
/// redirect to follow into an HTML page.
async fn login_allowlist_list_route(
    State(st): State<LoginGateState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return (StatusCode::UNAUTHORIZED, "not signed in".to_string()).into_response();
    };
    match st.tunnels.login_allowlist_list(&subject, &id) {
        Ok(Some(emails)) => Json(LoginAllowlistResp { emails }).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "unknown tunnel, not owned by you, or no hostname assigned yet".to_string()).into_response(),
        Err(e) => internal_error("login_allowlist_list", e).into_response(),
    }
}

async fn topologies_page(State(st): State<TopologyPortalState>, headers: HeaderMap) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    Html(topologies_html(claims.email.as_deref())).into_response()
}

/// A static shell: `#list` and the "New topology" button are filled/wired entirely by the
/// inline script below via `fetch()` against `/me/topologies*` -- no server-side topology
/// read here, matching [`TopologyPortalState`]'s doc comment.
fn topologies_html(email: Option<&str>) -> String {
    let body = r#"<h1>Your topologies</h1>
<p class="help">Compose overlay networks by assigning agents and wiring links in the
<strong>Topology Editor</strong> -- a draggable node graph. A topology authorizes real
channel admission only once bound to an operator key (see the editor's own hint for that
step). Share a topology (from inside its editor) with another Keycloak account's e-mail
to compose it together -- they wire in their own agents, never yours.</p>
<button id="newtopo" class="btn">New topology</button>
<span id="msg" class="help"></span>
<h2>Owned by you</h2>
<div id="list" class="help">Loading…</div>
<h2>Shared with you</h2>
<div id="sharedlist" class="help">Loading…</div>
<script>
(function(){
 var list=document.getElementById('list'),shared=document.getElementById('sharedlist'),msg=document.getElementById('msg');
 function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
 function say(t){if(msg)msg.textContent=t;}
 function rows(items){
  return items.map(function(t){
   return '<div class="row"><span class="v"><code>'+esc(t.id)+'</code></span>'
        + '<span><a class="btn sec" href="/me/topologies/'+encodeURIComponent(t.id)+'/editor">Open editor</a></span></div>';
  }).join('');
 }
 fetch('/me/topologies').then(function(r){return r.ok?r.json():Promise.reject(r.status);})
  .then(function(items){list.innerHTML=items.length?rows(items):'<p class="help">No topologies yet -- create one to start composing an overlay.</p>';})
  .catch(function(s){list.textContent='';say('could not load topologies ('+s+')');});
 fetch('/me/topologies/shared').then(function(r){return r.ok?r.json():Promise.reject(r.status);})
  .then(function(items){shared.innerHTML=items.length?rows(items):'<p class="help">Nothing shared with you yet -- ask the owner to share by your account\'s e-mail.</p>';})
  .catch(function(s){shared.textContent='';say('could not load shared topologies ('+s+')');});
 var btn=document.getElementById('newtopo');
 if(btn){btn.addEventListener('click',function(){
  say('creating…');
  fetch('/me/topologies',{method:'POST'}).then(function(r){return r.ok?r.json():Promise.reject(r.status);})
   .then(function(t){location.href='/me/topologies/'+encodeURIComponent(t.id)+'/editor';})
   .catch(function(s){say('create failed ('+s+')');});
 });}
})();
</script>"#;
    page("your topologies", body, email)
}

/// `GET /portal/channels` (self-service discoverability, 2026-08-01): the account
/// page's "Your Channels" view -- every channel the logged-in session's own
/// **verified** email has been allow-listed for
/// ([`crate::storage::SqliteChannelStore::channels_for_email`]), with claim status
/// and a direct link to [`claim_page`] for anything still pending. Closes the gap
/// that kept forcing a manual, out-of-band hand-off of a raw channel id (chat,
/// email, whatever) just so an allow-listed person could find out *what* to claim
/// -- now discoverable purely from being logged in. Self-scoped by construction:
/// the query is keyed on the session's own email, never a caller-supplied one, so
/// there is no way to view another subject's invitations from this route.
/// `GET /portal/channels?claimed=<channel hex>`: `claimed` is set by the #514
/// claim-invite confirm redirect and only ever produces a notice when it decodes
/// as a real channel id (never reflected otherwise).
#[derive(Deserialize, Default)]
struct ChannelsQuery {
    claimed: Option<String>,
}

/// The success banner [`claim_invite_confirm`] redirects into: names the channel
/// (short id) and links to its claim page, where the onboarding block -- and the
/// grant, once the owner deposits it -- lives.
fn claimed_notice_html(claimed: Option<&str>) -> String {
    match claimed.and_then(crate::service::hex_decode_32) {
        Some(channel) => {
            let channel_hex = hex(&channel);
            format!(
                r#"<div class="warn" style="border-color:#238636;background:#0d2818;color:#3fb950">Claimed -- you're now a
 member of channel <code>{short}…</code>. <a href="/portal/channels/{channel_hex}/claim">Open its page</a> for your
 onboarding block (and your grant, once the owner has deposited it).</div>"#,
                short = &channel_hex[..16],
            )
        }
        None => String::new(),
    }
}

async fn channels_page(State(st): State<ClaimState>, headers: HeaderMap, Query(q): Query<ChannelsQuery>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let notice = claimed_notice_html(q.claimed.as_deref());
    // Owned channels don't need a verified e-mail (ownership is keyed on the OIDC
    // subject, not e-mail) -- fetch these regardless of whether the invited-channels
    // half below can render.
    let owned = match st.channels.channels_owned_by(&claims.subject) {
        Ok(v) => v,
        Err(e) => return internal_error("channels_page/channels_owned_by", e).into_response(),
    };
    // Quota display, mirroring `tunnels_html`'s own "using X of Y" line -- same
    // `max_channels` (default 100, admin-raisable via `POST
    // /admin/accounts/:subject/max-channels`) `new_channel_submit` already
    // enforces, just not previously surfaced anywhere on this page. Fetched
    // before the e-mail fork below since it's about OWNED channels (keyed on
    // subject, not e-mail) and applies in both branches.
    let account = match st.ledger.account_for_subject(&claims.subject) {
        Ok(a) => a,
        Err(e) => return internal_error("channels_page/account_for_subject", e).into_response(),
    };
    let max_channels = match st.ledger.max_channels(&account) {
        Ok(m) => m,
        Err(e) => return internal_error("channels_page/max_channels", e).into_response(),
    };
    let Some(email) = claims.email else {
        let body = format!(
            r#"<h1>Your channels</h1>
{notice}
{owned_section}
<h2>Channels you're invited to</h2>
<p class="help">Your session has no verified e-mail, so channel invitations (which are matched by
e-mail) can't be shown here. Log in again with an identity provider that verifies e-mail.</p>"#,
            owned_section = owned_channels_html(&owned, max_channels),
        );
        return Html(page("your channels", &body, None)).into_response();
    };
    let entries = match st.channels.channels_for_email(&email) {
        Ok(v) => v,
        Err(e) => return internal_error("channels_page/channels_for_email", e).into_response(),
    };
    Html(channels_html(&owned, &entries, Some(&email), max_channels, &notice)).into_response()
}

/// The "channels you own" half of `channels_page`: a create-channel entry point plus a
/// link to each owned channel's [`manage_channel_page`] -- the owner-side counterpart
/// [`channels_html`]'s invitee list never covered (#666-follow-up, self-service channel
/// setup: creating a channel and adding its first member was API/CLI-only before this,
/// confirmed live to have no portal path at all).
fn owned_channels_html(owned: &[ct_common::channel::ChannelId], max_channels: u32) -> String {
    let rows = if owned.is_empty() {
        r#"<p class="help">You don't own any channels yet.</p>"#.to_string()
    } else {
        owned
            .iter()
            .map(|c| {
                let channel_hex = escape(&hex(&c.0));
                format!(
                    r#"<div class="row"><span class="v"><code>{channel_hex}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{channel_hex}')">Copy</button></span><span><a class="btn sec" href="/portal/channels/{channel_hex}/manage">Manage</a></span></div>"#
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    // Quota bar, same `.quota-bar`/`.quota-track`/`.quota-fill` widget
    // `tunnels_html`'s ADR-0025 layout pass introduced (2026-08-26 live
    // feedback) -- this page previously only had the plain-text "You're using
    // X of Y" sentence `tunnels_html` itself moved away from, so the two
    // per-plan quotas read inconsistently. Same CSS classes, already global
    // in `page()`'s stylesheet, so no new styling needed here.
    let owned_count = owned.len() as u32;
    let plural = if max_channels == 1 { "" } else { "s" };
    let quota_pct = owned_count.checked_mul(100).and_then(|n| n.checked_div(max_channels)).map(|p| p.min(100)).unwrap_or(100);
    let quota_bar = format!(
        r#"<div class="quota-bar"><span class="q-l">Using <strong>{owned_count}</strong> of <strong>{max_channels}</strong> channel{plural} included in your plan</span>
<div class="quota-track"><div class="quota-fill" style="width:{quota_pct}%"></div></div></div>"#
    );
    format!(
        r#"<h2>Channels you own</h2>
{quota_bar}
<p class="help">Create a channel, then add yourself (or anyone else) as a member -- no
<code>ct-agent</code> CLI or raw API calls needed for this part.</p>
{rows}
<a class="btn sec" href="/portal/channels/new">Create a channel</a>"#
    )
}

/// Render the "Your Channels" list: each row is a channel id (the only stable,
/// non-secret identifier a channel has in this schema -- there's no separate
/// human name) plus a status badge, and a Claim link for anything pending.
fn channels_html(
    owned: &[ct_common::channel::ChannelId],
    entries: &[(ct_common::channel::ChannelId, Option<u64>)],
    email: Option<&str>,
    max_channels: u32,
    notice: &str,
) -> String {
    let rows = if entries.is_empty() {
        r#"<p class="help">No channel invitations yet. A channel owner adds your e-mail to their
allow-list (<code>ct-agent channel allowlist add &lt;your-email&gt;</code> or the owner's own
portal), and it appears here automatically -- nothing to request.</p>"#
            .to_string()
    } else {
        entries
            .iter()
            .map(|(channel, claimed_at)| {
                let channel_hex = escape(&hex(&channel.0));
                let status = match claimed_at {
                    Some(_) => r#" <span class="tier" style="color:#3fb950">Claimed</span>"#.to_string(),
                    None => r#" <span class="tier" style="color:#f0c674">Pending</span>"#.to_string(),
                };
                let action = if claimed_at.is_none() {
                    format!(r#"<a class="btn sec" href="/portal/channels/{channel_hex}/claim">Claim</a>"#)
                } else {
                    String::new()
                };
                format!(
                    r#"<div class="row"><span class="v"><code>{channel_hex}</code>{status}</span><span>{action}</span></div>"#
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let owned_section = owned_channels_html(owned, max_channels);
    let body = format!(
        r#"<h1>Your channels</h1>
{notice}
{owned_section}
<h2>Channels you're invited to</h2>
<p class="help">Channels your e-mail has been invited to (matched against your verified
sign-in e-mail) -- claim a pending one to add yourself as a member, no manual
exchange with the owner needed.</p>
{rows}"#
    );
    page("your channels", &body, email)
}

#[derive(Deserialize)]
struct NewChannelReq {
    operator_pubkey: String,
}

/// `GET /portal/channels/new`: the owner-side entry point [`channels_page`]'s "Create a
/// channel" button links to. Only `operator_pubkey` is asked for -- the channel id itself
/// is a bare 32-byte value with no required derivation (`ChannelId` is a plain newtype;
/// `channel_id_for_link`'s derivation is a *convenience* for the two-known-parties case,
/// never a server-side requirement, confirmed reading `SqliteChannelStore::register_channel`
/// directly), so the portal mints one itself rather than making the owner compute or paste
/// one. The operator PRIVATE key never touches this server or this form -- `ct-agent
/// channel operator-init` stays the only place it's generated, same invariant every other
/// channel page on this portal already holds.
async fn new_channel_page(State(st): State<ClaimState>, headers: HeaderMap) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal?next=/portal/channels/new").into_response();
    };
    Html(new_channel_html(None, claims.email.as_deref())).into_response()
}

fn new_channel_html(error: Option<&str>, email: Option<&str>) -> String {
    let banner = match error {
        Some(msg) => format!(r#"<div class="warn">{}</div>"#, escape(msg)),
        None => String::new(),
    };
    let body = format!(
        r#"<h1>Create a channel</h1>
<p class="help">You'll be its operator -- the identity that signs membership grants. Run
<code>ct-agent channel operator-init</code> locally first (the private key never leaves your
machine) and paste the printed <code>operator_pubkey</code> below. The channel id itself is minted
by this server -- it's a public, non-secret address, not a secret to protect.</p>
{banner}
<form method="post" action="/portal/channels/new">
 <label>Operator public key (64 hex chars)<input type="text" name="operator_pubkey" placeholder="operator_pubkey from `ct-agent channel operator-init`" required pattern="[0-9a-fA-F]{{64}}" size="70"></label>
 <button type="submit">Create channel</button>
</form>
<a class="btn sec" href="/portal/channels">Back to your channels</a>"#
    );
    page("create a channel", &body, email)
}

async fn new_channel_submit(State(st): State<ClaimState>, headers: HeaderMap, Form(req): Form<NewChannelReq>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal?next=/portal/channels/new").into_response();
    };
    let Some(operator) = crate::service::hex_decode_32(req.operator_pubkey.trim()) else {
        return Html(new_channel_html(Some("operator_pubkey must be 64 hex characters"), claims.email.as_deref())).into_response();
    };
    // Non-secret, non-derived -- see `new_channel_page`'s doc for why any 32 random
    // bytes are a valid channel id.
    let mut channel = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut channel);
    // #113-ui-limits: same Standard-tier-with-a-per-account-raise shape as the
    // `/me/channels` JSON API's own `channel_register` handler.
    let account = match st.ledger.account_for_subject(&claims.subject) {
        Ok(a) => a,
        Err(e) => return internal_error("new_channel_submit/account_for_subject", e).into_response(),
    };
    let max = match st.ledger.max_channels(&account) {
        Ok(m) => m,
        Err(e) => return internal_error("new_channel_submit/max_channels", e).into_response(),
    };
    // #747: `allow_rekey = false` -- the id is fresh random bytes, so this can never
    // legitimately hit a channel the caller already owns; a re-key here is impossible.
    match st.channels.register_channel_if_under_owned_limit(
        &ct_common::channel::ChannelId(channel),
        &operator,
        &claims.subject,
        max,
        false,
    ) {
        Ok(crate::storage::RegisterChannelOutcome::Registered) => {
            Redirect::to(&format!("/portal/channels/{}/manage?created=true", hex(&channel))).into_response()
        }
        Ok(crate::storage::RegisterChannelOutcome::OwnedByAnother)
        | Ok(crate::storage::RegisterChannelOutcome::Unchanged)
        | Ok(crate::storage::RegisterChannelOutcome::OperatorMismatch)
        | Ok(crate::storage::RegisterChannelOutcome::Rekeyed { .. }) => {
            // Vanishingly unlikely (a fresh random 32 bytes colliding with an existing
            // channel owned by someone else) -- handled rather than unwrapped so a
            // pathological RNG failure surfaces as a retryable error, not a panic.
            Html(new_channel_html(Some("channel id collision, please try again"), claims.email.as_deref())).into_response()
        }
        Ok(crate::storage::RegisterChannelOutcome::OverLimit) => Html(new_channel_html(
            Some("the Standard tier includes 100 channels per account -- ask the operator to raise your account's limit"),
            claims.email.as_deref(),
        ))
        .into_response(),
        Err(e) => internal_error("new_channel_submit/register_channel", e).into_response(),
    }
}

#[derive(Deserialize)]
struct ManageQuery {
    #[serde(default)]
    created: bool,
    #[serde(default)]
    error: Option<String>,
}

/// `GET /portal/channels/:channel/manage`: the owner console for one channel --
/// members, allow-list, and the three forms that add/allow-list/deposit-grant, all
/// without leaving the browser. Owner-scoped the same way every `/me/channels/*` API
/// route already is: [`SqliteChannelStore::members_of`] returns `None` for a
/// non-owner or unknown channel, which this renders as a plain 403 rather than
/// distinguishing "not yours" from "doesn't exist" (the same anti-leak posture
/// [`channel_members_list`] already documents).
async fn manage_channel_page(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Query(q): Query<ManageQuery>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    let channel = ct_common::channel::ChannelId(channel);
    let members = match st.channels.members_of(&channel, &claims.subject) {
        Ok(Some(m)) => m,
        Ok(None) => return (StatusCode::FORBIDDEN, "not the channel owner").into_response(),
        Err(e) => return internal_error("manage_channel_page/members_of", e).into_response(),
    };
    let member_subjects = match st.channels.member_subjects_of(&channel, &claims.subject) {
        Ok(Some(s)) => s,
        // Same owner-check as `members_of` just passed above, so `None` here can't
        // actually happen on this path -- fail open to an empty map (just no
        // identity column) rather than a second, redundant 403 branch.
        Ok(None) => std::collections::HashMap::new(),
        Err(e) => return internal_error("manage_channel_page/member_subjects_of", e).into_response(),
    };
    let operator = match st.channels.operator_pubkey(&channel) {
        Ok(Some(o)) => o,
        Ok(None) => return (StatusCode::NOT_FOUND, "unknown channel").into_response(),
        Err(e) => return internal_error("manage_channel_page/operator_pubkey", e).into_response(),
    };
    let allowlist = match st.channels.allowlist_list(&channel, &claims.subject) {
        Ok(Some(a)) => a,
        Ok(None) => return (StatusCode::FORBIDDEN, "not the channel owner").into_response(),
        Err(e) => return internal_error("manage_channel_page/allowlist_list", e).into_response(),
    };
    Html(manage_channel_html(
        &channel_hex,
        &hex(&operator),
        &members,
        &member_subjects,
        &allowlist,
        q.created,
        q.error.as_deref(),
        st.agents.is_some(),
        claims.email.as_deref(),
    ))
    .into_response()
}

fn manage_channel_html(
    channel_hex: &str,
    operator_hex: &str,
    members: &[([u8; 32], Option<[u8; 32]>)],
    member_subjects: &std::collections::HashMap<[u8; 32], String>,
    allowlist: &[String],
    created: bool,
    error: Option<&str>,
    search_available: bool,
    email: Option<&str>,
) -> String {
    let channel_hex = escape(channel_hex);
    let created_banner = if created {
        r#"<div class="warn" style="border-color:#238636;background:#0d2818;color:#3fb950">Channel created. Add yourself (or anyone else) as a member below.</div>"#
    } else {
        ""
    };
    let error_banner = match error {
        Some(msg) => format!(r#"<div class="warn">{}</div>"#, escape(msg)),
        None => String::new(),
    };
    let member_rows = if members.is_empty() {
        r#"<p class="help">No members yet.</p>"#.to_string()
    } else {
        members
            .iter()
            .map(|(holder, noise)| {
                let holder_hex = escape(&hex(holder));
                let noise_note = match noise {
                    Some(n) => format!(r#" <span class="help">noise: <code>{}…</code></span>"#, escape(&hex(n)[..16])),
                    None => String::new(),
                };
                // #514-follow: who claimed this holder, if anyone did (a holder the
                // owner added directly, never through the self-service claim link,
                // has no `channel_member_subjects` row and stays unclaimed -- shown
                // as such rather than silently omitted, so an owner can tell the
                // two cases apart instead of reading "no identity shown" as a bug).
                let claimed_by = match member_subjects.get(holder) {
                    Some(subject) => format!(r#" <span class="help">claimed by: {}</span>"#, escape(subject)),
                    None => r#" <span class="help">unclaimed (added directly)</span>"#.to_string(),
                };
                format!(
                    r#"<div class="row"><span class="v"><code>{holder_hex}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{holder_hex}')">Copy</button>{noise_note}{claimed_by}</span>
 <span><form class="inline" method="post" action="/portal/channels/{channel_hex}/manage/remove-member/{holder_hex}">
 <button class="danger" type="submit">Remove</button></form></span></div>"#
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let allowlist_rows = if allowlist.is_empty() {
        r#"<p class="help">No allow-listed e-mails.</p>"#.to_string()
    } else {
        allowlist
            .iter()
            .map(|e| {
                let action = crate::portal::segment_url(&format!("/portal/channels/{channel_hex}/manage/remove-allowlist/"), e, "");
                let e = escape(e);
                match action {
                    Some(action) => format!(
                        r#"<div class="row"><span class="v">{e}</span>
 <span><form class="inline" method="post" action="{action}">
 <button class="danger" type="submit">Remove</button></form></span></div>"#
                    ),
                    None => format!(r#"<div class="row"><span class="v">{e}</span></div>"#),
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let search_block = if search_available {
        format!(
            r#"<div id="agent-search">
 <label>Search agents by role or skill<input type="text" id="agent-search-q" placeholder="e.g. text_generation"></label>
 <button type="button" onclick="searchAgents()">Search</button>
 <div id="agent-search-results" class="help"></div>
</div>
<script>
function fillHolder(pk) {{ document.getElementById('f-holder').value = pk; }}
async function searchAgents() {{
  const q = document.getElementById('agent-search-q').value.trim();
  const box = document.getElementById('agent-search-results');
  if (!q) {{ box.textContent = ''; return; }}
  box.textContent = 'searching…';
  const resp = await fetch('/portal/channels/{channel_hex}/manage/search-agents?q=' + encodeURIComponent(q));
  if (!resp.ok) {{ box.textContent = 'search failed'; return; }}
  const rows = await resp.json();
  if (rows.length === 0) {{ box.textContent = 'no matches'; return; }}
  // Built with DOM nodes + textContent: directory entries are third-party input.
  box.replaceChildren(...rows.map(r => {{
    const el = (tag, cls, text) => {{
      const n = document.createElement(tag);
      if (cls) n.className = cls;
      if (text !== undefined) n.textContent = text;
      return n;
    }};
    const copy = el('button', 'copy-btn', 'Copy');
    copy.type = 'button';
    copy.addEventListener('click', () => copyText(copy, r.holder_pubkey));
    const use = el('button', '', 'Use this key');
    use.type = 'button';
    use.addEventListener('click', () => fillHolder(r.holder_pubkey));
    const v = el('span', 'v');
    v.append(r.label + ' ', el('code', '', r.holder_pubkey.slice(0, 16) + '…'), ' ', copy);
    const pick = el('span');
    pick.append(use);
    const row = el('div', 'row');
    row.append(v, pick);
    return row;
  }}));
}}
</script>"#
        )
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Manage channel</h1>
{created_banner}
{error_banner}
<div class="row"><span class="k">Channel id</span><span class="v"><code>{channel_hex}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{channel_hex}')">Copy</button></span></div>
<div class="row"><span class="k">Operator pubkey</span><span class="v"><code>{operator_hex}</code> <button class="copy-btn" type="button" onclick="copyText(this,'{operator_hex}')">Copy</button></span></div>

<h2>Add someone to this channel</h2>
<p class="help">Three ways to admit a member -- pick the tab that matches what you already have
from them.</p>
<div class="tab-row">
 <button type="button" class="tab-btn active" onclick="showPanel(this,'admit-direct')">Add directly</button>
 <button type="button" class="tab-btn" onclick="showPanel(this,'admit-allowlist')">Allow-list by e-mail</button>
 <button type="button" class="tab-btn" onclick="showPanel(this,'admit-grant')">Deposit a grant</button>
</div>

<div class="tab-panel" id="admit-direct" data-tab>
<p class="help">Use this when you already have their exact holder + noise pubkeys and attestation
-- they ran <code>ct-agent channel member-material</code> themselves and sent you the output
(private keys never touch this server). Membership takes effect immediately, no further action
needed from them. Adding yourself as the first member? Set <code>CT_CHANNEL_BRIDGE_HOLDER</code>
to your OWN holder pubkey when you run it, see
<a href="https://docs.bunsenbrenner.org/how-to/serve-your-own-service-solo/" target="_blank"
rel="noopener">Serve your own service, solo</a> for why that's sound.</p>
<h3>Members</h3>
<p class="help">Removing a member also removes the allow-list entry it joined through, and keeps that
person -- also with a new key -- from joining again until you add them (or their e-mail) back.</p>
{member_rows}
<h3>Add a member</h3>
{search_block}
<form method="post" action="/portal/channels/{channel_hex}/manage/add-member">
 <label>Holder pubkey (64 hex)<input type="text" name="holder" id="f-holder" required pattern="[0-9a-fA-F]{{64}}" size="70"></label>
 <label>Noise pubkey (64 hex)<input type="text" name="noise_pubkey" required pattern="[0-9a-fA-F]{{64}}" size="70"></label>
 <label>Noise attestation (128 hex)<input type="text" name="noise_attestation" required pattern="[0-9a-fA-F]{{128}}" size="70"></label>
 <button type="submit">Add member</button>
</form>
</div>

<div class="tab-panel" id="admit-allowlist" style="display:none" data-tab>
<p class="help">Use this when you only know their e-mail. It appears on their own
<a href="/portal/channels">Your channels</a> page with a Claim button -- they generate their own
keys and claim membership themselves, so no key material ever passes through you.</p>
<h3>Allow-listed e-mails</h3>
{allowlist_rows}
<h3>Allow-list an e-mail</h3>
<form method="post" action="/portal/channels/{channel_hex}/manage/allowlist-add">
 <label>E-mail<input type="email" name="email" required></label>
 <button type="submit">Allow-list</button>
</form>
</div>

<div class="tab-panel" id="admit-grant" style="display:none" data-tab>
<p class="help">Use this when you've already run <code>ct-agent channel grant</code> for them
offline, out of band from this portal. Paste the result here so it's waiting for them
automatically on their own claim/onboarding page, instead of sending the grant hex to them
directly yourself.</p>
<h3>Deposit a grant</h3>
<form method="post" action="/portal/channels/{channel_hex}/manage/deposit-grant">
 <label>Holder pubkey (64 hex)<input type="text" name="holder" required pattern="[0-9a-fA-F]{{64}}" size="70"></label>
 <label>Grant (278 hex)<textarea name="grant" required rows="3" style="width:100%"></textarea></label>
 <button type="submit">Deposit grant</button>
</form>
</div>

<h2>Delete this channel</h2>
<p class="help">Permanently deletes the channel, every member, and every allow-listed e-mail. Grants
already handed out (or deposited above) stop working immediately. This cannot be undone.</p>
<form method="post" action="/portal/channels/{channel_hex}/manage/delete" onsubmit="return window.confirm('Permanently delete this channel? This removes every member and allow-list entry and cannot be undone.');">
 <button class="danger" type="submit">Delete channel</button>
</form>

<a class="btn sec" href="/portal/channels">Back to your channels</a>"#
    );
    page("manage channel", &body, email)
}

#[derive(Deserialize)]
struct AddMemberFormReq {
    holder: String,
    noise_pubkey: String,
    noise_attestation: String,
}

async fn manage_add_member(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Form(req): Form<AddMemberFormReq>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let manage_url = format!("/portal/channels/{channel_hex}/manage");
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    let (Some(holder), Some(noise_pubkey), Some(noise_attestation)) = (
        crate::service::hex_decode_32(req.holder.trim()),
        crate::service::hex_decode_32(req.noise_pubkey.trim()),
        crate::service::hex_decode_64(req.noise_attestation.trim()),
    ) else {
        return Redirect::to(&format!("{manage_url}?error=malformed+holder%2Fnoise_pubkey%2Fnoise_attestation")).into_response();
    };
    // #101 SEC101b, same bar as the JSON API (`channel_add_member`) and the claim
    // flow (`do_claim`): the Noise key must be attested by the holder itself.
    if !ct_common::channel::verify_member_noise_attestation(
        &ct_common::channel::ChannelId(channel),
        &holder,
        &noise_pubkey,
        &noise_attestation,
    ) {
        return Redirect::to(&format!("{manage_url}?error=noise_attestation+does+not+verify")).into_response();
    }
    match st
        .channels
        .add_member(&ct_common::channel::ChannelId(channel), &claims.subject, &holder, &noise_pubkey, &noise_attestation)
    {
        Ok(true) => Redirect::to(&manage_url).into_response(),
        Ok(false) => Redirect::to(&format!("{manage_url}?error=not+the+channel+owner")).into_response(),
        Err(e) => internal_error("manage_add_member/add_member", e).into_response(),
    }
}

async fn manage_remove_member(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path((channel_hex, holder_hex)): Path<(String, String)>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let manage_url = format!("/portal/channels/{channel_hex}/manage");
    let (Some(channel), Some(holder)) = (crate::service::hex_decode_32(&channel_hex), crate::service::hex_decode_32(&holder_hex)) else {
        return (StatusCode::BAD_REQUEST, "malformed channel or holder").into_response();
    };
    match st.channels.remove_member(&ct_common::channel::ChannelId(channel), &claims.subject, &holder) {
        Ok(_) => Redirect::to(&manage_url).into_response(),
        Err(e) => internal_error("manage_remove_member/remove_member", e).into_response(),
    }
}

/// #113-ui-delete: the manage page had every member/allowlist-entry `Remove` action but
/// no way to delete the CHANNEL itself -- `DELETE /me/channels/:channel`
/// (`SqliteChannelStore::delete_channel`) already existed and is unit-tested (service.rs
/// `channel_delete_route_is_owner_scoped_and_fully_deregisters`), the only path that ever
/// called it from this portal was the whole-account-deletion cascade. Found live by the
/// operator ("ich kann keinen channel loeschen?").
async fn manage_delete_channel(State(st): State<ClaimState>, headers: HeaderMap, Path(channel_hex): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    match st.channels.delete_channel(&claims.subject, &ct_common::channel::ChannelId(channel)) {
        // `delete_channel` returning `false` means the caller isn't the owner (or the
        // channel doesn't exist) -- same "don't distinguish unknown-channel from
        // not-owner" posture the manage page already takes everywhere else (403, not a
        // silently-ignored redirect that would look like it worked).
        Ok(true) => Redirect::to("/portal/channels").into_response(),
        Ok(false) => (StatusCode::FORBIDDEN, "not the channel owner").into_response(),
        Err(e) => internal_error("manage_delete_channel/delete_channel", e).into_response(),
    }
}

#[derive(Deserialize)]
struct AllowlistFormReq {
    email: String,
}

async fn manage_allowlist_add(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Form(req): Form<AllowlistFormReq>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let manage_url = format!("/portal/channels/{channel_hex}/manage");
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    if !crate::service::plausible_email(req.email.trim()) {
        return Redirect::to(&format!("{manage_url}?error=malformed+email")).into_response();
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match st.channels.allowlist_add_capped(
        &ct_common::channel::ChannelId(channel),
        &claims.subject,
        req.email.trim(),
        now,
        crate::service::owner_cap("CT_CP_MAX_CHANNEL_ALLOWLIST", crate::service::DEFAULT_MAX_CHANNEL_ALLOWLIST),
    ) {
        Ok(crate::storage::AddOutcome::OverLimit) => Redirect::to(&format!("{manage_url}?error=the+allow-list+is+full")).into_response(),
        Ok(_) => Redirect::to(&manage_url).into_response(),
        Err(e) => internal_error("manage_allowlist_add/allowlist_add", e).into_response(),
    }
}

async fn manage_allowlist_remove(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path((channel_hex, email)): Path<(String, String)>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let manage_url = format!("/portal/channels/{channel_hex}/manage");
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    match st.channels.allowlist_remove(&ct_common::channel::ChannelId(channel), &claims.subject, &email) {
        Ok(_) => Redirect::to(&manage_url).into_response(),
        Err(e) => internal_error("manage_allowlist_remove/allowlist_remove", e).into_response(),
    }
}

#[derive(Deserialize)]
struct DepositGrantFormReq {
    holder: String,
    grant: String,
}

async fn manage_deposit_grant(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Form(req): Form<DepositGrantFormReq>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return manage_login_redirect(&channel_hex);
    };
    let manage_url = format!("/portal/channels/{channel_hex}/manage");
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    let Some(holder) = crate::service::hex_decode_32(req.holder.trim()) else {
        return Redirect::to(&format!("{manage_url}?error=malformed+holder")).into_response();
    };
    let grant = req.grant.trim().to_ascii_lowercase();
    if grant.len() != 278 || !grant.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Redirect::to(&format!("{manage_url}?error=grant+must+be+the+278-hex-char+signed+wire+encoding")).into_response();
    }
    let holder_hex = hex(&holder);
    if grant[128..192] != channel_hex.to_ascii_lowercase() || grant[192..256] != holder_hex {
        return Redirect::to(&format!("{manage_url}?error=grant+does+not+match+this+channel%2Fholder")).into_response();
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match st.channels.deposit_grant(&ct_common::channel::ChannelId(channel), &claims.subject, &holder, &grant, now) {
        Ok(crate::storage::GrantDepositOutcome::Deposited) => Redirect::to(&manage_url).into_response(),
        Ok(crate::storage::GrantDepositOutcome::NotOwner) => Redirect::to(&format!("{manage_url}?error=not+the+channel+owner")).into_response(),
        Ok(crate::storage::GrantDepositOutcome::NotAMember) => {
            Redirect::to(&format!("{manage_url}?error=that+holder+is+not+a+member+yet+--+add+it+first")).into_response()
        }
        Err(e) => internal_error("manage_deposit_grant/deposit_grant", e).into_response(),
    }
}

#[derive(Deserialize)]
struct SearchAgentsQuery {
    q: String,
}

#[derive(Serialize)]
struct AgentSearchRow {
    holder_pubkey: String,
    label: String,
}

/// Login redirect back to a channel's manage page. `channel_hex` is the raw path
/// parameter, checked only later by the handler; interpolating anything but hex into a
/// `Location` header could make `Redirect::to` panic on an invalid header value.
fn manage_login_redirect(channel_hex: &str) -> Response {
    if !channel_hex.is_empty() && channel_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Redirect::to(&format!("/portal?next=/portal/channels/{channel_hex}/manage")).into_response()
    } else {
        Redirect::to("/portal").into_response()
    }
}

/// `GET /portal/channels/:channel/manage/search-agents?q=<role or skill token>`: the
/// "click, don't copy" picker on [`manage_channel_page`]'s add-member form. Backed by
/// the SAME public agent directory `GET /registry/agents` already searches (exact-token
/// match against `role_tags`/`skill_ids` -- there is no free-text "name" anywhere in
/// this system for a holder pubkey, confirmed reading every table in `storage.rs`; role/
/// skill tags are the closest real, searchable handle that exists today). Matches on
/// EITHER role or skill (an OR, not the directory's own role-AND-skill search) so a
/// single query box works for both facets without the caller needing to know which one
/// a given agent used. Read-only, no session/owner check needed -- this is exactly the
/// same public data `GET /registry/agents` already exposes to anyone, just re-shaped
/// for a click-to-fill picker instead of a raw JSON scan.
async fn manage_search_agents(State(st): State<ClaimState>, Query(q): Query<SearchAgentsQuery>) -> Response {
    let Some(agents) = &st.agents else {
        return Json(Vec::<AgentSearchRow>::new()).into_response();
    };
    let query = q.q.trim();
    if query.is_empty() {
        return Json(Vec::<AgentSearchRow>::new()).into_response();
    }
    let by_role = agents.search(Some(query), None).unwrap_or_default();
    let by_skill = agents.search(None, Some(query)).unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let rows: Vec<AgentSearchRow> = by_role
        .into_iter()
        .chain(by_skill)
        .filter(|e| seen.insert(e.holder_pubkey.clone()))
        .map(|e| {
            let mut tags = e.role_tags;
            tags.extend(e.skill_ids);
            let label = if tags.is_empty() { "(no role/skill tags)".to_string() } else { tags.join(", ") };
            AgentSearchRow { holder_pubkey: e.holder_pubkey, label }
        })
        .take(20)
        .collect();
    Json(rows).into_response()
}

#[derive(Deserialize)]
struct ClaimReq {
    holder: String,
    noise_pubkey: String,
    noise_attestation: String,
}

#[derive(Serialize)]
struct ClaimResp {
    claimed: bool,
}

/// The outcome of a claim attempt, shared by the JSON API ([`claim_channel`]) and
/// the HTML form ([`claim_channel`]'s `GET` sibling, [`claim_page`]) so the
/// verification + allow-list logic lives in exactly one place.
/// `GET /portal/channels/:channel/grant` (#514): a member re-fetches the signed
/// grant its channel owner deposited (`POST /me/channels/:channel/grants/:holder`)
/// -- any number of times, from any later session of the same account. This is the
/// persistent replacement for demo-side one-shot delivery (the sort#26 class:
/// a redeploy between approval and pickup used to strand the grant forever).
/// Resolution is session-subject -> the holders THIS account claimed on the
/// channel (recorded at claim time) -> their deposited grants; holders whose
/// grant has not been deposited yet are listed with `grant: null` so a caller
/// can render "waiting for your grant" instead of a bare 404.
async fn fetch_deposited_grant(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return (StatusCode::UNAUTHORIZED, "log in to the portal first").into_response();
    };
    let Some(channel) = crate::service::hex_decode_32(&channel_hex) else {
        return (StatusCode::BAD_REQUEST, "malformed channel").into_response();
    };
    let rows = match st
        .channels
        .deposited_grants_for_subject(&ct_common::channel::ChannelId(channel), &claims.subject)
    {
        Ok(rows) => rows,
        Err(e) => return internal_error("fetch_deposited_grant/list", e).into_response(),
    };
    if rows.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            "no claimed identity on this channel for your account -- claim membership first",
        )
            .into_response();
    }
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(holder, grant)| {
            serde_json::json!({
                "holder": holder.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "grant": grant,
            })
        })
        .collect();
    axum::Json(serde_json::json!({ "channel": channel_hex, "identities": items })).into_response()
}

async fn do_claim(st: &ClaimState, headers: &HeaderMap, channel_hex: &str, req: &ClaimReq) -> Result<(), (StatusCode, String)> {
    let claims = crate::portal::session_claims_for(&st.session_key, headers)
        .ok_or((StatusCode::UNAUTHORIZED, "log in to the portal first".to_string()))?;
    let email = claims
        .email
        .ok_or((StatusCode::FORBIDDEN, "your session has no verified email — log in again".to_string()))?;
    let channel = crate::service::hex_decode_32(channel_hex).ok_or((StatusCode::BAD_REQUEST, "malformed channel".to_string()))?;
    let holder = crate::service::hex_decode_32(&req.holder).ok_or((StatusCode::BAD_REQUEST, "malformed holder".to_string()))?;
    let noise_pubkey = crate::service::hex_decode_32(&req.noise_pubkey)
        .ok_or((StatusCode::BAD_REQUEST, "malformed noise_pubkey".to_string()))?;
    let noise_attestation = crate::service::hex_decode_64(&req.noise_attestation)
        .ok_or((StatusCode::BAD_REQUEST, "malformed noise_attestation".to_string()))?;
    // #101 SEC101b, same bar as the owner-driven `channel_add_member`: the Noise key
    // must be attested by the holder itself, so a spoofed/forged key is rejected here
    // too — the allow-list only authorizes *which* email may join, not *what key*.
    if !ct_common::channel::verify_member_noise_attestation(
        &ct_common::channel::ChannelId(channel),
        &holder,
        &noise_pubkey,
        &noise_attestation,
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            "noise_attestation does not verify against the holder key".to_string(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let claimed = st
        .channels
        .claim_via_allowlist(&ct_common::channel::ChannelId(channel), &email, &holder, &noise_pubkey, &noise_attestation, now, Some(&claims.subject))
        .map_err(|e| internal_error("do_claim/claim_via_allowlist", e))?;
    // #577: two refusals, two answers. Reporting the second one as "not allow-listed" would
    // send a member who IS allow-listed off to ask for an invitation they already have.
    match claimed {
        crate::storage::ClaimOutcome::Claimed => Ok(()),
        crate::storage::ClaimOutcome::NotAllowlisted => Err((
            StatusCode::FORBIDDEN,
            "this email is not allow-listed for this channel".to_string(),
        )),
        crate::storage::ClaimOutcome::RemovedByOwner => Err((
            StatusCode::FORBIDDEN,
            "the channel owner removed this member -- ask the owner to add you (or your e-mail) again"
                .to_string(),
        )),
        crate::storage::ClaimOutcome::HolderClaimedByAnother => Err((
            StatusCode::CONFLICT,
            "this holder identity was already claimed by a different account — claim your \
             own holder key, or ask the channel owner to remove the stale membership"
                .to_string(),
        )),
    }
}

/// `POST /portal/channels/:channel/claim` (#248-follow): the self-service
/// counterpart to the owner-driven `POST /me/channels/:channel/members` — a portal
/// user whose **verified** session email is on the channel's allow-list
/// ([`crate::storage::SqliteChannelStore::allowlist_add`]) can add themselves as a
/// member directly, no manual out-of-band exchange with the owner needed. Requires:
/// (1) a valid portal session, (2) that session carrying a *verified* email (an
/// unverified/absent one — see [`crate::portal::ExchangedIdentity::email_verified`]
/// — simply can't use this route, matching the owner-driven flow's own trust bar),
/// (3) the same holder-signed Noise-key attestation `channel_add_member` requires
/// (#101 SEC101b), and (4) that email actually being allow-listed for this channel.
/// JSON-only (a `Content-Type: application/json` API for programmatic callers,
/// e.g. tests / scripted onboarding); [`claim_page`] is the human-facing HTML form.
async fn claim_channel(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Json(req): Json<ClaimReq>,
) -> Result<Json<ClaimResp>, (StatusCode, String)> {
    do_claim(&st, &headers, &channel_hex, &req).await?;
    Ok(Json(ClaimResp { claimed: true }))
}

/// `GET /portal/channels/:channel/claim` (#248-follow): render the self-serve
/// claim form; its submission posts (url-encoded, matching every other portal
/// form) to [`claim_page_submit`] on a distinct path, `.../claim-form`, so the
/// browser form and the JSON API client above never contend over the same
/// method+extractor on the same route.
/// #521: where an unauthenticated visitor to a claim URL is sent, so the login round-trip
/// brings them back to the page they actually wanted instead of the portal root.
///
/// Only a **valid** channel id rides into the target. This value lands in a `Location`
/// header and then in `?next=`, so it must not be able to carry anything else: 32-byte hex
/// is URL-safe by construction, and anything that fails to decode drops to the plain shell
/// rather than being reflected. `sanitized_next` rejects non-portal targets independently on
/// the receiving side — this is the near half of that pair, not a substitute for it.
///
/// Shared by the GET page and the POST submit. The GET is the deep link the issue was filed
/// about; the POST is the same friction reached from the other direction, when a session
/// expires while the participant is filling in the form.
fn claim_login_target(channel_hex: &str) -> String {
    match crate::service::hex_decode_32(channel_hex) {
        Some(_) => format!("/portal?next=/portal/channels/{}/claim", channel_hex.to_ascii_lowercase()),
        None => "/portal".to_string(),
    }
}

async fn claim_page(State(st): State<ClaimState>, headers: HeaderMap, Path(channel_hex): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to(&claim_login_target(&channel_hex)).into_response();
    };
    // #514: a RETURNING member sees its claimed identities and any deposited grant
    // right on this page -- re-fetchable delivery, the point of the deposit flow.
    let mut existing_block = String::new();
    // #523: the holders THIS account already claimed on this channel. The claim
    // script compares the browser's current identity against these -- a fresh
    // browser (new localStorage identity) shown a grant deposited for a DIFFERENT,
    // earlier holder must NOT be allowed to pair its new private key with that
    // grant (it can't authenticate, and fails silently much later at pairing).
    let mut claimed_holders: Vec<String> = Vec::new();
    if let Some(channel) = crate::service::hex_decode_32(&channel_hex) {
        if let Ok(rows) = st
            .channels
            .deposited_grants_for_subject(&ct_common::channel::ChannelId(channel), &claims.subject)
        {
            if !rows.is_empty() {
                let dep = channel_deployment(&st.portal_base, &st.edge_cert_path).await;
                existing_block.push_str("<h2>Your identities on this channel</h2>");
                for (holder, grant) in &rows {
                    let holder_hex: String = holder.iter().map(|b| format!("{b:02x}")).collect();
                    claimed_holders.push(holder_hex.clone());
                    match grant {
                        Some(g) => existing_block.push_str(&channel_onboarding_html(&channel_hex, &holder_hex, &dep, Some(g))),
                        None => existing_block.push_str(&format!(
                            r#"<p class="help">Holder <code>{}…</code>: claimed -- waiting for your channel
 owner to deposit the grant; reload this page once they have (no need to claim again).</p>"#,
                            escape(&holder_hex[..16])
                        )),
                    }
                }
            }
        }
    }
    // #523: hand the claim script the claimed-holder list (public hex only, no
    // secret) so it can detect the fresh-browser mismatch client-side -- the
    // browser is the only place that knows which private holder it currently holds.
    if !claimed_holders.is_empty() {
        let json: Vec<String> = claimed_holders.iter().map(|h| format!("\"{h}\"")).collect();
        existing_block.push_str(&format!(
            r#"<script id="claimed-holders" type="application/json">[{}]</script>"#,
            json.join(",")
        ));
    }
    Html(claim_html(&channel_hex, None, claims.email.as_deref(), None, None, None, &existing_block)).into_response()
}

async fn claim_page_submit(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Form(req): Form<ClaimReq>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        // #521: the GET path already carried the deep link through login; a session that
        // expires mid-form used to drop the participant on the portal root, which is the
        // same friction reached from the other side.
        return Redirect::to(&claim_login_target(&channel_hex)).into_response();
    };
    match do_claim(&st, &headers, &channel_hex, &req).await {
        // Live onboarding material only ever computed on the SUCCESS path -- an
        // extra disk read for every failed/retried attempt would be wasted work,
        // and `req.holder` is only proven-valid hex once `do_claim` has actually
        // accepted it (malformed input already errored out above).
        Ok(()) => {
            let deployment = channel_deployment(&st.portal_base, &st.edge_cert_path).await;
            // #514: a re-claim of an already-granted holder ships the deposited grant
            // immediately (a fresh first claim almost never has one yet -- the page
            // then shows the reload-to-pick-it-up hint instead).
            let deposited = crate::service::hex_decode_32(&channel_hex)
                .and_then(|ch| {
                    st.channels
                        .deposited_grants_for_subject(&ct_common::channel::ChannelId(ch), &claims.subject)
                        .ok()
                })
                .and_then(|rows| {
                    rows.into_iter()
                        .find(|(h, _)| h.iter().map(|b| format!("{b:02x}")).collect::<String>() == req.holder.to_ascii_lowercase())
                        .and_then(|(_, g)| g)
                });
            Html(claim_html(
                &channel_hex,
                Some(Ok(())),
                claims.email.as_deref(),
                Some(&req.holder),
                Some(&deployment),
                deposited.as_deref(),
                "",
            ))
            .into_response()
        }
        Err((_, msg)) => Html(claim_html(&channel_hex, Some(Err(msg)), claims.email.as_deref(), None, None, None, "")).into_response(),
    }
}

/// #514 claim-invite (decision of 2026-09-06 on the issue, sort#20's open question):
/// the shape of a token as [`crate::storage::SqliteChannelStore::mint_claim_invite`]
/// issues it -- 32 random bytes, base64url, no padding. Anything else never reaches
/// the store, a `Location` header or the page: it is answered as "unknown".
fn claim_invite_token_is_well_formed(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Where an unauthenticated visitor to an invite URL is sent (the #521 pattern
/// [`claim_login_target`] set for the per-channel claim page): the login round-trip
/// brings them back to this exact invite, `?next=` percent-encoded because the
/// target itself carries a query string. Only a well-formed token rides along.
fn claim_invite_login_target(token: Option<&str>) -> String {
    match token {
        Some(t) if claim_invite_token_is_well_formed(t) => {
            format!("/portal?next={}", crate::portal::urlencode(&format!("/portal/claim?invite={t}")))
        }
        _ => "/portal".to_string(),
    }
}

#[derive(Deserialize, Default)]
struct ClaimInviteQuery {
    invite: Option<String>,
}

#[derive(Deserialize)]
struct ClaimInviteConfirmForm {
    invite: String,
}

use ct_common::time::now_secs as unix_now;

/// A refusal page for the invite flow -- `410` for a used/expired invitation, `404`
/// for one that never existed, or whatever the claim itself answered. Never a claim.
fn claim_invite_problem(status: StatusCode, detail: &str, email: Option<&str>) -> Response {
    let body = format!(
        r#"<h1>Join a channel</h1>
<div class="warn">{}</div>
<p class="help">Nothing was claimed. If you were sent this link by a demo's waiting room, ask for a fresh
one -- each invitation works exactly once and only for a few minutes.</p>
<a class="btn sec" href="/portal/channels">Your channels</a>"#,
        escape(detail)
    );
    (status, Html(page("join channel", &body, email))).into_response()
}

/// Resolve a submitted token to a live invitation, or the page that says why not.
fn resolve_claim_invite(
    st: &ClaimState,
    token: &str,
    now: u64,
    email: Option<&str>,
) -> Result<crate::storage::ClaimInvite, Response> {
    use crate::storage::ClaimInviteLookup;
    if !claim_invite_token_is_well_formed(token) {
        return Err(claim_invite_problem(StatusCode::NOT_FOUND, "Unknown invitation.", email));
    }
    match st.channels.claim_invite(token, now) {
        Ok(ClaimInviteLookup::Valid(invite)) => Ok(invite),
        Ok(ClaimInviteLookup::Consumed) => Err(claim_invite_problem(
            StatusCode::GONE,
            "This invitation has already been used.",
            email,
        )),
        Ok(ClaimInviteLookup::Expired) => Err(claim_invite_problem(
            StatusCode::GONE,
            "This invitation has expired.",
            email,
        )),
        Ok(ClaimInviteLookup::Unknown) => Err(claim_invite_problem(StatusCode::NOT_FOUND, "Unknown invitation.", email)),
        Err(e) => Err(internal_error("claim_invite/lookup", e).into_response()),
    }
}

/// `GET /portal/claim?invite=<token>` (#514 claim-invite): session-gated like every
/// `/portal` route -- logged out, the visitor is sent through login and back to
/// this URL. Logged in, it shows what the invitation is for (channel, label, the
/// holder it is bound to, when it expires) and a single confirm button. Nothing is
/// claimed on `GET`; a used/expired/unknown token renders a refusal page instead.
async fn claim_invite_page(State(st): State<ClaimState>, headers: HeaderMap, Query(q): Query<ClaimInviteQuery>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to(&claim_invite_login_target(q.invite.as_deref())).into_response();
    };
    let email = claims.email.as_deref();
    let token = q.invite.as_deref().unwrap_or("");
    let now = unix_now();
    let invite = match resolve_claim_invite(&st, token, now, email) {
        Ok(i) => i,
        Err(resp) => return resp,
    };
    // The claim this confirms needs a verified e-mail (same bar as the per-channel
    // claim page) -- say so here, while the invitation is still unused, rather than
    // burning it on a confirm that can only fail.
    let Some(email) = email else {
        return claim_invite_problem(
            StatusCode::FORBIDDEN,
            "Your session has no verified e-mail -- log in again with an identity provider that verifies e-mail, then re-open this link.",
            None,
        );
    };
    Html(claim_invite_html(&invite, token, now, email)).into_response()
}

fn claim_invite_html(invite: &crate::storage::ClaimInvite, token: &str, now: u64, email: &str) -> String {
    let channel_hex = hex(&invite.channel.0);
    let holder_hex = hex(&invite.holder);
    let minutes_left = invite.expires_at.saturating_sub(now).div_ceil(60);
    let label = match invite.label.as_deref() {
        Some(l) => format!("<b>{}</b>", escape(l)),
        None => r#"<span class="help">(none)</span>"#.to_string(),
    };
    let body = format!(
        r#"<h1>Join a channel</h1>
<p class="k">A channel owner invited the identity below to join. Confirming adds it as a member under
<b>your</b> account (<code>{email}</code>) -- the invitation is then used up.</p>
<div class="row"><span class="v">Channel</span><span><code>{short_channel}…</code></span></div>
<div class="row"><span class="v">Label</span><span>{label}</span></div>
<div class="row"><span class="v">Holder</span><span><code>{short_holder}…</code></span></div>
<div class="row"><span class="v">Expires</span><span>in about {minutes_left} min</span></div>
<form method="post" action="/portal/claim/confirm" id="claim-invite-form">
 <input type="hidden" name="invite" value="{token}">
 <button type="submit" id="claim-invite-submit">Join channel</button>
</form>
<details>
 <summary>How does this work?</summary>
 <p class="help">The holder and Noise keys named here were generated where you started (for a demo, its
 join page) and only their PUBLIC halves travel with this invitation -- nothing on this page needs, or
 ever sees, your private keys. Confirming records the membership under your own sign-in, so you can
 re-fetch your grant, and the owner can revoke it, from your <a href="/portal/channels">channels</a>.</p>
</details>
<a class="btn sec" href="/portal/channels">Cancel</a>"#,
        email = escape(email),
        short_channel = &channel_hex[..16],
        short_holder = &holder_hex[..16],
        token = escape(token),
    );
    page("join channel", &body, Some(email))
}

/// `POST /portal/claim/confirm` (form: `invite`) (#514 claim-invite): burn the
/// invitation exactly once, then run EXACTLY the self-service claim
/// `POST /portal/channels/:channel/claim` runs -- [`do_claim`], unchanged -- under
/// the CURRENT session's subject, for the channel/holder/keys the invitation is
/// bound to. The invitation is the owner's authorization: it allow-lists the
/// confirming session's verified e-mail under the minting owner (the same write the
/// owner's `POST /me/channels/:channel/allowlist` performs, so the membership shows
/// up on the owner console and on the invitee's channels page like any other), and
/// the ordinary allow-list-gated claim then lands with no second gate to configure.
/// Consumption is the guarded single-row `UPDATE` in
/// [`crate::storage::SqliteChannelStore::consume_claim_invite`], so two racing
/// confirms of one link yield one claim and one `410`. On success: redirect to the
/// channels page with a notice. Used/expired → `410`, unknown → `404`, never a claim.
async fn claim_invite_confirm(
    State(st): State<ClaimState>,
    headers: HeaderMap,
    Form(form): Form<ClaimInviteConfirmForm>,
) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        // A session that expired between the page and the click: back through login,
        // returning to the invite PAGE (the token is still unused at this point).
        return Redirect::to(&claim_invite_login_target(Some(form.invite.as_str()))).into_response();
    };
    let now = unix_now();
    let invite = match resolve_claim_invite(&st, &form.invite, now, claims.email.as_deref()) {
        Ok(i) => i,
        Err(resp) => return resp,
    };
    // Checked BEFORE consuming (see `claim_invite_page`): `do_claim` would refuse
    // this anyway, but only after the single-use token had been spent.
    let Some(email) = claims.email.as_deref() else {
        return claim_invite_problem(
            StatusCode::FORBIDDEN,
            "Your session has no verified e-mail -- log in again with an identity provider that verifies e-mail, then re-open this link.",
            None,
        );
    };
    // Removed means removed -- unless the owner minted this invitation AFTER the removal (their
    // own, deliberate decision). Checked before the single-use token is spent.
    match st.channels.removal_blocks_claim(&invite.channel, &invite.holder, Some(&claims.subject), Some(email), Some(invite.created_at)) {
        Ok(false) => {}
        Ok(true) => {
            return claim_invite_problem(
                StatusCode::FORBIDDEN,
                "The channel owner removed this member. Ask the owner to add you again; this invitation does not bring you back.",
                Some(email),
            );
        }
        Err(e) => return internal_error("claim_invite_confirm/removal_blocks", e).into_response(),
    }
    match st.channels.consume_claim_invite(&form.invite, now) {
        Ok(true) => {}
        Ok(false) => {
            return claim_invite_problem(StatusCode::GONE, "This invitation has already been used.", Some(email));
        }
        Err(e) => return internal_error("claim_invite_confirm/consume", e).into_response(),
    }
    if let Err(e) = st.channels.clear_removals_for_invite(&invite.channel, &invite.holder, Some(&claims.subject), Some(email)) {
        return internal_error("claim_invite_confirm/clear_removals", e).into_response();
    }
    match st.channels.allowlist_add(&invite.channel, &invite.minted_by, email, now) {
        Ok(true) => {}
        // The minting owner no longer owns this channel (deleted, or re-registered by
        // someone else since): the invitation can't authorize anything any more.
        Ok(false) => {
            return claim_invite_problem(
                StatusCode::NOT_FOUND,
                "The channel this invitation was for no longer exists under the owner who issued it.",
                Some(email),
            );
        }
        Err(e) => return internal_error("claim_invite_confirm/allowlist_add", e).into_response(),
    }
    let channel_hex = hex(&invite.channel.0);
    let req = ClaimReq {
        holder: hex(&invite.holder),
        noise_pubkey: hex(&invite.noise_pubkey),
        noise_attestation: hex(&invite.noise_attestation),
    };
    match do_claim(&st, &headers, &channel_hex, &req).await {
        Ok(()) => Redirect::to(&format!("/portal/channels?claimed={channel_hex}")).into_response(),
        Err((status, msg)) => claim_invite_problem(status, &format!("Could not claim: {msg}"), Some(email)),
    }
}

/// A deployment's Agent-Fabric channel connection info -- the SAME broker/relay/
/// front-door values for every member of a given channel (never secret, unlike a
/// member's own keys or an owner-issued grant). Computed fresh per request from
/// [`crate::service::NetworkInfoResp::from_env`] + the portal's own base URL/edge
/// CA cert file -- the exact same sources [`install_page`]'s `edge_host_port`/
/// `CT_AGENT_EDGE_CERT_URL` already use for the Mesh-Plane tunnel path, so this
/// can never drift from the real deployment either.
struct ChannelDeployment {
    broker: String,
    relay: String,
    front_door: Option<FrontDoor>,
}

/// The `:443` TLS-TCP fallback (#106, `ct-edge-channel` ALPN) for a network that
/// blocks the direct broker/relay ports (`4435`/`4436`) -- the exact fix the live
/// support case behind this feature needed. `cert_hex` is the edge CA root DER,
/// hex-encoded: the SAME bytes `GET /pki/ca` publishes, not a value that goes
/// stale on the edge's next Let's-Encrypt leaf rotation (the front-door acceptor's
/// leaf and the shared edge leaf are issued by the same `Ca`, so a client that
/// trusts the CA root trusts either -- see `pki::build_channel_front_door_acceptor`'s
/// doc comment on the edge side). Present only once the edge has actually
/// published that root (checked live, not assumed) -- absent on a deployment that
/// hasn't started an edge yet, matching [`install_page`]'s own "absent -> omitted"
/// convention (e.g. its `hostname_line`).
struct FrontDoor {
    addr: String,
    cert_hex: String,
}

/// Read live, once per request: cheap (a small file, an infrequent page render --
/// nothing like the broker/relay's own per-connection admission path, which is why
/// `GET /pki/ca` bothers caching), and freshness matters more than the save here.
async fn channel_deployment(portal_base: &str, edge_cert_path: &str) -> ChannelDeployment {
    let info = crate::service::NetworkInfoResp::from_env();
    let host = portal_host(portal_base);
    let front_door = match tokio::fs::read(edge_cert_path).await {
        Ok(der) if !der.is_empty() => Some(FrontDoor {
            addr: format!("{host}:{}", info.channel_relay_gate_port),
            cert_hex: hex(&der),
        }),
        _ => None,
    };
    ChannelDeployment {
        broker: format!("{host}:{}", info.channel_broker_port),
        relay: format!("{host}:{}", info.channel_relay_port),
        front_door,
    }
}

/// Post-claim onboarding (live support case: a Windows client's network blocked
/// the channel broker/relay ports outright, ports 4435/4436, requiring the
/// operator to hand-assemble the `:443` fallback env by hand -- this closes that
/// gap the same way [`install_page`] already closes it for tunnels). Renders the
/// `.env` + the same bash/PowerShell "Run it" tab toggle [`install_page`] uses
/// (identical CSS classes / `showTab`/`copyCode` JS, both from [`page`]).
///
/// SECURITY BOUNDARY -- read before touching this function: `CT_CHANNEL_HOLDER_KEY`
/// / `CT_CHANNEL_NOISE_KEY` are the member's own PRIVATE keys. This server has
/// NEVER seen either (the claim form only ever submitted the public holder key +
/// a signature, #101 SEC101b) and must not try to -- they stay clearly-labeled
/// placeholders the member fills in from their own local
/// `ct-agent channel member-material` run. `CT_CHANNEL_GRANT` is the same kind of
/// boundary for a DIFFERENT key: it is signed by the channel OPERATOR's PRIVATE
/// key, which this control plane has also never held (only the operator's PUBLIC
/// key -- `SqliteChannelStore::register_channel`'s doc: "Never stores a channel
/// signing key"). By the grant design's own invariant #6
/// (`OperatorIdentity::compile_overlay_grants`'s doc: "the operator mints every
/// grant locally with its own key -- no central round-trip"), no server -- this
/// one included -- can ever synthesize a `CT_CHANNEL_GRANT`. What this function
/// DOES add over the bare allow-list claim that existed before it: the exact
/// command the channel's owner needs to run (`ct-agent channel grant`),
/// pre-filled with the now-known channel id and this member's just-submitted
/// holder key, so the owner only has to paste one value back instead of
/// hand-assembling a whole onboarding bundle from scratch.
fn channel_onboarding_html(
    channel_hex: &str,
    holder_hex: &str,
    dep: &ChannelDeployment,
    deposited_grant: Option<&str>,
) -> String {
    let channel_hex = escape(channel_hex);
    let holder_hex = escape(holder_hex);
    let (front_door_env, front_door_note) = match &dep.front_door {
        Some(fd) => (
            format!("\nCT_CHANNEL_FRONT_DOOR={}\nCT_CHANNEL_FRONT_DOOR_CERT={}", fd.addr, fd.cert_hex),
            r#"<p class="help">Includes the <code>:443</code> fallback (#106) for networks that block the
 direct broker/relay ports (<code>4435</code>/<code>4436</code>) outright -- <code>ct-agent</code> tries
 the direct ports first, then this. The cert is this deployment's real, live edge CA root (the same one
 <code>GET /pki/ca</code> publishes), not a value that goes stale when the edge's certificate rotates.</p>"#,
        ),
        None => (
            String::new(),
            r#"<p class="help">This deployment hasn't published its edge CA root yet, so the <code>:443</code>
 fallback for a restrictive network isn't available here -- only the direct broker/relay ports below.</p>"#,
        ),
    };
    // #514: when the channel owner has already DEPOSITED this member's signed grant
    // (POST /me/channels/:channel/grants/:holder), the env block ships it filled in --
    // re-fetchable from this page any time, which is the whole point of the deposit
    // flow (the sort#26 class: one-shot delivery stranding a grant forever). Without
    // a deposit the placeholder stays, plus the "reload later" hint below.
    let grant_line = match deposited_grant {
        Some(g) => format!(
            "CT_CHANNEL_GRANT={}   # deposited by your channel owner -- re-fetch it from this page anytime",
            escape(g)
        ),
        None => "CT_CHANNEL_GRANT=PASTE_YOUR_CT_CHANNEL_GRANT_HERE   # your channel owner signs this, see \"Get your grant\" below -- this server never holds the operator key and cannot issue it".to_string(),
    };
    // #517-follow / tester finding (15.08.): once the owner has DEPOSITED the grant,
    // the participant's role is no longer a "ask your owner" placeholder -- the grant
    // wire-encoding carries the direction byte (hex chars 256..258 of the 278-hex
    // grant: sig64‖channel32‖holder32‖DIR‖…). Prefill CT_CHANNEL_ROLE from it so the
    // arena's always-`accept` participant needs no out-of-band question. `Both` (3)
    // legitimately serves either side, so it keeps the choose-your-side placeholder.
    let role_line = deposited_grant
        .and_then(|g| g.get(256..258))
        .and_then(|dir| match dir {
            "01" => Some("CT_CHANNEL_ROLE=initiate   # from your deposited grant"),
            "02" => Some("CT_CHANNEL_ROLE=accept   # from your deposited grant"),
            _ => None, // Both (03) or unparseable: keep the explicit choice
        })
        .unwrap_or("CT_CHANNEL_ROLE=PASTE_INITIATE_OR_ACCEPT   # ask your channel owner which side you are");
    let env_block = format!(
        "CT_CHANNEL_BROKER={broker}\n\
         CT_CHANNEL_RELAY={relay}{front_door_env}\n\
         {role_line}\n\
         {grant_line}\n\
         CT_CHANNEL_HOLDER_KEY=PASTE_YOUR_PRIVATE_HOLDER_KEY_HERE   # from 'ct-agent channel member-material' -- never share this, never sent to or stored by this server\n\
         CT_CHANNEL_NOISE_KEY=PASTE_YOUR_PRIVATE_NOISE_KEY_HERE   # from 'ct-agent channel member-material' -- never share this, never sent to or stored by this server\n\
         CT_CHANNEL_RELAY_ONLY=1   # safe default behind a restrictive network; unset and set CT_CHANNEL_LISTEN=host:port instead if you can accept inbound connections",
        broker = dep.broker,
        relay = dep.relay,
    );
    let grant_cmd = format!(
        "CT_CHANNEL_OPERATOR_KEY=THEIR_OPERATOR_PRIVATE_KEY \\\n\
         CT_GRANT_CHANNEL={channel_hex} \\\n\
         CT_GRANT_MEMBER_HOLDER={holder_hex} \\\n\
         CT_GRANT_DIRECTION=PASTE_INITIATE_OR_ACCEPT \\\n\
         CT_GRANT_EXPIRES=UNIX_TIMESTAMP   # e.g. output of: date -d +90days +%s\n\
         ct-agent channel grant",
    );
    let run_cmd = "set -a; source .env; set +a\nct-agent channel";
    // #514: with a deposited grant the owner-side minting walkthrough is noise --
    // replace it with the re-fetch note; without one, keep the walkthrough and add
    // the deposit hint so the member knows a reload (not a re-claim) picks it up.
    let grant_section = match deposited_grant {
        Some(_) => r#"<p class="help"><code>CT_CHANNEL_GRANT</code> above was deposited by your channel
 owner and is filled in for real -- come back to this page (or <code>GET
 /portal/channels/&lt;channel&gt;/grant</code>) anytime to re-fetch it, e.g. after a grant rotation.
 The private keys were never here and stay yours alone.</p>"#
            .to_string(),
        None => format!(
            r#"<details open>
 <summary>Get your grant</summary>
 <p class="help"><code>CT_CHANNEL_GRANT</code> is signed by your channel owner's own OPERATOR private
 key, which this server has never held either (only the operator's PUBLIC key) -- the same
 never-store-a-private-key boundary as your own holder/Noise keys above. Send your channel owner your
 holder public key (<code>{holder_hex}</code>, already captured from your claim above) and ask them to
 run this locally, then paste back what it prints as your <code>CT_CHANNEL_GRANT</code>:</p>
 <div class="code-block">
  <div class="code-block-head"><span>owner runs this</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{grant_cmd}</code></pre>
 </div>
 <p class="help">Owners with an automated bridge instead DEPOSIT the grant here (<code>POST
 /me/channels/&lt;channel&gt;/grants/&lt;holder&gt;</code>) -- once that happened, simply RELOAD this
 page: the block above then ships your grant filled in. No need to claim again.</p>
</details>"#
        ),
    };
    let run_cmd_ps = "Get-Content .env | ForEach-Object {\n  if ($_ -match '^\\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {\n    $value = $matches[2] -replace '\\s+#.*$', ''\n    [System.Environment]::SetEnvironmentVariable($matches[1], $value.Trim(), 'Process')\n  }\n}\n.\\ct-agent.exe channel";
    format!(
        r#"<h2>Connect as this member</h2>
<p class="help">This deployment's broker/relay/front-door addresses are the same for every member (not
secret) and are filled in for real below. Save this now -- reopening this page later won't show it again.</p>
<div class="warn">Never share <code>CT_CHANNEL_HOLDER_KEY</code> or <code>CT_CHANNEL_NOISE_KEY</code> --
this server generated neither and cannot generate them; they came from your own local
<code>ct-agent channel member-material</code> run and were never sent here.</div>
<div class="code-block">
 <div class="code-block-head"><span>.env</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
 <pre><code>{env_block}</code></pre>
</div>
{front_door_note}
{grant_section}
<details>
 <summary>Run it</summary>
 <div class="tab-row">
  <button type="button" class="tab-btn active" onclick="showTab(this,'channel-run-bash')">bash</button>
  <button type="button" class="tab-btn" onclick="showTab(this,'channel-run-powershell')">PowerShell</button>
 </div>
 <div class="code-block" id="channel-run-bash" data-tab="bash">
  <div class="code-block-head"><span>bash</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{run_cmd}</code></pre>
 </div>
 <div class="code-block" id="channel-run-powershell" data-tab="powershell" style="display:none">
  <div class="code-block-head"><span>PowerShell</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
  <pre><code>{run_cmd_ps}</code></pre>
 </div>
 <p class="help">Fill in every placeholder above first. Get <code>ct-agent</code> the same way as a tunnel
 install (see your Install page's Docker build step) if you don't already have the binary.</p>
</details>"#
    )
}

/// The client-side identity-generation + attestation-signing script for [`claim_html`] --
/// brings the SAME in-browser WASM pattern `join.js` (CADS-DEMO-sort) and
/// `CADS-webconference-demo`'s own `join.js` already use, adapted to this page's plain
/// `<form method=post>`-reload style (every other portal form in this file works this way;
/// unlike those two demos' own fetch()+JSON SPA flow, there is no reason to introduce one
/// here) -- so a member no longer needs to run `ct-agent channel member-material` locally
/// just to get a holder/Noise keypair and a signature to paste in.
///
/// `__CHANNEL_HEX__` is substituted (not run through `format!`, to keep this template's own
/// `{`/`}` literal -- see [`claim_html`]) with the already hex-validated channel id; the
/// preimage this builds MUST stay byte-identical to
/// [`ct_common::channel::member_noise_attest_bytes`] (`crates/common/src/channel.rs`) /
/// [`ct_common::preimage::Preimage`] (`crates/common/src/preimage.rs`) -- see
/// `member_noise_attest_bytes_js_reimplementation_matches_the_server_side_byte_layout` in this
/// module's tests for the check that they actually agree.
const CLAIM_SCRIPT_TEMPLATE: &str = r#"<script type="module">
import init, * as wasm from "/portal/static/ct_agent_wasm.js";

const STORAGE_KEY = "ct-portal-channel-identity";
const CHANNEL_HEX = "__CHANNEL_HEX__";
const identityBox = document.getElementById("identity-box");
const noteEl = document.getElementById("claim-note");
const submitBtn = document.getElementById("claim-submit");
const fHolder = document.getElementById("f-holder");
const fNoisePub = document.getElementById("f-noise-pubkey");
const fAttest = document.getElementById("f-noise-attestation");

let wasmInitPromise = null;
function ensureWasmInit() {
  return wasmInitPromise || (wasmInitPromise = init({ module_or_path: "/portal/static/ct_agent_wasm_bg.wasm" }));
}

function loadOrCreateIdentity() {
  const existing = localStorage.getItem(STORAGE_KEY);
  if (existing) return JSON.parse(existing);
  const holder = wasm.generate_holder_identity();
  const noise = wasm.generate_noise_identity();
  const identity = {
    holderPub: holder.public_hex,
    holderPriv: holder.private_hex,
    noisePub: noise.public_hex,
    noisePriv: noise.private_hex,
    createdAt: Date.now(),
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(identity));
  return identity;
}

// member_noise_attest_bytes (crates/common/src/{channel.rs,preimage.rs}) -- domain-separated,
// length-prefixed: u32-LE(domain.len()) || domain || channel(32) || holder(32) ||
// noise_pubkey(32). Kept independent here (client-side JS has no access to the Rust crate)
// but must stay byte-identical -- see this file's own Rust test for the vector this was
// checked against.
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("hexToBytes: not a valid even-length hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
function concatBytes(...arrs) {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}
function memberNoiseAttestBytes(channelHex, holderHex, noisePubHex) {
  const domain = new TextEncoder().encode("ct-a2a-noise-attest-v1");
  const lenPrefix = new Uint8Array(4);
  new DataView(lenPrefix.buffer).setUint32(0, domain.length, true);
  return concatBytes(lenPrefix, domain, hexToBytes(channelHex), hexToBytes(holderHex), hexToBytes(noisePubHex));
}

function renderIdentity(identity) {
  identityBox.innerHTML =
    '<p class="k">Holder public key <span class="v"><code>' + identity.holderPub + "</code></span></p>" +
    '<div class="warn">Save your PRIVATE keys below now -- they never leave this browser and are never ' +
    "submitted anywhere; this page only ever sends your PUBLIC keys + a signature. You'll need them for " +
    "your own <code>ct-agent channel --serve</code> process once you're a member.</div>" +
    '<div class="code-block"><div class="code-block-head"><span>your private keys -- save now</span>' +
    '<button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>' +
    "<pre><code>CT_CHANNEL_HOLDER_KEY=" + identity.holderPriv + "\n" +
    "CT_CHANNEL_NOISE_KEY=" + identity.noisePriv + "\n" +
    "CT_CHANNEL_NOISE_PUBKEY=" + identity.noisePub + "</code></pre></div>" +
    '<button type="button" id="regen-identity" class="btn sec">Generate a different identity</button>';
  document.getElementById("regen-identity").addEventListener("click", () => {
    if (!confirm("This replaces the identity stored in this browser. Only do this before you've claimed with the old one.")) return;
    localStorage.removeItem(STORAGE_KEY);
    boot();
  });
}

function showNote(text, kind) {
  if (!noteEl) return;
  noteEl.textContent = text;
  noteEl.dataset.kind = kind || "";
}

// #523: a grant deposited for an EARLIER identity is useless with this browser's
// current private key, and pairing it fails silently much later. If the page shows
// deposited grants (claimed-holders) and NONE is this browser's holder, warn loudly:
// the private key that matches those grants lives only in another browser.
function checkIdentityMismatch(holderPub) {
  const el = document.getElementById("claimed-holders");
  const warn = document.getElementById("identity-mismatch");
  if (!el || !warn) return;
  let claimed = [];
  try { claimed = JSON.parse(el.textContent || "[]"); } catch (_) { return; }
  if (claimed.length === 0 || claimed.includes(holderPub)) { warn.style.display = "none"; return; }
  warn.innerHTML =
    "<strong>This browser holds a DIFFERENT identity than the grant(s) shown below.</strong> " +
    "This browser's holder is <code>" + holderPub.slice(0, 16) + "…</code>; the grant(s) above were " +
    "issued for another identity you claimed in a different browser. The matching private key lives ONLY " +
    "in that original browser and never left it — so those <code>.env</code> blocks will NOT " +
    "authenticate with this browser's key. Either open this page in the browser you first claimed from, " +
    "or claim again here and ask the channel owner to deposit a new grant for <code>" +
    holderPub.slice(0, 16) + "…</code>.";
  warn.style.display = "block";
}

async function boot() {
  submitBtn.disabled = true;
  identityBox.innerHTML = '<p class="help">generating your channel identity…</p>';
  showNote("", "");
  try {
    await ensureWasmInit();
    const identity = loadOrCreateIdentity();
    renderIdentity(identity);
    checkIdentityMismatch(identity.holderPub);
    const preimage = memberNoiseAttestBytes(CHANNEL_HEX, identity.holderPub, identity.noisePub);
    const signature = wasm.holderSign(identity.holderPriv, preimage);
    fHolder.value = identity.holderPub;
    fNoisePub.value = identity.noisePub;
    fAttest.value = bytesToHex(signature);
    submitBtn.disabled = false;
  } catch (e) {
    showNote("Could not generate your channel identity: " + e.message, "error");
  }
}

boot();
</script>"#;

/// The self-serve claim form (#248-follow, in-browser-WASM follow-up): a portal user's holder
/// + Noise keypair is generated ENTIRELY in this browser (via [`CLAIM_SCRIPT_TEMPLATE`],
/// loading the same `ct-agent-wasm` bundle [`serve_ct_agent_wasm_js`]/[`serve_ct_agent_wasm_bg`]
/// serve) and the claim runs from that -- no `ct-agent channel member-material` CLI step, no
/// manual out-of-band exchange with the channel owner. `claimed_holder_hex`/`deployment` are
/// `Some` only right after a successful claim (see [`channel_onboarding_html`]) -- `None`
/// otherwise (a fresh `GET`, or a failed attempt), in which case no onboarding block is shown.
///
/// `channel_hex` is validated (`ascii-hexdigit, len 64`, the same bar
/// [`crate::service::hex_decode_32`] enforces) BEFORE it is spliced into
/// [`CLAIM_SCRIPT_TEMPLATE`]'s `<script>` body -- unlike every other use of `channel_hex` in
/// this file (which only ever lands in an HTML-escaped attribute/text context via [`escape`]),
/// a value embedded straight into a `<script>` block is not made safe by HTML-escaping alone
/// (`&lt;` isn't valid hex either, so HTML-escaping the value would just break the script
/// without closing the injection). A malformed channel id (only reachable via a hand-crafted
/// URL; every real link into this page always carries a real channel hex) gets a plain error
/// card instead of the form, with no script emitted at all.
fn claim_html(
    channel_hex: &str,
    result: Option<Result<(), String>>,
    email: Option<&str>,
    claimed_holder_hex: Option<&str>,
    deployment: Option<&ChannelDeployment>,
    deposited_grant: Option<&str>,
    existing_block: &str,
) -> String {
    let banner = match &result {
        Some(Ok(())) => r#"<div class="warn" style="border-color:#238636;background:#0d2818;color:#3fb950">Claimed -- you're now a member of this channel.</div>"#.to_string(),
        Some(Err(msg)) => format!(r#"<div class="warn">Could not claim: {}</div>"#, escape(msg)),
        None => String::new(),
    };

    if crate::service::hex_decode_32(channel_hex).is_none() {
        let body = format!(
            r#"<h1>Join a channel</h1>
{banner}
<div class="warn">Malformed channel id.</div>
<a class="btn sec" href="/portal">Back to account</a>"#
        );
        return page("join channel", &body, email);
    }

    let onboarding = match (claimed_holder_hex, deployment) {
        (Some(holder_hex), Some(dep)) => channel_onboarding_html(channel_hex, holder_hex, dep, deposited_grant),
        _ => String::new(),
    };
    let script = CLAIM_SCRIPT_TEMPLATE.replace("__CHANNEL_HEX__", channel_hex);
    let body = format!(
        r#"<h1>Join a channel</h1>
<p class="k">Your signed-in e-mail must already be on this channel's allow-list (ask its owner to add
you with <code>ct-agent channel allowlist add &lt;your-email&gt;</code> if it isn't yet).</p>
{banner}
{existing_block}
<div id="identity-mismatch" class="warn" style="display:none"></div>
{onboarding}
<label>Channel<input type="text" value="{channel}" disabled></label>
<div id="identity-box" class="help">generating your channel identity…</div>
<form method="post" action="/portal/channels/{channel}/claim-form" id="claim-form">
 <input type="hidden" name="holder" id="f-holder">
 <input type="hidden" name="noise_pubkey" id="f-noise-pubkey">
 <input type="hidden" name="noise_attestation" id="f-noise-attestation">
 <button type="submit" id="claim-submit" disabled>Claim membership</button>
</form>
<span id="claim-note" class="help"></span>
<details>
 <summary>How does this work?</summary>
 <p class="help">Your holder and Noise keypairs are generated entirely IN THIS BROWSER (a real
 compiled copy of <code>ct-agent</code>'s own cryptography, run as WebAssembly) -- the private
 keys never leave this page and are never submitted anywhere; only your public keys and a
 signature over them are sent when you click "Claim membership". No local CLI install needed
 for this step.</p>
</details>
<a class="btn sec" href="/portal">Back to account</a>
{script}"#,
        channel = escape(channel_hex),
    );
    page("join channel", &body, email)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #521: both claim entry points send an unauthenticated visitor back to the page they
    /// wanted, and neither lets an unvalidated channel id into the `Location` header.
    #[test]
    fn claim_login_target_carries_only_a_valid_channel_id_521() {
        let good = "ab".repeat(32);
        assert_eq!(
            claim_login_target(&good),
            format!("/portal?next=/portal/channels/{good}/claim"),
            "a real channel id rides through, so the login round-trip returns here"
        );
        assert_eq!(
            claim_login_target(&good.to_ascii_uppercase()),
            format!("/portal?next=/portal/channels/{good}/claim"),
            "normalised to lowercase so the returned path matches the route"
        );

        // Anything that is not a 32-byte hex id falls back to the plain shell instead of
        // being reflected -- this value ends up in a Location header and then in `?next=`.
        let long = "ab".repeat(64);
        for bad in ["", "zz", "../../admin", "ab12/../../admin", "https://evil.example", &long] {
            assert_eq!(claim_login_target(bad), "/portal", "{bad:?} must not reach the target");
        }
        assert_eq!(
            claim_login_target("ab\r\nSet-Cookie: x=1"),
            "/portal",
            "a header-injection attempt must not survive into a Location header"
        );
    }
    use crate::portal::sign_session_for_test;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    const KEY: &[u8] = b"portal-api-test-key";

    #[test]
    fn human_bytes_formats_at_the_unit_a_reader_would_expect() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(2048), "2.0 KB");
        assert_eq!(human_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(human_bytes(u64::MAX), "16777216.0 TB", "never panics/overflows at the top of the range");
    }

    #[test]
    fn utc_ymd_hm_renders_unix_seconds_as_utc_civil_time_776() {
        // Reference values cross-checked against `date -u -d @N '+%Y-%m-%d %H:%M'`.
        assert_eq!(utc_ymd_hm(0), "1970-01-01 00:00");
        assert_eq!(utc_ymd_hm(1_757_100_000), "2025-09-05 19:20");
        assert_eq!(utc_ymd_hm(1_757_000_000), "2025-09-04 15:33");
        assert_eq!(utc_ymd_hm(951_782_400), "2000-02-29 00:00", "leap day in a 400-year leap year");
        assert_eq!(utc_ymd_hm(4_102_444_800), "2100-01-01 00:00", "past a non-leap century");
        assert_eq!(utc_ymd_hm(-5), "1970-01-01 00:00", "negative input clamps to the epoch, never panics");
    }

    #[test]
    fn human_duration_uses_the_coarse_units_a_card_reader_wants_776() {
        assert_eq!(human_duration(0), "&lt; 1 m");
        assert_eq!(human_duration(59), "&lt; 1 m");
        assert_eq!(human_duration(60), "1 m");
        assert_eq!(human_duration(12 * 60 + 30), "12 m");
        assert_eq!(human_duration(3_600), "1 h 0 m");
        assert_eq!(human_duration(3 * 3_600 + 12 * 60), "3 h 12 m");
        assert_eq!(human_duration(2 * 86_400 + 5 * 3_600 + 59 * 60), "2 d 5 h");
    }

    #[test]
    fn human_pct_drops_the_decimal_only_for_whole_percentages_776() {
        assert_eq!(human_pct(100.0), "100 %");
        assert_eq!(human_pct(98.4), "98.4 %");
        assert_eq!(human_pct(97.1), "97.1 %");
        assert_eq!(human_pct(0.0), "0 %");
        assert_eq!(human_pct(99.96), "100 %", "rounds rather than printing 100.0");
        assert_eq!(human_pct(-3.0), "0 %", "clamped from below");
        assert_eq!(human_pct(140.0), "100 %", "clamped from above");
        assert_eq!(human_pct(f64::NAN), "0 %", "never renders NaN");
    }

    // Screenshot bug report: the "Require login" checkbox rendered on its own
    // line above its label text instead of inline before it. The markup was
    // never wrong (input already precedes the text) -- the regression was a
    // too-broad `label input{{display:block;...}}` CSS rule (written for text
    // inputs like the "Create another tunnel" name field) that unintentionally
    // also matched the checkbox and forced it onto its own block-level line.
    #[test]
    fn require_login_checkbox_markup_has_input_before_its_label_text() {
        let html = login_gate_html("tun1", false, false, &[], &[]);
        let input_pos = html.find(r#"<input type="checkbox" name="enabled" value="1">"#).expect("checkbox present");
        let text_pos = html.find("Require login to access this tunnel").expect("label text present");
        assert!(input_pos < text_pos, "checkbox markup must precede its label text");
        // Both must live inside the SAME <label>...</label> for the browser to
        // treat them as one inline unit -- not just present somewhere on the
        // page: the nearest preceding "<label>" to the input, and the nearest
        // following "</label>" after the text, must bracket both.
        let label_open = html[..input_pos].rfind("<label>").expect("a <label> opens before the checkbox");
        let label_close = html[text_pos..].find("</label>").map(|p| p + text_pos).expect("a </label> closes after the text");
        assert!(label_open < input_pos && input_pos < label_close, "checkbox is inside the label");
        assert!(label_open < text_pos && text_pos < label_close, "label text is inside the label");
    }

    // Regression guard for the CSS fix itself: the block-level `label input`
    // rule must exclude checkbox/radio (so they stay inline with their label
    // text), and a dedicated inline rule must exist to size/space them
    // correctly -- while the original text-input behavior (full-width input
    // dropped below the label text, e.g. "Create another tunnel"'s name field)
    // must be unchanged for every OTHER input type.
    #[test]
    fn label_input_css_scopes_the_block_layout_rule_away_from_checkboxes() {
        let full_page = page("t", "", None);
        assert!(
            full_page.contains("label input:not([type=checkbox]):not([type=radio]){display:block"),
            "the full-width block-below-label-text rule must now exclude checkboxes/radios"
        );
        assert!(
            full_page.contains("label input[type=checkbox]") && full_page.contains("vertical-align:middle"),
            "a dedicated inline rule must keep the checkbox itself sized/spaced correctly"
        );
    }

    // Screenshot bug reports, two generations: (1) the whole tunnel card
    // scrolled internally (clipping rows/buttons) -- fixed by giving only
    // `.login-allowlist` its own scroll container; (2) the resting
    // `max-height:640px` cap that was kept as "load-bearing" for the removal
    // animation made tall cards (require-login + allowlist + pending requests
    // + Gelb notice, on a phone) BLEED over the neighbouring card, because the
    // resting card never clips. The cap is gone now: the `.leaving` collapse
    // measures its from-value in JS (scrollHeight, set inline, reflow forced)
    // right before the class is added.
    #[test]
    fn only_the_access_list_scrolls_internally_not_the_whole_tunnel_card() {
        let full_page = page("t", "", None);
        let rule_start = full_page.find(".tunnel-card{").expect(".tunnel-card rule present");
        let rule_body_start = rule_start + ".tunnel-card{".len();
        let rule_end = full_page[rule_body_start..].find('}').map(|p| p + rule_body_start).expect("rule closes");
        let tunnel_card_rule = &full_page[rule_start..rule_end];
        assert!(
            !tunnel_card_rule.contains("overflow-y:auto"),
            ".tunnel-card must not clip/scroll its own content: {tunnel_card_rule}"
        );
        assert!(
            !tunnel_card_rule.contains("max-height:"),
            "the resting card must carry NO max-height DECLARATION -- a fixed cap made tall \
             cards bleed over their neighbours (2026-08-14 phone screenshot). The word may \
             still appear in the transition property list (needed for the .leaving collapse): \
             {tunnel_card_rule}"
        );
        assert!(
            full_page.contains(".login-allowlist{max-height:220px;overflow-y:auto}"),
            "the access list itself keeps its own scroll container"
        );
        assert!(full_page.contains(".leaving{"), "the removal-animation class is unaffected");
        assert!(
            full_page.contains("target.style.maxHeight = target.scrollHeight + 'px'"),
            "the removal animation measures its collapse from-value in JS now"
        );
    }

    // #112 (frozen): a hung edge admin endpoint must NOT block the portal path.
    // The tuned client returns a timeout error promptly instead of hanging — the
    // exact failure mode `create_tunnel`/`delete_tunnel` now avoid.
    #[tokio::test]
    async fn edge_admin_client_times_out_against_a_hung_endpoint() {
        // A listener that accepts the connection but never writes an HTTP response.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _held = stream; // hold the socket open, send nothing
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
        let client = edge_admin_http_client_with(std::time::Duration::from_millis(200));
        let start = std::time::Instant::now();
        let res = client
            .post(format!("http://{addr}/admin/revoke/tok"))
            .send()
            .await;
        let err = res.expect_err("a hung endpoint must produce an error, not hang");
        assert!(err.is_timeout(), "the error must be a timeout, got: {err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "must time out promptly (~200ms), not hang"
        );
    }

    #[test]
    fn redact_routing_tokens_strips_the_token_from_a_revoke_error() {
        // #90: a routing token is 64 lowercase-hex chars and rides in the edge-revoke
        // URL, which reqwest's error Display embeds — so it must be redacted before
        // logging. Mirror that error shape and assert the token is gone.
        let token = "a".repeat(64);
        let err = format!(
            "error sending request for url (https://edge.example/admin/revoke/{token}): \
             connection refused"
        );
        let red = redact_routing_tokens(&err);
        assert!(!red.contains(&token), "the routing token must not survive redaction");
        assert!(red.contains("<redacted-token>"), "token replaced by the marker");
        // Non-secret context is preserved so the log line is still useful.
        assert!(red.contains("admin/revoke/"), "url structure kept");
        assert!(red.contains("connection refused"), "error reason kept");

        // A short hex value (e.g. a status code fragment) is left alone.
        assert_eq!(redact_routing_tokens("returned 503 deadbeef"), "returned 503 deadbeef");
    }

    // ===== ADR-0025 Decision 6: observability (traffic/tunnels) pure-logic tests =====
    //
    // `infer_transport`/`redact_token_for_display`/`tunnel_uptime_secs`/
    // `build_traffic_rows`/`build_tunnel_overview_rows` are pure joins/derivations
    // with no I/O, unlike the handlers around them -- these are the actual "genuine
    // logic" ADR-0025 calls out, so they get real unit tests here rather than only
    // being exercised indirectly through a live edge/DB in an integration test.

    #[test]
    fn infer_transport_reports_direct_p2p_only_when_a_direct_advertisement_is_active() {
        // ADR-0025 Decision 3: an availability signal, never a byte count -- exactly
        // two values, no third "unknown" state (see the fn's own doc comment).
        assert_eq!(infer_transport(true), "direct_p2p");
        assert_eq!(infer_transport(false), "relay");
    }

    #[test]
    fn redact_token_for_display_keeps_prefix_and_suffix_but_hides_the_middle() {
        let token = format!("a1b2c3d4e5f6{}", "0".repeat(52));
        assert_eq!(token.len(), 64, "sanity: a real routing token is 64 hex chars");
        let shown = redact_token_for_display(&token);
        assert_eq!(shown, "a1b2c3d4…0000");
        assert!(!shown.contains(&token), "the raw routing token must never appear in the display form");
        assert!(shown.len() < token.len(), "display form is materially shorter than the real token");
    }

    #[test]
    fn redact_token_for_display_leaves_a_short_value_alone() {
        // The fn's own documented escape hatch (`hex.len() <= 12`) -- exercised so a
        // short/malformed token can't silently start panicking on the `hex[..8]` slice.
        assert_eq!(redact_token_for_display("short"), "short");
        let twelve = "a".repeat(12);
        assert_eq!(redact_token_for_display(&twelve), twelve);
    }

    #[test]
    fn tunnel_uptime_secs_is_none_while_disconnected_even_if_connected_since_is_stale() {
        // A disconnected tunnel must never show an uptime, regardless of whatever
        // stale `connected_since` might still be lying around -- the whole reason
        // this takes `connected` as its own explicit parameter rather than inferring
        // it from `connected_since.is_some()`.
        assert_eq!(tunnel_uptime_secs(1_000, false, Some(500)), None);
        assert_eq!(tunnel_uptime_secs(1_000, false, None), None);
    }

    #[test]
    fn tunnel_uptime_secs_is_none_when_connected_but_the_edge_never_reported_a_streak_start() {
        assert_eq!(tunnel_uptime_secs(1_000, true, None), None);
    }

    #[test]
    fn tunnel_uptime_secs_is_now_minus_since_clamped_at_zero() {
        assert_eq!(tunnel_uptime_secs(1_500, true, Some(1_000)), Some(500));
        // Clock skew between this process and the edge's `connected_since` report
        // must never produce a negative uptime.
        assert_eq!(tunnel_uptime_secs(900, true, Some(1_000)), Some(0));
    }

    fn test_subject_tunnel(id: &str, routing_token: &str) -> SubjectTunnel {
        SubjectTunnel {
            id: id.to_string(),
            name: format!("{id}-name"),
            hostname: Some(format!("{id}.example.org")),
            created_at: 1_700_000_000,
            routing_token: routing_token.to_string(),
        }
    }

    #[test]
    fn build_traffic_rows_defaults_an_unreported_tunnel_to_disconnected_relay_zero_bytes() {
        // A tunnel the bulk edge scrape has no entry for at all (never connected
        // since the edge's own process start, or the scrape itself failed) must
        // still show up as a row -- degraded to the honest defaults, not dropped.
        let t = test_subject_tunnel("t1", &"a".repeat(64));
        let rows = build_traffic_rows(std::slice::from_ref(&t), &HashMap::new());
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].connected);
        assert_eq!(rows[0].transport, "relay");
        assert_eq!(rows[0].bytes_received, 0);
        assert_eq!(rows[0].bytes_sent, 0);
    }

    #[test]
    fn build_traffic_rows_reports_real_bytes_and_direct_transport_for_a_known_tunnel() {
        let token = "b".repeat(64);
        let t = test_subject_tunnel("t2", &token);
        let mut edge_status = HashMap::new();
        edge_status.insert(
            token.clone(),
            EdgeBulkStatusEntry {
                token: token.clone(),
                connected: true,
                bytes_received: 111,
                bytes_sent: 222,
                direct: true,
                ..Default::default()
            },
        );
        let rows = build_traffic_rows(std::slice::from_ref(&t), &edge_status);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].connected);
        assert_eq!(rows[0].transport, "direct_p2p");
        assert_eq!(rows[0].bytes_received, 111);
        assert_eq!(rows[0].bytes_sent, 222);
    }

    #[test]
    fn build_traffic_rows_never_puts_the_raw_routing_token_in_the_response() {
        // The whole reason `redact_token_for_display` exists -- prove the join
        // actually calls it rather than leaking `t.routing_token` verbatim.
        let token = "c".repeat(64);
        let t = test_subject_tunnel("t3", &token);
        let rows = build_traffic_rows(std::slice::from_ref(&t), &HashMap::new());
        assert_ne!(rows[0].routing_token_display, token);
        assert!(rows[0].routing_token_display.len() < token.len());
    }

    #[test]
    fn build_tunnel_overview_rows_joins_edge_id_and_reports_uptime_only_while_connected() {
        let token = "d".repeat(64);
        let t = test_subject_tunnel("t4", &token);
        let mut edge_status = HashMap::new();
        edge_status.insert(
            token.clone(),
            EdgeBulkStatusEntry {
                token: token.clone(),
                connected: true,
                registrations: 2,
                fallback_parked: 1,
                direct: false,
                connected_since: Some(1_000),
                last_seen: Some(1_450),
                ..Default::default()
            },
        );
        let mut edge_by_token = HashMap::new();
        edge_by_token.insert(token.clone(), "edge-eu-1".to_string());

        let rows = build_tunnel_overview_rows(1_500, std::slice::from_ref(&t), &edge_status, &edge_by_token);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert!(row.connected);
        assert_eq!(row.registrations, 2);
        assert_eq!(row.fallback_parked, 1);
        assert_eq!(row.transport, "relay");
        assert_eq!(row.edge_id.as_deref(), Some("edge-eu-1"));
        assert_eq!(row.uptime_seconds, Some(500));
        assert_eq!(row.last_seen_unix, Some(1_450));
    }

    #[test]
    fn build_tunnel_overview_rows_reports_no_uptime_but_keeps_last_seen_for_a_disconnected_tunnel() {
        // The "last seen" column's entire reason to exist: it must survive a
        // disconnect even though uptime (correctly) does not.
        let token = "e".repeat(64);
        let t = test_subject_tunnel("t5", &token);
        let mut edge_status = HashMap::new();
        edge_status.insert(
            token.clone(),
            EdgeBulkStatusEntry {
                token: token.clone(),
                connected: false,
                connected_since: None,
                last_seen: Some(1_000),
                ..Default::default()
            },
        );
        let rows = build_tunnel_overview_rows(2_000, std::slice::from_ref(&t), &edge_status, &HashMap::new());
        assert!(!rows[0].connected);
        assert_eq!(rows[0].uptime_seconds, None);
        assert_eq!(rows[0].last_seen_unix, Some(1_000));
        assert_eq!(rows[0].edge_id, None, "no edge_mesh entry for this token -> None, not fabricated");
    }

    // ===== end ADR-0025 Decision 6 pure-logic tests =====

    fn session_header(subject: &str) -> String {
        format!("ct_portal_session={}", sign_session_for_test(KEY, subject))
    }

    /// #492: like [`session_header`], but the session also carries a verified
    /// email -- for asserting the signed-in email actually shows up on real
    /// portal pages.
    fn session_header_with_email(subject: &str, email: &str) -> String {
        format!(
            "ct_portal_session={}",
            crate::portal::sign_session_with_email_for_test(KEY, subject, email)
        )
    }

    fn test_edge_mesh() -> EdgeMeshHandle {
        EdgeMeshHandle::new(
            Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap()),
            Arc::from("test-edge"),
        )
    }

    fn test_app() -> Router {
        test_app_with_tunnels().0
    }

    /// Same as [`test_app`] but also returns the `SqliteTunnelStore` directly,
    /// so a test can drive cert-tier state (#233: `enter_gelb_queue`,
    /// `offer_claim`, ...) before hitting the page.
    fn test_app_with_tunnels() -> (Router, Arc<SqliteTunnelStore>) {
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let bootstrap = Arc::new(SqliteBootstrap::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            bootstrap,
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
        );
        (app, tunnels)
    }

    #[tokio::test]
    async fn account_page_requires_a_session() {
        let app = test_app();
        let resp = app
            .oneshot(Request::get("/portal/account").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");
    }

    #[tokio::test]
    async fn account_page_shows_self_scoped_account_and_balance() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::get("/portal/account")
                    .header("cookie", session_header("kc-user-1"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("kc-user-1"), "shows the subject");
        assert!(html.contains("Credit&nbsp;balance"), "shows the balance row");
        assert!(html.contains("/portal/account/credits"), "offers buy-credits");
        assert!(html.contains("/portal/logout"), "offers sign-out");
        assert!(html.contains("Service accounts"), "the account page must surface real self-service M2M credentials, not just link out");
        assert!(html.contains("/me/service-accounts"), "the shell must target the real API, not a placeholder");
        assert!(html.contains("will not be shown again"), "the secret-shown-once warning must be real, present copy, not implied");
        // No OIDC configured in test_app() -- omitted, not a dead link.
        assert!(
            !html.contains("Account Console"),
            "no account-console link when OIDC/account_console_url isn't configured"
        );
    }

    /// #492: no page in the portal showed which account (email) was currently
    /// signed in -- the nav never surfaced it. Fixed by threading the session's
    /// verified email (already carried in the signed session cookie, see
    /// `crate::portal::SessionClaims`) into the shared `page()` nav. Checked on
    /// `/portal/tunnels` (not just `/portal/account`) since the fix is meant to
    /// show on every real portal page, not just one.
    #[tokio::test]
    async fn tunnels_page_shows_the_signed_in_email_in_the_nav_492() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::get("/portal/tunnels")
                    .header("cookie", session_header_with_email("alice", "alice@example.com"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("alice@example.com"), "the signed-in email appears somewhere in the page: {html}");
        assert!(html.contains("Signed in as"), "labeled, not a bare unexplained address: {html}");
        // Lives in the nav, next to Sign out, on every page -- not buried in the body.
        let nav_start = html.find("<nav>").expect("page has a nav");
        let nav_end = html.find("</nav>").expect("nav closes");
        let nav = &html[nav_start..nav_end];
        assert!(nav.contains("alice@example.com"), "email is in the shared nav, not just the page body: {nav}");
    }

    /// #492 follow-up: a session with no resolvable/verified email (this
    /// deployment's OIDC not configured, or the IdP never asserted one) must
    /// degrade gracefully -- omit the line entirely, same as the connection-status
    /// badge's existing "absent renders nothing rather than a misleading state"
    /// rule -- never panic, error, or show a broken lookup inline.
    #[tokio::test]
    async fn account_page_degrades_cleanly_when_the_session_has_no_email_492() {
        let app = test_app();
        // session_header() (unlike session_header_with_email()) signs a session
        // with no email at all -- exactly the "OIDC not configured"/"IdP never
        // asserted an email" case.
        let (status, html) = get(&app, "/portal/account", Some("bob-no-email")).await;
        assert_eq!(status, StatusCode::OK, "must still render, not error: {html}");
        assert!(!html.contains("Signed in as"), "no email to show, so the line is omitted entirely: {html}");
        assert!(html.contains("bob-no-email"), "the page still renders its normal content");
    }

    #[tokio::test]
    async fn account_page_links_to_the_idp_account_console_when_configured() {
        // Password change, sessions, and self-service account deletion are all
        // Keycloak's own Account Console -- CADS-Tunnel doesn't reimplement any
        // of it, just links there.
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels,
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            Some("https://auth.example/realms/ct-demo/account".to_string()),
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
        );
        let resp = app
            .oneshot(
                Request::get("/portal/account")
                    .header("cookie", session_header("kc-user-1"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            html.contains(r#"href="https://auth.example/realms/ct-demo/account""#),
            "links to the real account console URL"
        );
        assert!(
            html.contains("two-factor authentication"),
            "explains password/2FA/session management is available via the account console"
        );
        assert!(
            html.contains("Danger zone") && html.contains("/portal/account/delete"),
            "offers CADS-Tunnel's own self-service account-data deletion, not just a link out"
        );
    }

    #[tokio::test]
    async fn buy_credits_creates_an_intent_for_the_callers_account() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::post("/portal/account/credits")
                    .header("cookie", session_header("kc-user-1"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("credits=250"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Payment intent created"));
        assert!(html.contains("250"), "echoes the credit amount");
    }

    #[tokio::test]
    async fn buy_credits_requires_a_session() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::post("/portal/account/credits")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("credits=250"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn delete_account_tears_every_owned_tunnel_down_at_the_edge() {
        // Without this the rows were gone but the agents kept serving until the
        // next edge restart (the edge reads `revoked_tokens` only at boot).
        use std::sync::Mutex;
        let revoked: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
        let mock = Router::new()
            .route(
                // #936: the token arrives in `x-ct-routing-token`; this mock has NO `:token` path route.
                "/admin/revoke",
                post(
                    |axum::extract::State(rec): axum::extract::State<Arc<Mutex<Vec<(String, String)>>>>,
                     headers: HeaderMap| async move {
                        let token = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let auth = headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        rec.lock().unwrap().push((token, auth));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(revoked.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let a = tunnels.create("kc-alice", "a", None).unwrap().created().unwrap();
        let b = tunnels.create("kc-alice", "b", None).unwrap().created().unwrap();
        tunnels.create("kc-bob", "c", None).unwrap().created().unwrap();
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        mesh_store.record_ownership(&a.routing_token, None, "test-edge", 0).unwrap();
        let edge_mesh = EdgeMeshHandle::new(mesh_store.clone(), Arc::from("test-edge"));
        let app = account_delete_router(
            KEY,
            tunnels.clone(),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()), Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()), Arc::new(SqliteLedger::open_in_memory().unwrap()),
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            Some(edge_mesh),
        );
        let resp = app
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("cookie", session_header("kc-alice"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let mut got = revoked.lock().unwrap().clone();
        got.sort();
        let mut want = vec![
            (a.routing_token.clone(), "edge-secret".to_string()),
            (b.routing_token.clone(), "edge-secret".to_string()),
        ];
        want.sort();
        assert_eq!(got, want, "both of alice's tokens revoked at the edge, bob's untouched");
        assert!(mesh_store.lookup_by_token(&a.routing_token).unwrap().is_none(), "mesh ownership forgotten");
        assert_eq!(tunnels.list_for_subject("kc-bob").unwrap().len(), 1);
    }

    /// Account deletion with the portal session alone is immediate, so the page that asks says
    /// which signed topologies go with it, and only this account's.
    #[cfg(feature = "ct-wrap")]
    #[tokio::test]
    async fn the_deletion_page_names_the_signed_topologies_that_go_with_the_account() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        channels
            .wrap_writer()
            .execute_batch(
                "CREATE TABLE topo2 (id BLOB PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL);
                 INSERT INTO topo2 VALUES (x'ab00000000000000000000000000000000000000000000000000000000000001', 'kc-alice', 'active');
                 INSERT INTO topo2 VALUES (x'cd00000000000000000000000000000000000000000000000000000000000002', 'kc-bob', 'active');
                 INSERT INTO topo2 VALUES (x'ef00000000000000000000000000000000000000000000000000000000000003', 'kc-alice', 'deleted');",
            )
            .unwrap();
        let app = account_delete_router(
            KEY,
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            channels,
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()),
            Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()),
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            None,
            None,
        );
        let get = |who: &'static str| {
            let app = app.clone();
            async move {
                let resp = app.oneshot(Request::get("/portal/account/delete").header("cookie", session_header(who)).body(Body::empty()).unwrap()).await.unwrap();
                let status = resp.status();
                (status, String::from_utf8(axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap())
            }
        };
        let (st, html) = get("kc-alice").await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("1 signed topology") && html.contains("ab00000000000000"), "{html}");
        assert!(!html.contains("cd000000") && !html.contains("ef000000"), "somebody else's, or one already gone");
        assert!(html.contains("at once") && html.contains("name=\"confirm\""));
        let (_, html) = get("kc-carol").await;
        assert!(html.contains("No signed topologies"));
        let r = app.oneshot(Request::get("/portal/account/delete").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "no session, no page");
    }

    fn sample_installation(name: &str) -> crate::installations::InstallationInput {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "template_id": "11".repeat(32),
            "values": { "region": "eu" },
            "target": { "os": "linux" },
        }))
        .unwrap()
    }

    /// Row counts of both installation tables for one account, straight from SQLite.
    fn installation_rows(db: &std::path::Path, account: &crate::accounts::AccountId) -> (i64, i64) {
        let conn = rusqlite::Connection::open(db).unwrap();
        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE account = ?1"), [&account.0[..]], |r| r.get(0)).unwrap()
        };
        (count("installations"), count("installation_revisions"))
    }

    #[tokio::test]
    async fn delete_account_hard_deletes_installations_and_history_of_that_account_only() {
        use crate::installations::{CreateOutcome, SqliteInstallationStore, UpdateOutcome};
        let db = std::env::temp_dir().join(format!("ct-acct-del-{}.db", std::process::id()));
        let db_s = db.to_str().unwrap();
        let installations = Arc::new(SqliteInstallationStore::open(db_s).unwrap());
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let alice = ledger.account_for_subject("kc-alice").unwrap();
        let bob = ledger.account_for_subject("kc-bob").unwrap();
        for acct in [&alice, &bob] {
            for i in 0..2 {
                let CreateOutcome::Created(rec) = installations.create(acct, &sample_installation(&format!("i{i}")), 1).unwrap() else { panic!() };
                // Two updates -> two archived revisions each, plus a removed record's history.
                for rev in 1..=2 {
                    let out = installations.update(acct, &rec.id, rev, &sample_installation("edited"), 2).unwrap();
                    assert!(matches!(out, UpdateOutcome::Updated(_)));
                }
            }
            let CreateOutcome::Created(gone) = installations.create(acct, &sample_installation("gone"), 1).unwrap() else { panic!() };
            installations.soft_delete(acct, &gone.id, None, 3).unwrap();
        }
        assert_eq!(installation_rows(&db, &alice), (3, 4), "precondition: 3 records (one a tombstone), 4 revisions (a delete leaves none)");
        assert_eq!(installation_rows(&db, &bob), (3, 4));

        let app = account_delete_router(
            KEY,
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()),
            installations.clone(),
            ledger.clone(),
            None,
            None,
        );
        let resp = app
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("cookie", session_header("kc-alice"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        assert_eq!(installation_rows(&db, &alice), (0, 0), "both tables are empty for the deleted account");
        assert_eq!(installation_rows(&db, &bob), (3, 4), "another account's data is untouched");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{db_s}{suffix}"));
        }
    }

    #[tokio::test]
    async fn delete_account_fails_visibly_when_the_installations_purge_fails() {
        use crate::installations::{CreateOutcome, SqliteInstallationStore};
        let installations = Arc::new(SqliteInstallationStore::open_in_memory().unwrap());
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let alice = ledger.account_for_subject("kc-alice").unwrap();
        let CreateOutcome::Created(rec) = installations.create(&alice, &sample_installation("keep"), 1).unwrap() else { panic!() };
        installations.break_for_test();
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create("kc-alice", "t", None).unwrap();
        let app = account_delete_router(
            KEY,
            tunnels.clone(),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()),
            installations.clone(),
            ledger.clone(),
            None,
            None,
        );
        let resp = app
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("cookie", session_header("kc-alice"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = String::from_utf8_lossy(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).into_owned();
        assert!(body.contains("has <strong>not</strong> been deleted"), "{body}");
        assert!(!body.contains("has been deleted"), "never claims success");
        assert_eq!(tunnels.list_for_subject("kc-alice").unwrap().len(), 1, "nothing else was touched");
        assert!(installations.get(&alice, &rec.id).unwrap().is_some(), "the record is still there, and the user was told");
    }

    fn admin_app_with_installations() -> (Router, Arc<SqliteLedger>, Arc<crate::installations::SqliteInstallationStore>) {
        let admin_store = Arc::new(crate::storage::SqliteAdminStore::open_in_memory().unwrap());
        let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, SUPER_ADMIN));
        admin.ensure_super_admin_seeded().unwrap();
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let installations = Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap());
        let app = admin_ui_router(
            KEY,
            admin,
            Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap()),
            ledger.clone(),
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()),
            installations.clone(),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
            ObservabilityConfig::default(),
        );
        (app, ledger, installations)
    }

    #[tokio::test]
    async fn admin_delete_purges_installations_before_the_ledger_row_goes() {
        use crate::installations::{CreateOutcome, UpdateOutcome};
        let (app, ledger, installations) = admin_app_with_installations();
        let target = ledger.account_for_subject("kc-target").unwrap();
        let other = ledger.account_for_subject("kc-other").unwrap();
        for acct in [&target, &other] {
            let CreateOutcome::Created(rec) = installations.create(acct, &sample_installation("i"), 1).unwrap() else { panic!() };
            assert!(matches!(installations.update(acct, &rec.id, 1, &sample_installation("j"), 2).unwrap(), UpdateOutcome::Updated(_)));
        }
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-target/delete", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(installations.list(&target, None, 10, 0).unwrap().1, 0);
        assert!(installations.export_all(&target).unwrap().is_empty());
        let (_, total_removed) = installations.list(&target, Some(crate::installations::Status::Removed), 10, 0).unwrap();
        assert_eq!(total_removed, 0);
        assert_eq!(installations.list(&other, None, 10, 0).unwrap().1, 1, "another account is untouched");
        assert_ne!(ledger.account_for_subject("kc-target").unwrap().0, target.0, "ledger row gone");
    }

    #[tokio::test]
    async fn admin_delete_keeps_the_account_and_errors_when_the_installations_purge_fails() {
        use crate::installations::CreateOutcome;
        let (app, ledger, installations) = admin_app_with_installations();
        let target = ledger.account_for_subject("kc-target").unwrap();
        let CreateOutcome::Created(rec) = installations.create(&target, &sample_installation("i"), 1).unwrap() else { panic!() };
        installations.break_for_test();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-target/delete", &super_session, None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(ledger.account_for_subject("kc-target").unwrap().0, target.0, "ledger row kept: it is the only link to the data");
        assert!(installations.get(&target, &rec.id).unwrap().is_some());
    }

    #[tokio::test]
    async fn delete_account_requires_a_session_and_the_literal_confirm_text() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let topologies = Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap());
        let networks = Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap());
        let pipelines = Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap());
        let app = account_delete_router(KEY, tunnels, channels, topologies, networks, pipelines, Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()), Arc::new(SqliteLedger::open_in_memory().unwrap()), None, None);

        // No session -> bounced, nothing happens.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);

        // Wrong confirm text -> rejected.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("cookie", session_header("kc-alice"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=nope"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn delete_account_cascades_every_owned_resource_and_strips_cross_account_grants() {
        // Account-deletion cascade (Keycloak/account overhaul): before this,
        // `account_html`'s "manage your account" section punted deletion entirely
        // to Keycloak's Account Console, which has no idea CADS-Tunnel's own
        // tunnels/channels/topologies/networks/pipelines exist. This proves the
        // real self-service teardown, including cleaning the deleted account's
        // e-mail off OTHER people's allow-lists / share-lists.
        use ct_common::channel::ChannelId;
        use ct_common::policy::{Agent, Levels, Network, Policy};
        use ct_common::pipeline::{PipelineSpec, SelectionPolicy};

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let topologies = Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap());
        let networks = Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap());
        let pipelines = Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap());

        // Alice's own stuff.
        tunnels.create("kc-alice", "my-tunnel", None).unwrap().created().expect("hostname is free in this test");
        let alice_chan = ChannelId([0xA1; 32]);
        channels.register_channel(&alice_chan, &[0x01; 32], "kc-alice").unwrap();
        channels.allowlist_add(&alice_chan, "kc-alice", "friend@example.com", 1).unwrap();
        topologies.create_topology("kc-alice", "alice-topo", "u-alice").unwrap();
        topologies.share_add("kc-alice", "alice-topo", "friend@example.com", 1).unwrap();
        let net = Network { agents: vec![Agent::new("a1", "dev", "internal")], policy: Policy { levels: Levels::new(["public", "internal"]), rules: vec![], mac_flow_control: false } };
        networks.put("kc-alice", "alice-net", &net).unwrap();
        pipelines
            .publish("kc-alice", &PipelineSpec { id: "alice-pipeline".into(), roles: vec![], operator_pubkey_hex: None, selection_policy: SelectionPolicy::LowestFloor }, 1)
            .unwrap();

        // Bob owns a separate channel and topology, and has shared/allow-listed
        // alice's e-mail into them -- these must survive Bob's ownership intact,
        // just with alice's e-mail stripped out.
        let bob_chan = ChannelId([0xB0; 32]);
        channels.register_channel(&bob_chan, &[0x02; 32], "kc-bob").unwrap();
        channels.allowlist_add(&bob_chan, "kc-bob", "alice@example.com", 1).unwrap();
        topologies.create_topology("kc-bob", "bob-topo", "u-bob").unwrap();
        topologies.share_add("kc-bob", "bob-topo", "alice@example.com", 1).unwrap();

        let app = account_delete_router(KEY, tunnels.clone(), channels.clone(), topologies.clone(), networks.clone(), pipelines.clone(), Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()), Arc::new(SqliteLedger::open_in_memory().unwrap()), None, None);
        let session = format!(
            "ct_portal_session={}",
            crate::portal::sign_session_with_email_for_test(KEY, "kc-alice", "alice@example.com")
        );
        let resp = app
            .oneshot(
                Request::post("/portal/account/delete")
                    .header("cookie", session)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("confirm=DELETE"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_some(), "session cookie cleared");
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("account data has been deleted"));

        // Alice's own resources are gone.
        assert!(tunnels.list_for_subject("kc-alice").unwrap().is_empty());
        assert_eq!(channels.channel_owner(&alice_chan).unwrap(), None);
        assert!(topologies.list_topologies("kc-alice").unwrap().is_empty());
        assert_eq!(networks.get("kc-alice", "alice-net").unwrap(), None);
        assert_eq!(pipelines.get("alice-pipeline").unwrap(), None);

        // Bob's resources survive, but alice's e-mail is gone from both grant lists.
        assert_eq!(channels.channel_owner(&bob_chan).unwrap(), Some("kc-bob".to_string()));
        assert!(!channels.allowlist_contains(&bob_chan, "alice@example.com").unwrap());
        assert!(topologies.topology("bob-topo").unwrap().is_some());
        assert!(!topologies.is_shared_with("bob-topo", "alice@example.com").unwrap());
    }

    async fn get(app: &Router, path: &str, subject: Option<&str>) -> (StatusCode, String) {
        let mut req = Request::get(path);
        if let Some(s) = subject {
            req = req.header("cookie", session_header(s));
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn post_form(app: &Router, path: &str, subject: &str, form: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::post(path)
                    .header("cookie", session_header(subject))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    fn first_id(html: &str) -> String {
        html.split("/portal/tunnels/")
            .nth(1)
            .and_then(|s| s.split('/').next())
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn tunnels_are_auto_provisioned_one_per_account_and_revoke_is_self_scoped() {
        let app = test_app();
        let count = |h: &str| h.matches("/delete").count();

        // Unauthenticated -> bounced.
        assert_eq!(get(&app, "/portal/tunnels", None).await.0, StatusCode::SEE_OTHER);

        // First view auto-provisions exactly one tunnel each — no create step.
        let (_s, alice_html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(count(&alice_html), 1, "alice's one Standard-tier tunnel was auto-provisioned");
        // #439 (part 2): the Revoke button/form must make its destructive,
        // irreversible-via-self-service nature explicit -- both for JS (the
        // page's `confirm-revoke` submit-time window.confirm) and as a plain
        // HTML fallback (the button's own `title`), so this holds regardless
        // of whether the page's own <script> ran.
        assert!(
            alice_html.contains("confirm-revoke"),
            "the tunnel Revoke form must opt into the destructive-action confirm dialog"
        );
        assert!(
            alice_html.contains("cannot be undone via self-service"),
            "the Revoke button must say plainly that this can't be undone via self-service today"
        );
        assert_eq!(
            count(&get(&app, "/portal/tunnels", Some("bob")).await.1),
            1,
            "bob gets his own, separate auto-provisioned tunnel"
        );
        // Revisiting doesn't provision a second one.
        assert_eq!(count(&get(&app, "/portal/tunnels", Some("alice")).await.1), 1, "still just one on a re-view");

        // A direct POST for a second tunnel is rejected server-side (not just hidden in the UI).
        assert_eq!(
            post_form(&app, "/portal/tunnels", "alice", "name=second").await,
            StatusCode::FORBIDDEN,
            "additional tunnels are rejected even via a direct POST"
        );

        // alice revokes her tunnel -> none remain immediately...
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/delete", first_id(&alice_html)), "alice", "").await,
            StatusCode::SEE_OTHER
        );
        // ...but the next view auto-provisions a fresh one again.
        let (_s, after) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(count(&after), 1, "revoking and revisiting re-provisions a tunnel");

        // bob cannot revoke alice's tunnel (self-scoped) — it survives.
        post_form(&app, &format!("/portal/tunnels/{}/delete", first_id(&after)), "bob", "").await;
        assert_eq!(
            count(&get(&app, "/portal/tunnels", Some("alice")).await.1),
            1,
            "self-scoped: bob cannot revoke alice's tunnel"
        );
    }

    #[tokio::test]
    async fn tunnels_page_explains_the_standard_tier_and_shows_share_disabled() {
        // #69 T69.1 (updated for the Standard-tier auto-provision policy): a
        // first-time customer must understand, without reading the architecture
        // docs, that their one tunnel is already set up and that Sharing exists
        // but is a paid-tier feature. The account is at its default limit (1
        // owned, max_tunnels=1) here, so "Create another" is expected
        // visible-but-disabled -- see
        // tunnels_page_at_limit_shows_a_disabled_create_form_with_real_quota_copy
        // for that form's own assertions, and
        // tunnels_page_under_limit_shows_a_real_enabled_create_form for the
        // enabled case (#439 follow-up).
        let app = test_app();
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("automatically\nassigned hostname") || html.contains("automatically assigned hostname"),
            "explains the auto-assigned hostname");
        assert!(html.contains("disabled") && html.contains(">Share<"), "Share is shown but disabled");
        // scimbe's own operator instruction (2026-08-31): Share unlocks at the real
        // Business plan (`ai_usage::PREMIUM_AI_PLANS`'s top tier), not a not-yet-named
        // "paid tier" -- this account (default Free plan, no `set_plan` call) must still
        // see it named and gated, just with the now-accurate wording.
        assert!(html.contains("Business-plan feature"), "names Share's Business-plan gate");
        assert!(
            html.to_lowercase().contains("hostname"),
            "gives hostname guidance"
        );
        // Still self-contained / CSP-safe: no external asset URLs.
        assert!(
            !html.contains("http://") && !html.contains("https://cdn"),
            "no external assets"
        );
    }

    #[tokio::test]
    async fn share_becomes_a_real_link_once_the_account_is_on_the_business_plan() {
        // scimbe's own operator instruction (2026-08-31): Share unlocks at the real
        // Business plan, set via the existing admin_ui_set_plan lever
        // (SqliteLedger::set_plan) -- no separate flag, reusing the same "plan"
        // column ai_usage::PREMIUM_AI_PLANS already checks for Premium AI.
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let bootstrap = Arc::new(SqliteBootstrap::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger.clone(),
            tunnels,
            enrollment,
            bootstrap,
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
        );

        let (_status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(html.contains("<button type=\"button\" class=\"btn sec\" disabled") && html.contains(">Share<"), "Free plan: still disabled");
        assert!(!html.contains("/grants\">Share<"), "Free plan: no working grants link yet");

        let account = ledger.account_for_subject("alice").unwrap();
        ledger.set_plan(&account, Some("business")).unwrap();

        let (_status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(!html.contains("disabled") || !html.contains("Business-plan feature"), "Business plan: no longer shown as gated");
        assert!(html.contains("/grants\">Share</a>"), "Business plan: Share is now a real link to the grants page");
    }

    #[tokio::test]
    async fn tunnels_page_at_limit_shows_a_disabled_create_form_with_real_quota_copy() {
        // #439 follow-up (operator instruction): an account at its real
        // max_tunnels limit still sees a visually-disabled create form (not
        // hidden), but the copy must state the REAL quota reason -- not the
        // old hardcoded "planned paid tier, coming later" framing, since an
        // admin-raised max_tunnels can make that framing untrue for other
        // accounts. No unfounded payment/pricing promise either.
        let app = test_app();
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Create another tunnel"), "the second-tunnel section is visible, not hidden");
        assert!(
            html.contains(r#"<form aria-disabled="true">"#),
            "the create form itself is visually disabled at the limit: {html}"
        );
        assert!(
            html.contains("You've used all 1 tunnel included in your plan"),
            "states the REAL quota reason with the real numbers: {html}"
        );
        assert!(
            !html.contains("planned paid tier, coming later"),
            "no longer claims a fixed, unconditional paid-tier-not-built-yet story"
        );
    }

    #[tokio::test]
    async fn tunnels_page_under_limit_shows_a_real_enabled_create_form() {
        // #439 follow-up: once an account's max_tunnels is raised above its
        // owned count, the create form must become REAL -- a working
        // <form method="post" action="/portal/tunnels"> with a non-disabled
        // name input and submit button (matching CreateTunnelForm's
        // `{ name: String }` shape), not just less-disabled-looking markup.
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x99u8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels,
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            Some(secret),
        );

        // First view auto-provisions alice's one included tunnel (owned=1).
        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK);

        // Raise alice's account limit to 2 -- now 1 owned < 2 max.
        let req = Request::post("/admin/accounts/alice/max-tunnels")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from(r#"{"max":2}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            html.contains(r#"<form method="post" action="/portal/tunnels">"#),
            "a real, working, non-disabled form posting to the real create_tunnel handler: {html}"
        );
        assert!(
            html.contains(r#"<input type="text" name="name""#) && !html.contains(r#"name="name" placeholder="e.g. my-api" disabled"#),
            "a real, non-disabled name input matching CreateTunnelForm's shape: {html}"
        );
        assert!(
            html.contains("You're using 1 of 2 tunnels included in your plan"),
            "accurate real-numbers copy: {html}"
        );
    }

    #[tokio::test]
    async fn tunnels_page_shows_the_create_form_above_the_tunnel_list_515() {
        // #515: a first-time visitor previously had to scroll past the quota bar,
        // search box, and the whole tunnel grid to find "Create another tunnel" --
        // moved it directly under the quota bar instead, right where the account's
        // plan-gating (owned/max) is already visible.
        let app = test_app();
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);

        // Look for the actual elements in the body, not their class names --
        // both also appear earlier, in the page's own <style> block.
        let quota_at = html.find(r#"<div class="quota-bar">"#).expect("quota bar renders");
        let create_form_at = html.find("Create another tunnel").expect("create form renders");
        let grid_at = html.find(r#"<div class="tunnel-grid">"#).expect("tunnel grid renders");
        assert!(
            quota_at < create_form_at && create_form_at < grid_at,
            "expected order quota bar -> create form -> tunnel grid, got quota={quota_at} create_form={create_form_at} grid={grid_at}: {html}"
        );
    }

    /// #439 follow-up, full end-to-end proof (not just at the handler level,
    /// which `admin_set_max_tunnels_unlocks_self_service_creation_for_one_specific_account`
    /// already covers): raising an account's quota makes GET /portal/tunnels
    /// render the real enabled form, and POSTing through that exact form shape
    /// (not a hand-crafted request bypassing the UI) really creates a second
    /// tunnel.
    #[tokio::test]
    async fn tunnels_page_enabled_create_form_actually_creates_a_second_tunnel_end_to_end() {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0xaau8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            Some(secret),
        );

        assert_eq!(get(&app, "/portal/tunnels", Some("remote")).await.0, StatusCode::OK);

        let req = Request::post("/admin/accounts/remote/max-tunnels")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from(r#"{"max":2}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);

        let (_, html) = get(&app, "/portal/tunnels", Some("remote")).await;
        assert!(
            html.contains(r#"<form method="post" action="/portal/tunnels">"#),
            "UI now discoverably offers a real create form"
        );

        // Post exactly what that form posts: name=<value> to /portal/tunnels.
        assert_eq!(
            post_form(&app, "/portal/tunnels", "remote", "name=second-tunnel").await,
            StatusCode::SEE_OTHER,
            "the discoverable form's own POST shape succeeds"
        );
        assert_eq!(tunnels.list_for_subject("remote").unwrap().len(), 2, "really owns 2 real tunnel rows");

        // At the (now-reached) limit again, the form goes back to disabled.
        let (_, html_after) = get(&app, "/portal/tunnels", Some("remote")).await;
        assert!(
            html_after.contains(r#"<form aria-disabled="true">"#),
            "back at the limit, the form is disabled again: {html_after}"
        );
    }

    /// Security-hardening pass: `create_tunnel` records a `tunnel_enrolled`
    /// audit entry when the router was built WITH an audit log (real
    /// production wiring, `portal_api_router_with_verifier`) -- fails against
    /// the pre-fix code, which had no `st.audit` field to record through at
    /// all. Also confirms the audit-free `portal_api_router` entry point
    /// (every pre-existing test) is completely unaffected: tunnel creation
    /// still succeeds with `audit: None`, it just logs nothing.
    #[tokio::test]
    async fn create_tunnel_records_a_tunnel_enrolled_audit_entry_when_audit_is_configured() {
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let app = portal_api_router_with_verifier(
            KEY,
            ledger,
            tunnels,
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
            None, // verifier -- create_tunnel doesn't need it, only me_signup does
            Some(audit.clone()),
            None, // bridge_identity (test)
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
        );

        // The account already owns one auto-provisioned tunnel on first
        // portal visit -- this creates a SECOND one via the real POST path.
        assert_eq!(get(&app, "/portal/tunnels", Some("auditee")).await.0, StatusCode::OK);
        let entries_before = audit.recent(10).unwrap();
        assert!(entries_before.is_empty(), "no audit entry from the auto-provisioned first tunnel");

        // Needs headroom past the default 1-tunnel Standard-tier limit --
        // reuse the same admin max-tunnels bump the sibling end-to-end test
        // above uses, via a fresh router built with an admin token this time.
        let secret = [0x77u8; 32];
        let ledger2 = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels2 = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let audit2 = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let app2 = portal_api_router_with_verifier(
            KEY,
            ledger2,
            tunnels2,
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None,
            test_edge_mesh(),
            Some(secret),
            None,
            Some(audit2.clone()),
            None, // bridge_identity (test)
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
        );
        assert_eq!(get(&app2, "/portal/tunnels", Some("auditee2")).await.0, StatusCode::OK);
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let req = Request::post("/admin/accounts/auditee2/max-tunnels")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from(r#"{"max":2}"#))
            .unwrap();
        assert_eq!(app2.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);

        assert_eq!(
            post_form(&app2, "/portal/tunnels", "auditee2", "name=audited-tunnel").await,
            StatusCode::SEE_OTHER
        );

        let entries = audit2.recent(10).unwrap();
        let enrolled = entries.iter().find(|e| e.action == "tunnel_enrolled");
        let enrolled = enrolled.expect("tunnel_enrolled entry recorded");
        assert_eq!(enrolled.actor_email, "auditee2");
        // No DNS autopilot is configured in this test router, so the tunnel
        // has no auto-assigned hostname -- target is None, matching real
        // behavior for the same reason (create_tunnel only computes a
        // hostname when st.dns is Some).
        assert_eq!(enrolled.target, None);
        assert_eq!(enrolled.detail.as_deref(), Some("via portal"));
    }

    /// Security-hardening pass: `me_signup` (`ct-agent signup`'s entry point)
    /// records the same `tunnel_enrolled` audit entry as `create_tunnel`,
    /// tagged to tell the two self-service paths apart. Fails against the
    /// pre-fix code (no `st.audit` field, nothing recorded at all).
    #[tokio::test]
    async fn me_signup_records_a_tunnel_enrolled_audit_entry_tagged_via_ct_agent_signup() {
        use crate::oidc::{OidcVerifier, OidcVerifierHandle};
        use axum::body::Body;
        use axum::http::Request;
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use std::time::{SystemTime, UNIX_EPOCH};
        use tower::ServiceExt;

        let secret_bytes = b"realm-secret";
        let issuer = "https://kc/realms/ct";
        let oidc = Arc::new(OidcVerifier::from_hs_secret(secret_bytes, issuer));
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let app = portal_api_router_with_verifier(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None,
            test_edge_mesh(),
            None,
            Some(OidcVerifierHandle::from(Some(oidc))),
            Some(audit.clone()),
            None, // bridge_identity (test)
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
        );

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let claims = serde_json::json!({ "sub": "cli-user", "iss": issuer, "exp": now + 3600 });
        let jwt = encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret_bytes)).unwrap();
        let body = serde_json::json!({ "name": "cli-tunnel" }).to_string();
        let resp = app
            .oneshot(
                Request::post("/me/signup")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "signup itself still succeeds");

        let entries = audit.recent(10).unwrap();
        let enrolled = entries.iter().find(|e| e.action == "tunnel_enrolled").expect("entry recorded");
        assert_eq!(enrolled.actor_email, "cli-user");
        assert_eq!(enrolled.detail.as_deref(), Some("via ct-agent signup"), "tagged distinctly from the portal path");
    }

    /// #439 follow-up: confirms the Revoke scenario the operator specifically
    /// asked about end-to-end -- revoking a tunnel at the limit really frees a
    /// slot (owned_count is read live from the store on every GET, not
    /// cached), and self-service creation of a replacement then succeeds
    /// through the same discoverable form.
    #[tokio::test]
    async fn revoking_a_tunnel_at_the_limit_reenables_the_create_form_and_creation_succeeds() {
        // #439 follow-up: the specific Revoke scenario the operator asked
        // about -- revoking a tunnel at the limit really frees a slot
        // (owned_count is read live from the store on every GET, never
        // cached), and self-service creation of a replacement then succeeds
        // through the same discoverable, now-enabled form.
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x11u8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            Some(secret),
        );

        // Raise alice's limit to 2, then use up both slots.
        let req = Request::post("/admin/accounts/alice/max-tunnels")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from(r#"{"max":2}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK); // auto-provision #1
        assert_eq!(post_form(&app, "/portal/tunnels", "alice", "name=second").await, StatusCode::SEE_OTHER); // #2, now at the limit

        let (_, at_limit_html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(at_limit_html.contains(r#"<form aria-disabled="true">"#), "at 2/2, the form is disabled");

        // Revoke ONE of the two -> owned_count drops from 2 to 1 -- the create
        // form must become enabled again on the very next GET, live, not stale.
        let revoke_id = first_id(&at_limit_html);
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{revoke_id}/delete"), "alice", "").await,
            StatusCode::SEE_OTHER
        );
        let (_, after_revoke_html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(
            after_revoke_html.contains(r#"<form method="post" action="/portal/tunnels">"#),
            "revoke freed a slot -> the real create form is enabled again: {after_revoke_html}"
        );

        // And creation through that now-enabled form succeeds.
        assert_eq!(
            post_form(&app, "/portal/tunnels", "alice", "name=replacement").await,
            StatusCode::SEE_OTHER,
            "the freed slot really accepts a new tunnel"
        );
        assert_eq!(tunnels.list_for_subject("alice").unwrap().len(), 2, "back to 2 real owned tunnel rows");
    }

    /// scimbe's live feedback (2026-08-31): each tunnel card's detail should be
    /// collapsible, starting collapsed, plus one toggle to expand/collapse all at
    /// once. Native `<details>` gives per-card collapse with zero JS; this checks
    /// the page actually renders that (not a flat `<div class="row">` any more)
    /// and starts with no `open` attribute -- and that the all-toggle button and
    /// its script are present and reference the right class.
    #[tokio::test]
    async fn tunnel_cards_are_collapsible_and_start_collapsed_with_an_expand_all_toggle() {
        let app = test_app();
        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK); // auto-provision #1
        let (_, html) = get(&app, "/portal/tunnels", Some("alice")).await;

        assert!(html.contains(r#"<details class="tunnel-details">"#), "card body is a <details>: {html}");
        // "starts collapsed" == no `open` attribute anywhere on a tunnel-details
        // element -- <details> is closed by default without one, so ABSENCE is
        // the assertion, not a literal "closed" marker.
        assert!(
            !html.contains(r#"<details class="tunnel-details" open>"#) && !html.contains(r#"open class="tunnel-details""#),
            "no card should render pre-opened: {html}"
        );
        assert!(html.contains(r#"<summary class="row">"#), "the always-visible header is the <summary>: {html}");

        assert!(html.contains(r#"id="toggleAllTunnels""#), "an expand/collapse-all control exists: {html}");
        assert!(html.contains("Expand all"), "starts labeled for its next action (expand, since all start closed)");
        assert!(
            html.matches(".tunnel-details").count() >= 2,
            "the toggle's own script must target the same .tunnel-details class the cards use, not a stale/different selector: {html}"
        );
    }

    #[tokio::test]
    async fn tunnels_page_shows_getting_started_steps() {
        // #69 T69.2: after creating a tunnel a first-time customer lands back on the
        // list with no idea what to do next. A "Next steps" walkthrough must be
        // present, and it must make the critical create->install->run-on-the-origin
        // distinction (run the one-liner on the machine you want to expose, not the
        // browsing device) explicit. Frozen so the walkthrough can't silently vanish.
        let app = test_app();
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Next steps"), "a next-steps walkthrough is shown");
        assert!(html.contains("<ol class=\"steps\">"), "rendered as ordered steps");
        assert!(html.contains("Install"), "step references the Install action");
        assert!(
            html.contains("machine you want to expose"),
            "explains the one-liner runs on the origin, not the browsing device"
        );
    }

    #[tokio::test]
    async fn tunnels_page_shows_the_cert_tier_badge_and_the_private_key_disclosure_while_gelb() {
        // #233: a customer must see their subdomain's Rot/Gelb/Grün status, and
        // while Gelb specifically, a persistent (not one-time) disclosure that
        // the operator holds this certificate's private key.
        let (app, tunnels) = test_app_with_tunnels();
        // Seed the tunnel directly with a hostname (no DNS backend configured
        // in this harness, so the page's own auto-provision wouldn't assign one).
        let hostname = "site-abc.example.com".to_string();
        tunnels.create("alice", "site", Some(&hostname)).unwrap().created().expect("hostname is free in this test");

        // Rot (freshly created, not yet queued): the badge shows, no disclosure.
        let (_, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(html.contains("Rot"), "shows the Rot badge: {html}");
        assert!(!html.contains("privaten Schlüssel"), "no disclosure needed while Rot");

        // Gelb, queued (not yet offered): disclosure IS shown.
        tunnels.enter_gelb_queue(&hostname, 100).unwrap();
        let (_, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(html.contains("Gelb"), "shows the Gelb badge");
        assert!(html.contains("privaten Schlüssel"), "persistent disclosure while Gelb: {html}");

        // Gelb, offered: the claim-deadline note appears too.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        tunnels.offer_claim(&hostname, "letsencrypt", now, now + 3600).unwrap();
        let (_, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(html.contains("Zeit"), "shows a claim-window time note: {html}");
        assert!(html.contains("privaten Schlüssel"), "disclosure still shown while offered");

        // Gruen: no disclosure, no reclaim form.
        tunnels.record_issuance_complete(&hostname, "example.com", now).unwrap();
        let (_, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(html.contains("Grün"), "shows the Grün badge");
        assert!(!html.contains("privaten Schlüssel"), "no disclosure once Grün");
        assert!(!html.contains("reclaim-cert-slot"), "no reclaim action once Grün");
    }

    #[tokio::test]
    async fn reclaim_cert_slot_only_reenters_the_queue_from_lapsed_and_only_for_the_owner() {
        // #233/#758: re-request must (a) require ownership, (b) be a no-op unless
        // the hostname is actually `lapsed` (a state nothing produces anymore since
        // #758's auto-requeue, but a pre-existing/legacy row could still carry --
        // simulated directly here), and (c) land the hostname back at the queue's
        // back (fresh queued_at), never restoring its old position.
        let (app, tunnels) = test_app_with_tunnels();
        let alice_hostname = "alice-site.example.com".to_string();
        let alice_id = tunnels.create("alice", "site", Some(&alice_hostname)).unwrap().created().expect("hostname is free in this test").id;

        // Not lapsed yet (still rot) -> reclaim is a no-op, still rot.
        let status = post_form(&app, &format!("/portal/tunnels/{alice_id}/reclaim-cert-slot"), "alice", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER, "redirects back regardless");
        assert_eq!(tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().status, "rot");

        // Queue it, offer it, let it lapse -- #758: this now auto-requeues, so
        // reclaim-cert-slot on it is correctly a no-op (nothing to reclaim).
        tunnels.enter_gelb_queue(&alice_hostname, 100).unwrap();
        tunnels.offer_claim(&alice_hostname, "letsencrypt", 100, 200).unwrap();
        tunnels.lapse_expired_claims(300).unwrap();
        assert_eq!(
            tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().claim_state,
            "none",
            "auto-requeued by the sweep, not left dead-ended at 'lapsed'"
        );
        post_form(&app, &format!("/portal/tunnels/{alice_id}/reclaim-cert-slot"), "alice", "").await;
        assert_eq!(
            tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().claim_state,
            "none",
            "reclaiming an already-requeued tunnel is a harmless no-op"
        );

        // Simulate a legacy 'lapsed' row (nothing produces this state anymore, but an
        // older database or a row from before this migration could still carry one) --
        // owner-scoping and the queue-position-reset behavior must still both hold.
        tunnels
            .set_lapsed_for_test(&alice_hostname)
            .expect("test-only direct SQL to simulate a legacy lapsed row");

        // A stranger cannot reclaim alice's tunnel.
        let _ = get(&app, "/portal/tunnels", Some("bob")).await; // provisions bob's own tunnel
        post_form(&app, &format!("/portal/tunnels/{alice_id}/reclaim-cert-slot"), "bob", "").await;
        assert_eq!(
            tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().claim_state,
            "lapsed",
            "bob cannot reclaim alice's slot"
        );

        // Alice reclaims her own -> back to none/gelb, queued_at reset.
        post_form(&app, &format!("/portal/tunnels/{alice_id}/reclaim-cert-slot"), "alice", "").await;
        let a = tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap();
        assert_eq!(a.claim_state, "none");
        assert_eq!(a.status, "gelb");
    }

    #[tokio::test]
    async fn cert_claim_opt_out_route_is_owner_scoped_and_removes_the_tunnel_from_the_gelb_queue() {
        // #758: available to every plan (no gate, unlike tunnel-sharing) -- toggling
        // it must (a) require ownership, (b) actually take the hostname out of the
        // FIFO the acme_broker sweep pulls from, and (c) be reflected back in
        // cert_admission_for_hostname so the portal page renders the right state.
        let (app, tunnels) = test_app_with_tunnels();
        let alice_hostname = "alice-site.example.com".to_string();
        let alice_id = tunnels.create("alice", "site", Some(&alice_hostname)).unwrap().created().expect("hostname is free in this test").id;
        tunnels.enter_gelb_queue(&alice_hostname, 100).unwrap();
        assert!(tunnels.gelb_queue_fifo().unwrap().contains(&alice_hostname));

        // A stranger cannot opt bob's version of alice's tunnel out.
        let _ = get(&app, "/portal/tunnels", Some("bob")).await; // provisions bob's own tunnel
        post_form(&app, &format!("/portal/tunnels/{alice_id}/cert-claim-opt-out"), "bob", "enabled=1").await;
        assert!(
            !tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().cert_claim_opt_out,
            "bob cannot opt alice's tunnel out"
        );

        // Alice opts her own tunnel out -> excluded from the queue, no queue_position.
        let status = post_form(&app, &format!("/portal/tunnels/{alice_id}/cert-claim-opt-out"), "alice", "enabled=1").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let a = tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap();
        assert!(a.cert_claim_opt_out);
        assert_eq!(a.queue_position, None, "opted-out tunnels never show a queue position");
        assert!(!tunnels.gelb_queue_fifo().unwrap().contains(&alice_hostname), "excluded from the FIFO");

        // Unchecking the box (no `enabled` field at all) turns it back off.
        post_form(&app, &format!("/portal/tunnels/{alice_id}/cert-claim-opt-out"), "alice", "").await;
        assert!(!tunnels.cert_admission_for_hostname(&alice_hostname).unwrap().unwrap().cert_claim_opt_out);
        assert!(tunnels.gelb_queue_fifo().unwrap().contains(&alice_hostname), "back in the FIFO");
    }

    #[tokio::test]
    async fn delete_tunnel_propagates_the_revoke_to_the_edge() {
        // #27 RB4b: revoking a tunnel POSTs the edge admin revoke endpoint with
        // the tunnel's routing token + admin auth, so the live tunnel is torn down.
        use axum::extract::State as AxState;
        use axum::http::HeaderMap as AxHeaderMap;
        use std::sync::Mutex;

        let received: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
        let mock = Router::new()
            .route(
                // #936: the token arrives in `x-ct-routing-token`; this mock has NO `:token` path route.
                "/admin/revoke",
                post(
                    |AxState(rec): AxState<Arc<Mutex<Option<(String, String)>>>>,
                     headers: AxHeaderMap| async move {
                        let token = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let auth = headers
                            .get("x-ct-admin-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *rec.lock().unwrap() = Some((token, auth));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(received.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let created = tunnels.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");
        // Pre-seed an edge_mesh ownership record, as authorize_hostname would have
        // written when the tunnel was created -- revoke must clean it up too.
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        mesh_store
            .record_ownership(&created.routing_token, None, "test-edge", 0)
            .unwrap();
        let edge_mesh = EdgeMeshHandle::new(mesh_store.clone(), Arc::from("test-edge"));
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            None,
            None,
            None, // oidc_issuer (test)
            edge_mesh,
            None,
        );

        let status = post_form(&app, &format!("/portal/tunnels/{}/delete", created.id), "alice", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let got = received.lock().unwrap().clone().expect("edge revoke was called");
        assert_eq!(got.0, created.routing_token, "revoked the tunnel's routing token");
        assert_eq!(got.1, "edge-secret", "carried the admin auth header");
        assert!(tunnels.list_for_subject("alice").unwrap().is_empty(), "tunnel removed");
        assert!(
            mesh_store.lookup_by_token(&created.routing_token).unwrap().is_none(),
            "edge_mesh ownership record forgotten on revoke"
        );
    }

    #[tokio::test]
    async fn auto_provisioned_tunnel_with_a_hostname_authorizes_it_at_the_edge() {
        // #23 BP4b-c (updated for the Standard-tier auto-provision policy, #226):
        // the tunnel's auto-assigned (not user-chosen) hostname still authorizes
        // (host -> token) at the edge so the agent's 'H' bind is accepted under
        // required auth.
        use axum::extract::{Path as AxPath, State as AxState};
        use axum::http::{HeaderMap as AxHeaderMap, Uri as AxUri};
        use std::sync::Mutex;

        // A Vec, not a single slot: the happy path now hits this endpoint twice
        // (the plain authorize, then the #233 synchronous Rot->Gelb channel-tier
        // push) -- a single slot would silently only keep the last one.
        // #666: mounts the `:host`-only header-form route -- `authorize_hostname` (the
        // real caller) forwards the routing token via `x-ct-routing-token` now, not the
        // URL path.
        let received: Arc<Mutex<Vec<(String, String, String, Option<String>)>>> = Arc::new(Mutex::new(Vec::new()));
        let mock = Router::new()
            .route(
                "/admin/authorize-host/:host",
                post(
                    |AxState(rec): AxState<Arc<Mutex<Vec<(String, String, String, Option<String>)>>>>,
                     headers: AxHeaderMap,
                     uri: AxUri,
                     AxPath(host): AxPath<String>| async move {
                        let auth = headers
                            .get("x-ct-admin-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let token = headers
                            .get("x-ct-routing-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        rec.lock().unwrap().push((token, host, auth, uri.query().map(str::to_string)));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(received.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let desec = ct_dns::provider::DesecClient::from_lookup(|k| match k {
            "DESEC_TOKEN" => Some("t".into()),
            "DESEC_DOMAIN" => Some("bunsenbrenner.org".into()),
            _ => None,
        })
        .unwrap();
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        // lookup_by_token/lookup_by_host join against mesh_edges, so the owning edge must
        // have heartbeated at least once to be resolvable (mirrors persistent_control_plane_router's
        // boot-time self-heartbeat for the real deployment).
        // #285: the heartbeat must also be recent (within OWNERSHIP_LIVENESS_SECS), not just present.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        mesh_store.heartbeat("primary", "test", None, now).unwrap();
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            Some((desec, "1.2.3.4".to_string())),
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(mesh_store.clone(), Arc::from("primary")),
            None,
        );

        // Viewing the tunnels page auto-provisions the one Standard-tier tunnel.
        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK);

        let tunnel = &tunnels.list_for_subject("alice").unwrap()[0];
        let expected_host = tunnel.hostname.clone().expect("auto-assigned a hostname");
        assert!(
            expected_host.starts_with("site-") && expected_host.ends_with(".bunsenbrenner.org"),
            "auto-assigned from the tunnel name + account suffix, not user-chosen: {expected_host}"
        );
        // The displayed/stored name matches the hostname's own label, not the
        // bare "site" every account would otherwise show identically.
        assert_ne!(tunnel.name, "site", "the tunnel's name is account-unique, not the literal default");
        assert_eq!(
            Some(tunnel.name.as_str()),
            expected_host.split('.').next(),
            "the stored name is exactly the hostname's first label"
        );

        // The edge received authorize-host with this tunnel's routing token + auth.
        let calls = received.lock().unwrap().clone();
        let (token, host, auth, _) = calls.first().cloned().expect("edge authorize called");
        assert_eq!(token, tunnel.routing_token, "authorizes the tunnel's routing token");
        assert_eq!(host, expected_host);
        assert_eq!(auth, "edge-secret");

        // edge_mesh Phase 0: a successful edge-authorize records this deployment's
        // local edge as the owner of the tunnel's (token, hostname) pair.
        let (owner_id, _) = mesh_store
            .lookup_by_token(&tunnel.routing_token)
            .unwrap()
            .expect("ownership recorded after a successful edge authorize");
        assert_eq!(owner_id, "primary");
        assert_eq!(
            mesh_store.lookup_by_host(&expected_host).unwrap().map(|(id, _)| id),
            Some("primary".to_string()),
            "resolvable by hostname too"
        );

        // #233: Rot -> Gelb must happen synchronously right here, not only on
        // the next (up-to-60s) admission-loop tick -- this is exactly the bug
        // the user caught live ("why does Rot->Gelb take up to two minutes").
        assert!(
            tunnels.gelb_hostnames().unwrap().contains(&expected_host),
            "hostname enters the Gelb queue synchronously on the happy path, not after a sweep tick"
        );
        let gelb_push = calls
            .iter()
            .find(|(_, h, _, q)| h == &expected_host && q.as_deref() == Some("channel_tier=gelb"))
            .expect("a second authorize-host call pushed channel_tier=gelb synchronously");
        assert_eq!(gelb_push.0, tunnel.routing_token);
        assert_eq!(gelb_push.2, "edge-secret");
    }

    #[tokio::test]
    async fn tunnels_page_shows_live_connection_status_from_the_edge_248() {
        // Monitoring feature v1 (2026-08-01): the portal queries the edge's
        // GET /admin/tunnel-status/:token for the caller's own tunnel and renders a
        // Connected/Not-connected badge -- best-effort (the page must still render
        // if the edge call fails), and must never be shown for a tunnel the caller
        // doesn't own (implicitly covered: tunnels_page only ever queries the
        // caller's own routing_token).
        use axum::extract::State as AxState;
        use axum::http::HeaderMap as AxHeaderMap;
        use std::sync::atomic::{AtomicBool, Ordering};

        let seen_token: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let connected = Arc::new(AtomicBool::new(true));
        let seen = seen_token.clone();
        let conn = connected.clone();
        let mock = Router::new()
            .route("/admin/authorize-host/:host", post(|| async { StatusCode::OK }))
            .route(
                // #936: token in `x-ct-routing-token`; no `:token` path route on this mock.
                "/admin/tunnel-status",
                axum::routing::get(move |AxState(_): AxState<()>, headers: AxHeaderMap| {
                    let seen = seen.clone();
                    let conn = conn.clone();
                    async move {
                        assert_eq!(
                            headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()),
                            Some("edge-secret"),
                            "the portal must authenticate this call the same way as every other edge-admin call"
                        );
                        let token = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        *seen.lock().unwrap() = Some(token);
                        Json(serde_json::json!({
                            "connected": conn.load(Ordering::SeqCst),
                            "registrations": 1,
                            "bytes_received": 2048,
                            "bytes_sent": 1024,
                        }))
                    }
                }),
            )
            .with_state(());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap()), Arc::from("primary")),
            None,
        );

        // Connected -> the green badge, and the edge was queried with this exact
        // tunnel's routing token (server-side only, never rendered itself).
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Connected"), "shows the connected badge");
        assert!(html.contains("2.0 KB"), "shows bytes received, human-formatted: {html}");
        assert!(html.contains("1.0 KB"), "shows bytes sent, human-formatted: {html}");
        let tunnel = &tunnels.list_for_subject("alice").unwrap()[0];
        assert_eq!(seen_token.lock().unwrap().as_deref(), Some(tunnel.routing_token.as_str()));
        assert!(!html.contains(&tunnel.routing_token), "the raw routing token itself is never rendered");

        // Not connected -> the different badge, not a page failure.
        connected.store(false, Ordering::SeqCst);
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Not connected"));
    }

    #[tokio::test]
    async fn tunnels_page_renders_fine_when_edge_admin_is_unconfigured_248() {
        // Best-effort per tunnels_page's own established tolerance (#233's admission
        // lookup has the same posture): no edge_admin configured -> no status badge,
        // but the page must still render successfully, not error out.
        let app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None, // no edge_admin
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap()), Arc::from("primary")),
            None,
        );
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Connected") && !html.contains("Not connected"));
    }

    #[tokio::test]
    async fn admin_provision_tunnel_requires_the_admin_token_and_creates_a_custom_hostname() {
        // Operator-only escape hatch for a vanity hostname the Standard tier's
        // auto-assign would never produce -- proves it's gated, actually creates
        // the requested hostname verbatim (not a "site-<suffix>" auto name), and
        // runs the same edge-authorize side effect as the self-service path.
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x77u8; 32];

        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(mesh_store, Arc::from("primary")),
            Some(secret),
        );

        let body = r#"{"subject":"flappy-demo-maintainer","name":"flappy-demo","hostname":"flappy-demo.bunsenbrenner.org"}"#;
        let post_provision = |token_header: Option<String>| {
            let app = app.clone();
            let mut req = Request::post("/admin/provision-tunnel").header("content-type", "application/json");
            if let Some(t) = token_header {
                req = req.header("x-ct-admin-token", t);
            }
            let req = req.body(Body::from(body)).unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };

        assert_eq!(
            post_provision(None).await.status(),
            StatusCode::UNAUTHORIZED,
            "no token -> refused"
        );
        assert_eq!(
            post_provision(Some(hex(&[0x11u8; 32]))).await.status(),
            StatusCode::UNAUTHORIZED,
            "wrong token -> refused"
        );

        let resp = post_provision(Some(hex(&secret))).await;
        assert_eq!(resp.status(), StatusCode::OK, "correct admin token -> provisions");
        let respbody = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&respbody).unwrap();
        assert_eq!(parsed["hostname"], "flappy-demo.bunsenbrenner.org", "the EXACT requested hostname, not auto-assigned");
        let routing_token = parsed["routing_token"].as_str().unwrap().to_string();

        let created = &tunnels.list_for_subject("flappy-demo-maintainer").unwrap()[0];
        assert_eq!(created.hostname.as_deref(), Some("flappy-demo.bunsenbrenner.org"));
        assert_eq!(created.routing_token, routing_token);
    }

    #[tokio::test]
    async fn admin_transfer_tunnel_is_gated_moves_the_tunnel_and_audits_both_subjects() {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x55u8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let build = |admin: Option<[u8; 32]>| {
            portal_api_router_with_verifier(
                KEY,
                ledger.clone(),
                tunnels.clone(),
                Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
                Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
                "https://portal.example",
                None,
                None,
                None,
                None,
                test_edge_mesh(),
                admin,
                None,
                Some(audit.clone()),
                None,
                Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            )
        };
        let app = build(Some(secret));
        let t = tunnels.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();
        tunnels.enable_badge("alice", &t.id).unwrap().unwrap();
        tunnels.upsert_alert("alice", &t.id, "https://hooks.example.org/x", 300, 1).unwrap();
        ledger.account_for_subject("bob").unwrap(); // bob has logged in once

        let post = |app: Router, id: String, token: Option<String>, body: String| async move {
            let mut req = Request::post(format!("/admin/tunnels/{id}/transfer")).header("content-type", "application/json");
            if let Some(t) = token {
                req = req.header("x-ct-admin-token", t);
            }
            let resp = app.oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&bytes).to_string())
        };
        let ok_body = r#"{"from_subject":"alice","to_subject":"bob"}"#.to_string();

        // Auth: no token / wrong token -> 401; admin route unconfigured -> 404.
        assert_eq!(post(app.clone(), t.id.clone(), None, ok_body.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(app.clone(), t.id.clone(), Some(hex(&[1u8; 32])), ok_body.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(build(None), t.id.clone(), Some(hex(&secret)), ok_body.clone()).await.0, StatusCode::NOT_FOUND);
        assert!(tunnels.owns("alice", &t.id).unwrap(), "refused calls changed nothing");

        // Auth runs BEFORE the body is parsed: unauthenticated callers never see 415/422,
        // whatever they send (no content-type, garbage, empty) -- on every admin route.
        for path in [
            format!("/admin/tunnels/{}/transfer", t.id),
            "/admin/accounts/bob/max-tunnels".to_string(),
            "/admin/accounts/bob/max-channels".to_string(),
            "/admin/provision-tunnel".to_string(),
        ] {
            for (body, ctype) in [("garbage", None), ("{}", None), ("", Some("application/json")), ("not json", Some("text/plain"))] {
                for (token, want) in [(None, StatusCode::UNAUTHORIZED), (Some(hex(&[1u8; 32])), StatusCode::UNAUTHORIZED)] {
                    let mut req = Request::post(&path);
                    if let Some(c) = ctype {
                        req = req.header("content-type", c);
                    }
                    if let Some(t) = token {
                        req = req.header("x-ct-admin-token", t);
                    }
                    let resp = app.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
                    assert_eq!(resp.status(), want, "{path} body={body:?}");
                }
            }
        }
        // Authenticated but malformed body -> 400 (not an extractor 415/422).
        let bad = Request::post(format!("/admin/tunnels/{}/transfer", t.id))
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from("garbage"))
            .unwrap();
        assert_eq!(app.clone().oneshot(bad).await.unwrap().status(), StatusCode::BAD_REQUEST);

        let tok = Some(hex(&secret));
        // Validation / refusals.
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), r#"{"from_subject":"alice","to_email":"b@x.org"}"#.into()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), r#"{"from_subject":"alice"}"#.into()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), r#"{"from_subject":"alice","to_subject":"alice"}"#.into()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), r#"{"from_subject":"alice","to_subject":"never-logged-in"}"#.into()).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), r#"{"from_subject":"mallory","to_subject":"bob"}"#.into()).await.0, StatusCode::CONFLICT);
        assert_eq!(post(app.clone(), "nope".into(), tok.clone(), ok_body.clone()).await.0, StatusCode::NOT_FOUND);
        assert!(audit.recent(10).unwrap().is_empty(), "no audit entry for refused calls");
        assert!(tunnels.owns("alice", &t.id).unwrap());

        // Happy path.
        let long = format!(r#"{{"from_subject":"alice","to_subject":"bob","reason":"{}"}}"#, "x".repeat(201));
        assert_eq!(post(app.clone(), t.id.clone(), tok.clone(), long).await.0, StatusCode::BAD_REQUEST);
        let with_reason = r#"{"from_subject":"alice","to_subject":"bob","reason":"Konto-Umzug 2026-10"}"#.to_string();
        let (status, body) = post(app.clone(), t.id.clone(), tok.clone(), with_reason).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(audit.recent(10).unwrap().iter().all(|e| e.detail.as_deref().unwrap_or("").contains("Konto-Umzug 2026-10")), "reason in both audit entries");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["already_transferred"], false);
        assert_eq!(v["hostname"], "demo.example.org");
        assert!(!body.contains(&t.routing_token), "the routing token is never echoed");
        assert_eq!(tunnels.list_for_subject("bob").unwrap()[0].routing_token, t.routing_token);
        assert!(tunnels.list_for_subject("alice").unwrap().is_empty());
        assert!(tunnels.alert_for("bob", &t.id).unwrap().is_some());
        assert!(tunnels.badge_public_id("bob", &t.id).unwrap().is_some());

        // The portal of both accounts reflects it on the very next request (no cache).
        let (_, alice_html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert!(!alice_html.contains("demo.example.org"));
        let (_, bob_html) = get(&app, "/portal/tunnels", Some("bob")).await;
        assert!(bob_html.contains("demo.example.org"));

        // Audit: one entry per subject.
        let entries = audit.recent(10).unwrap();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert!(entries.iter().all(|e| e.action == "tunnel_transferred"));
        let targets: Vec<_> = entries.iter().filter_map(|e| e.target.clone()).collect();
        assert!(targets.contains(&"alice".to_string()) && targets.contains(&"bob".to_string()));

        // Idempotent repeat: 200, flagged, no new audit rows; a stale different move is 409.
        let (status, body) = post(app.clone(), t.id.clone(), tok.clone(), ok_body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["already_transferred"], true);
        assert_eq!(audit.recent(10).unwrap().len(), 2);
        assert_eq!(post(app.clone(), t.id.clone(), tok, r#"{"from_subject":"alice","to_subject":"bob2"}"#.into()).await.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn admin_transfer_channel_is_gated_moves_ownership_and_audits_both_subjects() {
        use crate::oidc::OidcVerifierHandle;
        use crate::storage::SqliteChannelStore;
        use ed25519_dalek::{Signer, SigningKey};
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x56u8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let build = |admin: Option<[u8; 32]>| {
            portal_api_router_with_verifier(
                KEY,
                ledger.clone(),
                Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
                Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
                Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
                "https://portal.example",
                None,
                None,
                None,
                None,
                test_edge_mesh(),
                admin,
                None,
                Some(audit.clone()),
                None,
                channels.clone(),
            )
        };
        let app = build(Some(secret));
        // The member-facing /me/channels API on the SAME store and session key.
        let me = crate::service::authed_channel_router(
            channels.clone(),
            OidcVerifierHandle::new(None),
            Arc::from(KEY),
            ledger.clone(),
            None,
        );
        let me_req = |method: &str, path: String, subject: &str, body: Option<String>| {
            let req = Request::builder().method(method).uri(path).header("cookie", session_header(subject));
            let req = if body.is_some() { req.header("content-type", "application/json") } else { req };
            me.clone().oneshot(req.body(Body::from(body.unwrap_or_default())).unwrap())
        };

        let ch = "c7".repeat(32);
        let chan = ct_common::channel::ChannelId(ct_common::hex::decode_32(&ch).unwrap());
        let op = [0x19u8; 32];
        assert!(channels.register_channel(&chan, &op, "alice").unwrap());
        let sk = SigningKey::from_bytes(&[0x3au8; 32]);
        let holder = sk.verifying_key().to_bytes();
        let existing_att = sk.sign(&ct_common::channel::member_noise_attest_bytes(&chan, &holder, &[0x6fu8; 32])).to_bytes();
        assert!(channels.add_member(&chan, "alice", &holder, &[0x6fu8; 32], &existing_att).unwrap());
        ledger.account_for_subject("bob").unwrap(); // bob has logged in once

        let post = |app: Router, ch: String, token: Option<String>, body: String| async move {
            let mut req = Request::post(format!("/admin/channels/{ch}/transfer")).header("content-type", "application/json");
            if let Some(t) = token {
                req = req.header("x-ct-admin-token", t);
            }
            let resp = app.oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&bytes).to_string())
        };
        let ok_body = r#"{"from_subject":"alice","to_subject":"bob"}"#.to_string();

        // Auth: no token / wrong token -> 401; admin route unconfigured -> 404.
        assert_eq!(post(app.clone(), ch.clone(), None, ok_body.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(app.clone(), ch.clone(), Some(hex(&[1u8; 32])), ok_body.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(build(None), ch.clone(), Some(hex(&secret)), ok_body.clone()).await.0, StatusCode::NOT_FOUND);
        // Auth runs BEFORE the body is parsed: garbage / empty / wrong content-type -> still 401.
        for (body, ctype) in [("garbage", None), ("{}", None), ("", Some("application/json")), ("not json", Some("text/plain"))] {
            for token in [None, Some(hex(&[1u8; 32]))] {
                let mut req = Request::post(format!("/admin/channels/{ch}/transfer"));
                if let Some(c) = ctype {
                    req = req.header("content-type", c);
                }
                if let Some(t) = token {
                    req = req.header("x-ct-admin-token", t);
                }
                let resp = app.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "body={body:?}");
            }
        }
        assert_eq!(channels.channel_owner(&chan).unwrap().as_deref(), Some("alice"), "refused calls changed nothing");

        let tok = Some(hex(&secret));
        // Validation / refusals.
        let bad = Request::post(format!("/admin/channels/{ch}/transfer"))
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from("garbage"))
            .unwrap();
        assert_eq!(app.clone().oneshot(bad).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), ch.clone(), tok.clone(), r#"{"from_subject":"alice"}"#.into()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), ch.clone(), tok.clone(), r#"{"from_subject":"alice","to_subject":"alice"}"#.into()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), "zz".into(), tok.clone(), ok_body.clone()).await.0, StatusCode::BAD_REQUEST);
        let long = format!(r#"{{"from_subject":"alice","to_subject":"bob","reason":"{}"}}"#, "x".repeat(201));
        assert_eq!(post(app.clone(), ch.clone(), tok.clone(), long).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(app.clone(), ch.clone(), tok.clone(), r#"{"from_subject":"alice","to_subject":"never-logged-in"}"#.into()).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(post(app.clone(), ch.clone(), tok.clone(), r#"{"from_subject":"mallory","to_subject":"bob"}"#.into()).await.0, StatusCode::CONFLICT);
        assert_eq!(post(app.clone(), "ab".repeat(32), tok.clone(), ok_body.clone()).await.0, StatusCode::NOT_FOUND);
        assert!(audit.recent(10).unwrap().is_empty(), "no audit entry for refused calls");
        assert_eq!(channels.channel_owner(&chan).unwrap().as_deref(), Some("alice"));

        // Before: alice owns (200 on members list), bob is refused.
        assert_eq!(me_req("GET", format!("/me/channels/{ch}/members"), "alice", None).await.unwrap().status(), StatusCode::OK);
        assert_eq!(me_req("GET", format!("/me/channels/{ch}/members"), "bob", None).await.unwrap().status(), StatusCode::FORBIDDEN);

        // Happy path.
        let with_reason = r#"{"from_subject":"alice","to_subject":"bob","reason":"Konto-Umzug 2026-10"}"#.to_string();
        let (status, body) = post(app.clone(), ch.clone(), tok.clone(), with_reason).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["already_transferred"], false);
        assert_eq!(v["member_count"], 1);
        assert_eq!(v["target_owned_after"], 1);
        assert_eq!(channels.operator_pubkey(&chan).unwrap(), Some(op), "operator key unchanged");
        assert_eq!(channels.authorize_holder(&chan, &holder).unwrap(), Some(op), "existing member still admitted");

        // New owner lists and adds members; old owner is locked out (403).
        let list = me_req("GET", format!("/me/channels/{ch}/members"), "bob", None).await.unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let listed: serde_json::Value = serde_json::from_slice(&to_bytes(list.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(listed["members"].as_array().unwrap().len(), 1, "existing member untouched");
        assert_eq!(listed["members"][0]["holder"], hex(&holder));
        let sk2 = SigningKey::from_bytes(&[0x3bu8; 32]);
        let h2 = sk2.verifying_key().to_bytes();
        let nk2 = [0x70u8; 32];
        let att2 = sk2.sign(&ct_common::channel::member_noise_attest_bytes(&chan, &h2, &nk2)).to_bytes();
        let add_body = format!(r#"{{"holder":"{}","noise_pubkey":"{}","noise_attestation":"{}"}}"#, hex(&h2), hex(&nk2), att2.iter().map(|x| format!("{x:02x}")).collect::<String>());
        assert_eq!(me_req("POST", format!("/me/channels/{ch}/members"), "alice", Some(add_body.clone())).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(me_req("GET", format!("/me/channels/{ch}/members"), "alice", None).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(me_req("POST", format!("/me/channels/{ch}/members"), "bob", Some(add_body)).await.unwrap().status(), StatusCode::OK);
        assert_eq!(channels.members_of(&chan, "bob").unwrap().map(|m| m.len()), Some(2));
        let mine = me_req("GET", "/me/channels".into(), "bob", None).await.unwrap();
        let mine: serde_json::Value = serde_json::from_slice(&to_bytes(mine.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(mine["channels"], serde_json::json!([ch]));

        // Audit: one entry per subject, with the reason.
        let entries = audit.recent(10).unwrap();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert!(entries.iter().all(|e| e.action == "channel_transferred"));
        assert!(entries.iter().all(|e| e.detail.as_deref().unwrap_or("").contains("Konto-Umzug 2026-10")));
        let targets: Vec<_> = entries.iter().filter_map(|e| e.target.clone()).collect();
        assert!(targets.contains(&"alice".to_string()) && targets.contains(&"bob".to_string()));

        // Idempotent repeat: 200, flagged, no new audit rows; a stale different move is 409.
        let (status, body) = post(app.clone(), ch.clone(), tok.clone(), ok_body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["already_transferred"], true);
        assert_eq!(audit.recent(10).unwrap().len(), 2);
        assert_eq!(post(app.clone(), ch.clone(), tok, r#"{"from_subject":"alice","to_subject":"bob2"}"#.into()).await.0, StatusCode::CONFLICT);
    }

    /// ADR-0025 "flag needs an enforcer" fail-first proof: a hostname an admin
    /// has disabled must never reach the edge's authorize-host call, even via
    /// the operator-only `admin_provision_tunnel` escape hatch -- the row
    /// still gets CREATED (disabling a hostname doesn't retroactively forbid
    /// naming it), but `authorize_hostname`'s edge push must be skipped.
    /// Without the `is_hostname_disabled` check in `authorize_hostname`, this
    /// test fails: the mock endpoint receives the call.
    #[tokio::test]
    async fn admin_provision_tunnel_never_authorizes_a_disabled_hostname_at_the_edge() {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x77u8; 32];
        let host = "blocked.bunsenbrenner.org";

        let received = Arc::new(std::sync::Mutex::new(0u32));
        let mock = Router::new()
            .route(
                "/admin/authorize-host/:host",
                post({
                    let received = received.clone();
                    move || {
                        let received = received.clone();
                        async move {
                            *received.lock().unwrap() += 1;
                            StatusCode::OK
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.disable_hostname(host, "admin@example.com", 1000).unwrap();

        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(mesh_store, Arc::from("primary")),
            Some(secret),
        );

        let body = format!(r#"{{"subject":"someone","name":"blocked","hostname":"{host}"}}"#);
        let req = Request::post("/admin/provision-tunnel")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex(&secret))
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "the tunnel ROW is still created");

        assert_eq!(
            tunnels.list_for_subject("someone").unwrap()[0].hostname.as_deref(),
            Some(host),
            "disabling a hostname doesn't forbid naming a new tunnel with it"
        );
        assert_eq!(
            *received.lock().unwrap(),
            0,
            "authorize-host must NEVER be called at the edge for a disabled hostname"
        );
    }

    #[tokio::test]
    async fn admin_set_max_tunnels_unlocks_self_service_creation_for_one_specific_account() {
        // #214: remote asked to self-service-create MORE than the Standard
        // tier's one tunnel, for their own specific account, rather than the
        // operator running admin_provision_tunnel by hand for every additional
        // hostname. Proves: default stays 1 for everyone (existing behavior
        // unchanged), the admin route is gated the same way
        // admin_provision_tunnel already is, raising the limit targets ONLY
        // the named subject's account (a sibling account's own limit is
        // untouched), and the raised account can then really create a second
        // tunnel via the SAME customer-facing POST /portal/tunnels route
        // every Standard-tier account already uses -- no new/parallel
        // creation path.
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let secret = [0x88u8; 32];
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(mesh_store, Arc::from("primary")),
            Some(secret),
        );

        let remote = "remote-maintainer";
        let sibling = "someone-else";

        // First tunnel: succeeds for anyone (default limit 1, 0 owned so far).
        assert_eq!(post_form(&app, "/portal/tunnels", remote, "name=first").await, StatusCode::SEE_OTHER);
        // Second tunnel for the SAME account, still at the default limit: refused.
        assert_eq!(post_form(&app, "/portal/tunnels", remote, "name=second").await, StatusCode::FORBIDDEN);

        let set_max = |subject: &str, max: u32, token_header: Option<String>| {
            let app = app.clone();
            let mut req = Request::post(format!("/admin/accounts/{subject}/max-tunnels")).header("content-type", "application/json");
            if let Some(t) = token_header {
                req = req.header("x-ct-admin-token", t);
            }
            let req = req.body(Body::from(format!(r#"{{"max":{max}}}"#))).unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };

        // Gated the same way admin_provision_tunnel already is.
        assert_eq!(set_max(remote, 3, None).await.status(), StatusCode::UNAUTHORIZED, "no token -> refused");
        assert_eq!(set_max(remote, 3, Some(hex(&[0x11u8; 32]))).await.status(), StatusCode::UNAUTHORIZED, "wrong token -> refused");
        assert_eq!(set_max(remote, 3, Some(hex(&secret))).await.status(), StatusCode::OK);

        // Now the SAME account's second attempt succeeds (0->1 already owned,
        // 1 < 3), and a third also succeeds (2 < 3).
        assert_eq!(post_form(&app, "/portal/tunnels", remote, "name=second").await, StatusCode::SEE_OTHER, "raised limit unlocks a second tunnel");
        assert_eq!(post_form(&app, "/portal/tunnels", remote, "name=third").await, StatusCode::SEE_OTHER, "and a third, still under the raised limit of 3");
        assert_eq!(post_form(&app, "/portal/tunnels", remote, "name=fourth").await, StatusCode::FORBIDDEN, "the 4th hits the raised limit itself");

        // A sibling account's OWN limit is untouched -- still refused at 1.
        assert_eq!(post_form(&app, "/portal/tunnels", sibling, "name=first").await, StatusCode::SEE_OTHER);
        assert_eq!(post_form(&app, "/portal/tunnels", sibling, "name=second").await, StatusCode::FORBIDDEN, "sibling account was never raised");

        assert_eq!(tunnels.list_for_subject(remote).unwrap().len(), 3, "remote really owns 3 real tunnel rows, not just 3 successful responses");
    }

    // ===== ADR-0025 `/admin-ui/*` tests =====

    const SUPER_ADMIN: &str = "super@example.com";

    /// One app merging BOTH the self-service portal API and the `/admin-ui/*`
    /// router over the SAME `ledger`/`tunnels` `Arc`s -- exactly how
    /// `service.rs`'s `persistent_control_plane_router` wires them together in
    /// production, which matters for the blocked-account test below (the block
    /// action and the tunnel-creation attempt must observe the same storage).
    fn test_admin_ui_app() -> (
        Router,
        Arc<SqliteLedger>,
        Arc<SqliteTunnelStore>,
        Arc<crate::admin_identity::AdminIdentity>,
    ) {
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let bootstrap = Arc::new(SqliteBootstrap::open_in_memory().unwrap());
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let topologies = Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap());
        let networks = Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap());
        let pipelines = Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap());
        let admin_store = Arc::new(crate::storage::SqliteAdminStore::open_in_memory().unwrap());
        let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, SUPER_ADMIN));
        admin.ensure_super_admin_seeded().unwrap();
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());

        let portal_app = portal_api_router(
            KEY,
            ledger.clone(),
            tunnels.clone(),
            enrollment,
            bootstrap,
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
        );
        let admin_app = admin_ui_router(
            KEY,
            admin.clone(),
            audit,
            ledger.clone(),
            tunnels.clone(),
            channels,
            topologies,
            networks,
            pipelines, Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
            ObservabilityConfig::default(),
        );
        (portal_app.merge(admin_app), ledger, tunnels, admin)
    }

    async fn admin_ui_req(app: &Router, method: &str, path: &str, cookie: &str, json_body: Option<&str>) -> StatusCode {
        let mut b = Request::builder().method(method).uri(path).header("cookie", cookie);
        let body = match json_body {
            Some(j) => {
                b = b.header("content-type", "application/json");
                Body::from(j.to_string())
            }
            None => Body::empty(),
        };
        app.clone().oneshot(b.body(body).unwrap()).await.unwrap().status()
    }

    /// Every `/admin-ui/*` route must refuse a session that is verified (a real
    /// `email_verified` IdP assertion, per `admin_session_from_headers`) but not
    /// in the `admins` table -- `403`, not merely "not 200".
    #[tokio::test]
    async fn every_admin_ui_route_refuses_a_verified_but_non_admin_session_403() {
        let (app, ledger, _tunnels, _admin) = test_admin_ui_app();
        ledger.account_for_subject("kc-target").unwrap();
        let non_admin = session_header_with_email("kc-someone", "not-an-admin@example.com");

        let cases: &[(&str, &str, Option<&str>)] = &[
            ("POST", "/admin-ui/accounts/kc-target/credit", Some(r#"{"amount":10}"#)),
            ("POST", "/admin-ui/accounts/kc-target/block", None),
            ("POST", "/admin-ui/accounts/kc-target/unblock", None),
            ("POST", "/admin-ui/accounts/kc-target/delete", None),
            ("POST", "/admin-ui/accounts/kc-target/max-tunnels", Some(r#"{"max":3}"#)),
            ("GET", "/admin-ui/admins", None),
            ("POST", "/admin-ui/admins", Some(r#"{"email":"new@example.com"}"#)),
            ("DELETE", "/admin-ui/admins/someone@example.com", None),
            // ADR-0025 Decision 4/6: hostname disable/enable + domain onboarding + certs.
            ("POST", "/admin-ui/hostnames/blocked.example/disable", None),
            ("POST", "/admin-ui/hostnames/blocked.example/enable", None),
            ("GET", "/admin-ui/hostnames/disabled", None),
            ("GET", "/admin-ui/domains", None),
            ("POST", "/admin-ui/domains", Some(r#"{"zone":"example.org"}"#)),
            ("POST", "/admin-ui/domains/example.org/hostnames", Some(r#"{"subdomain":"app"}"#)),
            ("GET", "/admin-ui/certs", None),
            // ADR-0025 Decision 6: read-only observability.
            ("GET", "/admin-ui/traffic", None),
            ("GET", "/admin-ui/tunnels", None),
            ("GET", "/admin-ui/agents", None),
            ("GET", "/admin-ui/health", None),
        ];
        for (method, path, body) in cases {
            let status = admin_ui_req(&app, method, path, &non_admin, *body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} must 403 a verified non-admin session");
        }
    }

    /// No session at all -> `401` (distinct from the 403-for-verified-non-admin
    /// case above), on a representative route -- `admin_session_from_headers`'s
    /// own `401`-vs-`403` contract is exhaustively unit-tested in
    /// `admin_identity.rs`; this just proves the ROUTING actually reaches that
    /// same check rather than, say, redirecting like the self-service `/portal/*`
    /// routes do.
    #[tokio::test]
    async fn admin_ui_route_with_no_session_at_all_is_401_not_a_redirect() {
        let (app, ..) = test_admin_ui_app();
        let resp = app
            .oneshot(Request::post("/admin-ui/accounts/kc-target/block").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// Operator feedback (2026-08-26): host-system-info panel. `GET
    /// /admin-ui/system` must (a) gate like every other admin-identity route
    /// and (b) actually return real data from the host this test runs on --
    /// `host_info::collect`'s own unit tests already prove the /proc parsing
    /// in isolation; this proves the HTTP route wires it up correctly end to
    /// end (right status, right content type, a real positive CPU count).
    #[tokio::test]
    async fn admin_ui_system_requires_a_session_and_returns_real_host_data() {
        let (app, ..) = test_admin_ui_app();
        let resp = app
            .clone()
            .oneshot(Request::get("/admin-ui/system").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no session at all must be 401, matching every other JSON admin route");

        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "GET", "/admin-ui/system", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        let resp = app
            .oneshot(Request::get("/admin-ui/system").header("cookie", &super_session).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let info: crate::host_info::HostInfo = serde_json::from_slice(&body).expect("must be valid HostInfo JSON");
        assert!(info.cpu_count >= 1, "must report a real positive CPU count: {info:?}");
    }

    /// `admin_ui_add_admin`/`admin_ui_remove_admin` require the SUPER-admin
    /// specifically -- a regular (non-super) admin is an admin (passes
    /// `admin_ui_authed`) but must still be refused here, with the target admin
    /// row provably untouched.
    #[tokio::test]
    async fn admin_management_routes_refuse_a_regular_non_super_admin() {
        let (app, _ledger, _tunnels, admin) = test_admin_ui_app();
        admin.add_admin(SUPER_ADMIN, "regular-admin@example.com").unwrap();
        let regular = session_header_with_email("kc-regular", "regular-admin@example.com");

        let status = admin_ui_req(&app, "POST", "/admin-ui/admins", &regular, Some(r#"{"email":"third@example.com"}"#)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!admin.is_admin("third@example.com"), "the refused add must not have happened");

        let status = admin_ui_req(&app, "DELETE", "/admin-ui/admins/regular-admin@example.com", &regular, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(admin.is_admin("regular-admin@example.com"), "the refused remove must not have happened");
    }

    #[tokio::test]
    async fn super_admin_can_add_list_and_remove_a_regular_admin() {
        let (app, _ledger, _tunnels, admin) = test_admin_ui_app();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        let status = admin_ui_req(&app, "POST", "/admin-ui/admins", &super_session, Some(r#"{"email":"second@example.com"}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(admin.is_admin("second@example.com"));

        let resp = app
            .clone()
            .oneshot(
                Request::get("/admin-ui/admins")
                    .header("cookie", &super_session)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json.as_array().unwrap().iter().any(|r| r["email"] == "second@example.com"),
            "listing includes the newly added admin: {json}"
        );

        let status = admin_ui_req(&app, "DELETE", "/admin-ui/admins/second@example.com", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!admin.is_admin("second@example.com"));
    }

    #[tokio::test]
    async fn admin_ui_credit_route_credits_the_target_accounts_real_ledger_balance() {
        let (app, ledger, _tunnels, _admin) = test_admin_ui_app();
        let account = ledger.account_for_subject("kc-target").unwrap();
        assert_eq!(ledger.balance(&account).unwrap(), 0);

        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-target/credit", &super_session, Some(r#"{"amount":500}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ledger.balance(&account).unwrap(), 500, "the real durable ledger balance actually moved");
    }

    /// Operator feedback (2026-08-26): the Accounts page should show each
    /// subject's email (resolved live from Keycloak, see
    /// `ObservabilityConfig::keycloak_admin`'s doc) and be searchable by it.
    #[tokio::test]
    async fn admin_ui_accounts_page_shows_and_searches_by_email_when_keycloak_admin_is_configured() {
        use axum::extract::Path as AxPath;
        use axum::routing::{get, post};
        use axum::Json;

        async fn token() -> Json<serde_json::Value> {
            Json(serde_json::json!({ "access_token": "test-admin-token" }))
        }
        async fn user(AxPath(id): AxPath<String>) -> axum::response::Response {
            let email = match id.as_str() {
                "kc-alice" => Some("alice@example.com"),
                "kc-bob" => Some("bob@example.com"),
                _ => None,
            };
            match email {
                Some(e) => Json(serde_json::json!({ "id": id, "email": e })).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let kc_app = Router::new()
            .route("/realms/master/protocol/openid-connect/token", post(token))
            .route("/admin/realms/ct-demo/users/:id", get(user));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kc_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, kc_app).await.unwrap() });

        let admin_store = Arc::new(crate::storage::SqliteAdminStore::open_in_memory().unwrap());
        let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, SUPER_ADMIN));
        admin.ensure_super_admin_seeded().unwrap();
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        ledger.account_for_subject("kc-alice").unwrap();
        ledger.account_for_subject("kc-bob").unwrap();
        let app = admin_ui_router(
            KEY,
            admin,
            audit,
            ledger,
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()), Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
            ObservabilityConfig {
                keycloak_admin: Some(crate::keycloak_admin::KeycloakAdminConfig {
                    base_url: format!("http://{kc_addr}"),
                    realm: "ct-demo".to_string(),
                    admin_user: "admin".to_string(),
                    admin_password: "pw".to_string(),
                    service_account: None,
                }),
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        let resp = admin_ui_html_get(&app, "/admin-ui/accounts", Some(&super_session)).await;
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("alice@example.com"), "resolved email must render: {html}");
        assert!(html.contains("bob@example.com"), "resolved email must render: {html}");

        let resp = admin_ui_html_get(&app, "/admin-ui/accounts?q=alice%40example.com", Some(&super_session)).await;
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("kc-alice"), "searching by email must find the matching subject: {html}");
        assert!(!html.contains("kc-bob"), "searching by email must exclude a non-matching subject: {html}");
    }

    /// Fail-first proof (ADR-0025): before `create_tunnel`'s `is_blocked` check
    /// existed, this exact sequence (admin blocks the account, then that
    /// account's own session tries `/portal/tunnels`) returned `303 See Other`
    /// (self-service creation succeeded) instead of `403` -- the block flag was
    /// set in storage but nothing on the tunnel-creation path ever read it. This
    /// proves the check is real: the admin-console block action, the self-service
    /// tunnel-creation admission path, and the SAME underlying account row.
    #[tokio::test]
    async fn a_blocked_account_is_refused_when_it_tries_to_create_a_tunnel() {
        let (app, ledger, tunnels, _admin) = test_admin_ui_app();
        let account = ledger.account_for_subject("kc-blocked").unwrap();
        // Raise the limit so a refusal can only be the blocked check, never the
        // (also-real, separately tested) max-tunnels quota.
        ledger.set_max_tunnels(&account, 5).unwrap();

        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-blocked/block", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(ledger.is_blocked(&account).unwrap());

        assert_eq!(
            post_form(&app, "/portal/tunnels", "kc-blocked", "name=my-tunnel").await,
            StatusCode::FORBIDDEN,
            "a blocked account must be refused tunnel creation, not merely quota-limited"
        );
        assert!(tunnels.list_for_subject("kc-blocked").unwrap().is_empty(), "no tunnel was actually created");

        // Unblock: the same account can now create normally -- proves the check
        // is a live gate, not an accidental permanent lockout once blocked.
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-blocked/unblock", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(post_form(&app, "/portal/tunnels", "kc-blocked", "name=my-tunnel").await, StatusCode::SEE_OTHER);
        assert_eq!(tunnels.list_for_subject("kc-blocked").unwrap().len(), 1);
    }

    /// The other self-service path to a fresh tunnel: `/portal/tunnels` auto-provisions
    /// one for an account that owns none. A blocked account deleting its tunnel and
    /// reloading the page must not get a new one.
    #[tokio::test]
    async fn a_blocked_account_is_not_auto_provisioned_a_tunnel() {
        let (app, ledger, tunnels, _admin) = test_admin_ui_app();
        let account = ledger.account_for_subject("kc-blocked").unwrap();
        ledger.set_blocked(&account, true).unwrap();
        let get = |subject: &str| {
            app.clone().oneshot(
                Request::get("/portal/tunnels").header("cookie", session_header(subject)).body(Body::empty()).unwrap(),
            )
        };
        get("kc-blocked").await.unwrap();
        assert!(tunnels.list_for_subject("kc-blocked").unwrap().is_empty(), "blocked: nothing provisioned");
        get("kc-fine").await.unwrap();
        assert_eq!(tunnels.list_for_subject("kc-fine").unwrap().len(), 1, "control: an unblocked account still gets one");
    }

    #[tokio::test]
    async fn admin_ui_delete_account_cascades_and_removes_the_ledger_row_for_any_subject() {
        let (app, ledger, tunnels, _admin) = test_admin_ui_app();
        tunnels.create("kc-target", "t1", None).unwrap();
        let account = ledger.account_for_subject("kc-target").unwrap();
        ledger.credit(&account, 42).unwrap();

        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/kc-target/delete", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);

        assert!(tunnels.list_for_subject("kc-target").unwrap().is_empty(), "owned tunnels revoked");
        // account_for_subject idempotently RE-CREATES a fresh (zero-balance)
        // account for an unseen subject -- so a freshly-minted, different id with
        // a zero balance proves the OLD funded row is really gone, not merely
        // left alone.
        let recreated = ledger.account_for_subject("kc-target").unwrap();
        assert_ne!(recreated.0, account.0, "a fresh account id was minted -- the old row is gone");
        assert_eq!(ledger.balance(&recreated).unwrap(), 0);
    }

    /// #166: a bulk sweep must delete ONLY zero-balance accounts whose Keycloak identity
    /// is CONFIRMED gone (a real 404) -- never a still-existing user (even one with no
    /// email attribute), and never a gone-but-funded account (flag for manual review by
    /// simply not touching it, rather than risk destroying real money on an automated
    /// sweep).
    #[tokio::test]
    async fn admin_ui_reconcile_accounts_deletes_only_confirmed_orphans_with_zero_balance() {
        use axum::extract::Path as AxPath;
        use axum::routing::{get, post};
        use axum::Json;

        async fn token() -> Json<serde_json::Value> {
            Json(serde_json::json!({ "access_token": "test-admin-token" }))
        }
        async fn user(AxPath(id): AxPath<String>) -> axum::response::Response {
            match id.as_str() {
                // Exists, but no email attribute -- must NOT be treated as gone.
                "kc-noemail" => Json(serde_json::json!({ "id": id, "username": "kc-noemail" })).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let kc_app = Router::new()
            .route("/realms/master/protocol/openid-connect/token", post(token))
            .route("/admin/realms/ct-demo/users/:id", get(user));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kc_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, kc_app).await.unwrap() });

        let admin_store = Arc::new(crate::storage::SqliteAdminStore::open_in_memory().unwrap());
        let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, SUPER_ADMIN));
        admin.ensure_super_admin_seeded().unwrap();
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());

        // kc-noemail: exists in Keycloak (no email attribute) -- must survive.
        ledger.account_for_subject("kc-noemail").unwrap();
        // kc-gone: confirmed 404, zero balance, owns a tunnel -- must be deleted, and
        // the cascade must still revoke its tunnel exactly like the single-subject route.
        tunnels.create("kc-gone", "t1", None).unwrap();
        let gone_account = ledger.account_for_subject("kc-gone").unwrap();
        // kc-richgone: confirmed 404 too, but has a real balance -- must survive despite
        // being just as "orphaned" as kc-gone, per the balance=0 safety gate.
        let rich_account = ledger.account_for_subject("kc-richgone").unwrap();
        ledger.credit(&rich_account, 100).unwrap();

        let app = admin_ui_router(
            KEY,
            admin,
            audit,
            ledger.clone(),
            tunnels.clone(),
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()), Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
            ObservabilityConfig {
                keycloak_admin: Some(crate::keycloak_admin::KeycloakAdminConfig {
                    base_url: format!("http://{kc_addr}"),
                    realm: "ct-demo".to_string(),
                    admin_user: "admin".to_string(),
                    admin_password: "pw".to_string(),
                    service_account: None,
                }),
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        let resp = admin_ui_req(&app, "POST", "/admin-ui/accounts/reconcile", &super_session, None).await;
        assert_eq!(resp, StatusCode::OK);

        let recreated_gone = ledger.account_for_subject("kc-gone").unwrap();
        assert_ne!(recreated_gone.0, gone_account.0, "the confirmed-orphan zero-balance account was actually deleted");
        assert!(tunnels.list_for_subject("kc-gone").unwrap().is_empty(), "its tunnel was revoked by the same cascade");

        let subjects: Vec<String> = ledger.list_accounts().unwrap().into_iter().map(|r| r.subject).collect();
        assert!(subjects.contains(&"kc-noemail".to_string()), "a real Keycloak user with no email must survive");
        assert!(subjects.contains(&"kc-richgone".to_string()), "a funded orphan must survive (flagged, not auto-deleted)");
        assert_eq!(ledger.balance(&rich_account).unwrap(), 100, "its balance is untouched");
    }

    #[tokio::test]
    async fn admin_ui_reconcile_accounts_refuses_outright_without_keycloak_admin_configured() {
        // Fails closed: with no way to confirm any subject is actually gone, the whole
        // sweep must refuse rather than silently doing nothing (which could read as "ran
        // clean, no orphans" when really it never checked anything).
        let (app, ledger, _tunnels, _admin) = test_admin_ui_app();
        ledger.account_for_subject("kc-whatever").unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/accounts/reconcile", &super_session, None).await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    }

    // ===== ADR-0025 Decision 4/6: hostname disable/enable + domains + certs =====

    /// Builds a standalone `/admin-ui/*` app (not via [`test_admin_ui_app`], which
    /// always uses an empty [`DomainAdminConfig`]) so each test below can inject
    /// its own edge-admin/deSEC mock + `managed_domains` store.
    fn domain_admin_ui_app(tunnels: Arc<SqliteTunnelStore>, managed_domains: Arc<crate::storage::SqliteManagedDomains>, domain_admin: DomainAdminConfig) -> Router {
        let admin_store = Arc::new(crate::storage::SqliteAdminStore::open_in_memory().unwrap());
        let admin = Arc::new(crate::admin_identity::AdminIdentity::new(admin_store, SUPER_ADMIN));
        admin.ensure_super_admin_seeded().unwrap();
        let audit = Arc::new(crate::audit_log::SqliteAuditLog::open_in_memory().unwrap());
        admin_ui_router(
            KEY,
            admin,
            audit,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels,
            Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteNetworkStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqlitePipelineRegistry::open_in_memory().unwrap()), Arc::new(crate::installations::SqliteInstallationStore::open_in_memory().unwrap()),
            managed_domains,
            domain_admin,
            ObservabilityConfig::default(),
        )
    }

    // ===== operator agents overview: `/admin-ui/agents` =====

    fn agents_tunnel(owner: &str, id: &str, token_byte: u8) -> (String, SubjectTunnel) {
        (
            owner.to_string(),
            SubjectTunnel {
                id: id.to_string(),
                name: format!("name-{id}"),
                hostname: None,
                created_at: 1,
                routing_token: format!("{token_byte:02x}").repeat(32),
            },
        )
    }

    #[test]
    fn build_agent_rows_joins_sources_and_never_calls_unknown_status_offline() {
        let tunnels = vec![agents_tunnel("alice", "t1", 0xa1), agents_tunnel("bob", "t2", 0xb2)];
        let tok1 = tunnels[0].1.routing_token.clone();
        let tok2 = tunnels[1].1.routing_token.clone();
        let versions: HashMap<String, String> = [("t1".to_string(), "0.7.26".to_string())].into();
        let status: HashMap<String, EdgeBulkStatusEntry> = [(
            tok1.clone(),
            EdgeBulkStatusEntry { token: tok1.clone(), connected: true, registrations: 1, direct: true, last_seen: Some(990), ..Default::default() },
        )]
        .into();
        let mesh: HashMap<String, String> = [(tok1.clone(), "edge-a".to_string())].into();
        let mut key: HashMap<String, u64> = HashMap::new();
        key.insert(agent_key_prefix_of(&tok2).unwrap(), 4);

        let rows = build_agent_rows(1_000, &tunnels, &versions, Some(&status), None, &key, &mesh);
        assert_eq!((rows[0].state, rows[0].transport), ("online", Some("direct_p2p")));
        assert_eq!(rows[0].version.as_deref(), Some("0.7.26"));
        assert_eq!(rows[0].edge_id.as_deref(), Some("edge-a"));
        assert!(rows[0].challenges.is_empty());
        // t2 has no status entry although the edge answered -> offline (+ key violations).
        assert_eq!(rows[1].state, "offline");
        let codes: Vec<_> = rows[1].challenges.iter().map(|c| c.code).collect();
        assert_eq!(codes, ["offline", "key_policy"]);
        assert_eq!(rows[1].version, None, "no probe -> unbekannt in the UI");

        // Edge status unavailable -> unbekannt, no live challenge at all.
        let rows = build_agent_rows(1_000, &tunnels, &versions, None, None, &HashMap::new(), &mesh);
        assert!(rows.iter().all(|r| r.state == "unbekannt" && r.challenges.is_empty() && r.transport.is_none()));
        let s = summarize_agents(&rows);
        assert_eq!((s.total, s.online, s.offline, s.unbekannt), (2, 0, 0, 2));
    }

    #[test]
    fn build_agent_rows_reports_tcp_fallback_transport_and_summary_counts() {
        let tunnels = vec![agents_tunnel("alice", "t1", 0xc3)];
        let tok = tunnels[0].1.routing_token.clone();
        let status: HashMap<String, EdgeBulkStatusEntry> = [(
            tok.clone(),
            EdgeBulkStatusEntry { token: tok.clone(), connected: true, registrations: 0, fallback_parked: 2, ..Default::default() },
        )]
        .into();
        let rows = build_agent_rows(1_000, &tunnels, &HashMap::new(), Some(&status), None, &HashMap::new(), &HashMap::new());
        assert_eq!(rows[0].transport, Some("tcp_fallback"));
        let s = summarize_agents(&rows);
        assert_eq!((s.online, s.with_challenges), (1, 1));
        assert_eq!(s.top_challenges.iter().map(|c| (c.code, c.count)).collect::<Vec<_>>(), [("relay_only", 1), ("tcp_fallback", 1)]);
    }

    async fn agents_get_json(app: &Router, cookie: &str) -> serde_json::Value {
        let resp = app
            .clone()
            .oneshot(Request::get("/admin-ui/agents").header("cookie", cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn admin_ui_agents_joins_edge_status_history_and_key_counters_end_to_end() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let a = tunnels.create("alice", "online-agent", None).unwrap().created().unwrap();
        let b = tunnels.create("bob", "flappy-agent", None).unwrap().created().unwrap();
        let c = tunnels.create("bob", "gone-agent", None).unwrap().created().unwrap();
        tunnels.record_bridge_probe("alice", &a.id, "bridge/status", &serde_json::json!({ "version": "0.7.26" }), 10).unwrap();
        let (tok_a, tok_b, tok_c) = (a.routing_token.clone(), b.routing_token.clone(), c.routing_token.clone());

        let (ta, tb) = (tok_a.clone(), tok_b.clone());
        let status_body = serde_json::json!([
            { "token": ta, "connected": true, "registrations": 1, "fallback_parked": 0, "direct": true, "last_seen": 5 },
            { "token": tb, "connected": true, "registrations": 1, "fallback_parked": 0, "direct": true, "last_seen": 6 },
        ]);
        let (hb, hc) = (tok_b.clone(), tok_c.clone());
        let history_body = serde_json::json!({ "enabled": true, "entries": [
            { "token": hb, "uptime_h24": 80.0, "uptime_d7": 90.0, "session_count_24h": 9,
              "disconnect_reasons_24h": { "idle-evicted": 2 }, "last_disconnect": { "reason": "idle-evicted", "at": 7 } },
            { "token": hc, "uptime_h24": 100.0, "uptime_d7": 100.0, "session_count_24h": 0,
              "disconnect_reasons_24h": {}, "last_disconnect": null },
        ]});
        let prefix_c = agent_key_prefix_of(&tok_c).unwrap();
        let key_body = serde_json::json!({ "observed_since": 1, "note": "x", "tunnels": [
            { "hash_prefix": prefix_c, "mode": "Observe", "reasons": { "ForeignKey": 3 }, "proofs_admitted": 0, "ready_for_enforce": false }
        ]});
        let mock = Router::new()
            .route("/admin/tunnel-status/bulk", post(move || { let v = status_body.clone(); async move { Json(v) } }))
            .route("/admin/tunnel-history/bulk", post(move || { let v = history_body.clone(); async move { Json(v) } }))
            .route("/admin/agent-key/status", axum::routing::get(move || { let v = key_body.clone(); async move { Json(v) } }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let app = domain_admin_ui_app(
            tunnels,
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { edge_admin: Some((format!("http://{addr}"), "edge-secret".to_string())), ..Default::default() },
        );
        let v = agents_get_json(&app, &session_header_with_email("kc-super", SUPER_ADMIN)).await;
        assert!(v["edge_error"].is_null() && v["history_error"].is_null() && v["key_policy_error"].is_null());
        assert_eq!(v["history_enabled"], true);
        let agent = |name: &str| v["agents"].as_array().unwrap().iter().find(|r| r["name"] == name).cloned().unwrap();
        let online = agent("online-agent");
        assert_eq!((online["state"].as_str(), online["owner"].as_str(), online["version"].as_str()), (Some("online"), Some("alice"), Some("0.7.26")));
        assert_eq!(online["challenges"].as_array().unwrap().len(), 0);
        let flappy = agent("flappy-agent");
        let codes: Vec<_> = flappy["challenges"].as_array().unwrap().iter().map(|c| c["code"].as_str().unwrap().to_string()).collect();
        assert_eq!(codes, ["flapping", "idle_evicted", "low_uptime"]);
        assert_eq!(flappy["last_disconnect"]["reason"], "idle-evicted");
        let gone = agent("gone-agent");
        let codes: Vec<_> = gone["challenges"].as_array().unwrap().iter().map(|c| c["code"].as_str().unwrap().to_string()).collect();
        assert_eq!(codes, ["offline", "key_policy"]);
        assert_eq!(v["summary"]["total"], 3);
        assert_eq!((v["summary"]["online"].as_u64(), v["summary"]["offline"].as_u64(), v["summary"]["with_challenges"].as_u64()), (Some(2), Some(1), Some(2)));
        // No token ever leaves in full.
        assert!(!v.to_string().contains(&tok_a));
    }

    #[tokio::test]
    async fn admin_ui_agents_fails_loud_when_the_edge_is_unreachable_or_unconfigured() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create("alice", "some-agent", None).unwrap().created().unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        // Unconfigured edge admin API.
        let app = domain_admin_ui_app(
            tunnels.clone(),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
        );
        let v = agents_get_json(&app, &super_session).await;
        assert!(v["edge_error"].as_str().unwrap().contains("nicht konfiguriert"));

        // Configured but the edge answers 500 -> still an explicit error, never "offline".
        let mock = Router::new().route("/admin/tunnel-status/bulk", post(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let app = domain_admin_ui_app(
            tunnels.clone(),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { edge_admin: Some((format!("http://{addr}"), "s".to_string())), ..Default::default() },
        );
        let v = agents_get_json(&app, &super_session).await;
        assert!(v["edge_error"].as_str().unwrap().contains("HTTP 500"));
        assert_eq!(v["agents"][0]["state"], "unbekannt");
        assert_eq!(v["agents"][0]["challenges"].as_array().unwrap().len(), 0);
        assert_eq!((v["summary"]["offline"].as_u64(), v["summary"]["unbekannt"].as_u64()), (Some(0), Some(1)));

        // Port with nothing listening (connection refused) -> error too.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let app = domain_admin_ui_app(
            tunnels,
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { edge_admin: Some((format!("http://{dead_addr}"), "s".to_string())), ..Default::default() },
        );
        let v = agents_get_json(&app, &super_session).await;
        assert!(v["edge_error"].as_str().unwrap().contains("Edge nicht erreichbar"));
        assert_eq!(v["agents"][0]["state"], "unbekannt");
    }

    #[tokio::test]
    async fn admin_ui_agents_history_disabled_is_an_explicit_marker_not_zeros() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let a = tunnels.create("alice", "agent", None).unwrap().created().unwrap();
        let tok = a.routing_token.clone();
        let mock = Router::new()
            .route("/admin/tunnel-status/bulk", post(move || { let t = tok.clone(); async move { Json(serde_json::json!([{ "token": t, "connected": true, "registrations": 1, "direct": true }])) } }))
            .route("/admin/tunnel-history/bulk", post(|| async { Json(serde_json::json!({ "enabled": false, "entries": [] })) }))
            .route("/admin/agent-key/status", axum::routing::get(|| async { Json(serde_json::json!({ "observed_since": 0, "note": "", "tunnels": [] })) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let app = domain_admin_ui_app(
            tunnels,
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { edge_admin: Some((format!("http://{addr}"), "s".to_string())), ..Default::default() },
        );
        let v = agents_get_json(&app, &session_header_with_email("kc-super", SUPER_ADMIN)).await;
        assert_eq!(v["history_enabled"], false);
        assert!(v["agents"][0]["uptime_h24"].is_null() && v["agents"][0]["sessions_24h"].is_null());
    }

    #[tokio::test]
    async fn admin_ui_agents_route_auth_and_html_page() {
        let (app, ..) = test_admin_ui_app();
        // JSON: no session 401, verified non-admin 403.
        let resp = app.clone().oneshot(Request::get("/admin-ui/agents").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let non_admin = session_header_with_email("kc-someone", "not-an-admin@example.com");
        assert_eq!(admin_ui_req(&app, "GET", "/admin-ui/agents", &non_admin, None).await, StatusCode::FORBIDDEN);
        // HTML: no session redirects to login, non-admin gets the rendered 403, admin the page.
        let html_get = |cookie: Option<&str>| {
            let mut r = Request::get("/admin-ui/agents").header("accept", "text/html");
            if let Some(c) = cookie {
                r = r.header("cookie", c);
            }
            app.clone().oneshot(r.body(Body::empty()).unwrap())
        };
        assert!(html_get(None).await.unwrap().status().is_redirection());
        assert_eq!(html_get(Some(&non_admin)).await.unwrap().status(), StatusCode::FORBIDDEN);
        let resp = html_get(Some(&session_header_with_email("kc-super", SUPER_ADMIN))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Was der Server nicht sieht") && html.contains("Direktpfad") && html.contains("nur mit Herausforderungen"));
        assert!(html.contains(r#"href="/admin-ui/agents""#) && html.contains("Agenten"), "nav-rail entry present");
    }

    /// Fail-first proof of both halves of ADR-0025's hostname-disable contract:
    /// the CURRENTLY-live tunnel on that hostname gets revoked at the edge (the
    /// same `POST /admin/revoke/:token` primitive `delete_tunnel` uses), AND the
    /// hostname is marked disabled so a FUTURE `authorize_hostname` call would be
    /// refused (proven directly against `is_hostname_disabled`, since the
    /// enforcement itself is proven end-to-end by
    /// `admin_provision_tunnel_never_authorizes_a_disabled_hostname_at_the_edge`
    /// above). `enable` then reverses only the future-block half.
    #[tokio::test]
    async fn admin_ui_disable_hostname_revokes_the_live_tunnel_and_blocks_future_reauthorization() {
        let host = "blocked.example.org";
        let received: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = Router::new().route(
            // #936: token in `x-ct-routing-token`; no `:token` path route on this mock.
            "/admin/revoke",
            post({
                let received = received.clone();
                move |headers: axum::http::HeaderMap| {
                    let received = received.clone();
                    async move {
                        let token = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        received.lock().unwrap().push(token);
                        StatusCode::OK
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let created = match tunnels.create("alice", "site", Some(host)).unwrap() {
            crate::storage::CreateTunnelOutcome::Created(t) => t,
            other => panic!("expected Created, got {other:?}"),
        };

        let app = domain_admin_ui_app(
            tunnels.clone(),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { edge_admin: Some((format!("http://{addr}"), "edge-secret".to_string())), ..Default::default() },
        );

        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", &format!("/admin-ui/hostnames/{host}/disable"), &super_session, None).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(
            received.lock().unwrap().as_slice(),
            &[created.routing_token.clone()],
            "the tunnel currently on this hostname was revoked at the edge"
        );
        assert!(tunnels.is_hostname_disabled(host).unwrap());

        // enable reverses the future-block half.
        let status = admin_ui_req(&app, "POST", &format!("/admin-ui/hostnames/{host}/enable"), &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!tunnels.is_hostname_disabled(host).unwrap());
    }

    /// A hostname with no live tunnel still gets disabled (nothing to revoke,
    /// but the future-block half must still apply) -- and the response is still
    /// `200`, not an error, since "nothing to revoke" isn't a failure.
    #[tokio::test]
    async fn admin_ui_disable_hostname_with_no_live_tunnel_still_blocks_future_reauthorization() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = domain_admin_ui_app(
            tunnels.clone(),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(), // no edge_admin configured at all
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/hostnames/never-existed.example/disable", &super_session, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(tunnels.is_hostname_disabled("never-existed.example").unwrap());
    }

    #[tokio::test]
    async fn admin_ui_register_domain_issues_apex_and_wildcard_a_records_then_persists_the_zone() {
        let captured: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = Router::new().route(
            "/domains/:domain/rrsets/",
            axum::routing::patch({
                let captured = captured.clone();
                move |body: String| {
                    let captured = captured.clone();
                    async move {
                        captured.lock().unwrap().push(body);
                        StatusCode::OK
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let managed_domains = Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap());
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            managed_domains.clone(),
            DomainAdminConfig {
                desec_token: Some("t".to_string()),
                desec_api_base: Some(format!("http://{addr}")),
                dns_edge_ip: Some("9.9.9.9".to_string()),
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        let status = admin_ui_req(&app, "POST", "/admin-ui/domains", &super_session, Some(r#"{"zone":"example.org"}"#)).await;
        assert_eq!(status, StatusCode::OK);

        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2, "apex + wildcard A records, both pushed: {bodies:?}");
        assert!(bodies.iter().any(|b| b.contains("\"subname\":\"\"") && b.contains("9.9.9.9")), "apex record present: {bodies:?}");
        assert!(bodies.iter().any(|b| b.contains("\"subname\":\"*\"") && b.contains("9.9.9.9")), "wildcard record present: {bodies:?}");

        let zone = managed_domains.zone("example.org").unwrap().expect("zone persisted");
        assert_eq!(zone.status, "active");
        assert_eq!(zone.added_by.as_deref(), Some(SUPER_ADMIN));

        // Re-registering an already-managed zone is a conflict, not a second DNS push.
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains", &super_session, Some(r#"{"zone":"example.org"}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(captured.lock().unwrap().len(), 2, "no new DNS calls for an already-managed zone");

        let listed = admin_ui_req(&app, "GET", "/admin-ui/domains", &super_session, None).await;
        assert_eq!(listed, StatusCode::OK);
    }

    /// Fail-first proof of "do not half-register a broken zone": when the apex
    /// A-record push fails (e.g. the zone isn't actually delegated to deSEC
    /// yet), the handler must report a clear error AND leave no `managed_domains`
    /// row behind -- a zone that "looks managed" with no real DNS is worse than
    /// having to retry.
    #[tokio::test]
    async fn admin_ui_register_domain_leaves_no_row_behind_when_the_apex_record_push_fails() {
        let mock = Router::new().route("/domains/:domain/rrsets/", axum::routing::patch(|| async { StatusCode::BAD_REQUEST }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let managed_domains = Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap());
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            managed_domains.clone(),
            DomainAdminConfig {
                desec_token: Some("t".to_string()),
                desec_api_base: Some(format!("http://{addr}")),
                dns_edge_ip: Some("9.9.9.9".to_string()),
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains", &super_session, Some(r#"{"zone":"never-delegated.example"}"#)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(
            managed_domains.zone("never-delegated.example").unwrap().is_none(),
            "a failed apex DNS push must not leave a managed_domains row behind"
        );
    }

    /// `POST /admin-ui/domains` without `DESEC_TOKEN`/`CT_CP_DNS_EDGE_IP`
    /// configured reports a clear `503`, not a confusing failure deep inside a
    /// DNS client construction -- and, same as the failure-path test above,
    /// leaves no row behind.
    #[tokio::test]
    async fn admin_ui_register_domain_503s_clearly_when_desec_is_not_configured() {
        let managed_domains = Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap());
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            managed_domains.clone(),
            DomainAdminConfig::default(),
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains", &super_session, Some(r#"{"zone":"example.org"}"#)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(managed_domains.zone("example.org").unwrap().is_none());
    }

    /// Operator feedback (2026-08-26): "why don't I see bunsenbrenner.org in
    /// Domains?" -- the platform's own root domain was never `POST
    /// /admin-ui/domains`-onboarded, so it never appeared in `managed_domains`.
    /// With `CT_CP_PLATFORM_ZONE` configured, the Domains page must show it in
    /// its own "Platform" row, distinct from the onboarded-zone table.
    #[tokio::test]
    async fn admin_ui_domains_page_shows_the_platform_zone_row_when_configured() {
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig { platform_zone: Some("bunsenbrenner.org".to_string()), ..Default::default() },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let resp = admin_ui_html_get(&app, "/admin-ui/domains", Some(&super_session)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("bunsenbrenner.org"), "platform zone must be rendered: {html}");
        assert!(html.contains("platform"), "platform zone must be labeled as such, not just listed: {html}");
    }

    /// Without `CT_CP_PLATFORM_ZONE` set (the pre-existing default), the Domains
    /// page must say so explicitly rather than silently rendering nothing where
    /// the platform row would go -- an operator staring at an empty section with
    /// no explanation is exactly the confusion this whole feature responds to.
    #[tokio::test]
    async fn admin_ui_domains_page_explains_the_platform_zone_gap_when_unconfigured() {
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let resp = admin_ui_html_get(&app, "/admin-ui/domains", Some(&super_session)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains("CT_CP_PLATFORM_ZONE"),
            "an unconfigured platform zone must be explained, not just absent: {html}"
        );
    }

    /// `POST /admin-ui/domains/:zone/hostnames` against a zone that was never
    /// registered via `POST /admin-ui/domains` must `404`, not silently try to
    /// issue a cert for it anyway.
    #[tokio::test]
    async fn admin_ui_add_domain_hostname_404s_for_an_unmanaged_zone() {
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig::default(),
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains/never-registered.example/hostnames", &super_session, Some(r#"{"subdomain":"app"}"#)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Proves the full cert-issuance plumbing against a FAKE `issue_cert` (never
    /// touches real acme.sh/deSEC), and that a successful issuance is recorded in
    /// `managed_domains` so `GET /admin-ui/certs` can find it afterward.
    #[tokio::test]
    async fn admin_ui_add_domain_hostname_issues_a_cert_and_records_it_for_the_certs_dashboard() {
        let dir = std::env::temp_dir().join(format!("ct-cp-domainhostname-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("lib-acme.sh");
        std::fs::write(
            &script,
            r#"issue_cert() {
  local host="$1" dir="$2"
  mkdir -p "$dir"
  echo "cert" > "$dir/fullchain.pem"
  echo "key" > "$dir/privkey.pem"
}
"#,
        )
        .unwrap();

        let managed_domains = Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap());
        managed_domains.add_zone("example.org", SUPER_ADMIN, 1000, "active").unwrap();
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            managed_domains.clone(),
            DomainAdminConfig {
                managed_cert: Some(ManagedCertConfig {
                    acme: crate::cert_issuer::AcmeConfig {
                        lib_acme_path: script.to_string_lossy().into_owned(),
                        acme_home: dir.join("acme-home").to_string_lossy().into_owned(),
                        acme_email: "acme-test@example.com".to_string(),
                        desec_token: Some("t".to_string()),
                        timeout: std::time::Duration::from_secs(5),
                    },
                    cert_base_dir: dir.join("certs").to_string_lossy().into_owned(),
                }),
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains/example.org/hostnames", &super_session, Some(r#"{"subdomain":"app"}"#)).await;
        assert_eq!(status, StatusCode::OK);

        let rows = managed_domains.list_hostname_certs().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].hostname, "app.example.org");
        assert_eq!(rows[0].zone, "example.org");
        assert!(std::path::Path::new(&rows[0].cert_dir).join("fullchain.pem").is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `GET /admin-ui/certs`: a front-door slot with no path configured reports
    /// `not_configured`; one pointed at a missing file reports `unreadable`
    /// (never silently omitted from the response, per ADR-0025's own
    /// requirement) -- proven together so the two states are visibly distinct.
    #[tokio::test]
    async fn admin_ui_certs_reports_not_configured_and_unreadable_as_distinct_explicit_states() {
        let app = domain_admin_ui_app(
            Arc::new(SqliteTunnelStore::open_in_memory().unwrap()),
            Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap()),
            DomainAdminConfig {
                front_door_certs: FrontDoorCertPaths {
                    portal: None,
                    auth: Some("/does/not/exist/fullchain.pem".to_string()),
                    masque: None,
                    admin_ui: None,
                },
                ..Default::default()
            },
        );
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let req = Request::get("/admin-ui/certs")
            .header("cookie", &super_session)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = parsed.as_array().unwrap();
        assert_eq!(entries.len(), 4, "all four fixed front-door slots always appear: {entries:?}");

        let portal = entries.iter().find(|e| e["label"] == "portal").unwrap();
        assert_eq!(portal["state"], "not_configured");

        let auth = entries.iter().find(|e| e["label"] == "auth").unwrap();
        assert_eq!(auth["state"], "unreadable");
        assert!(auth["reason"].as_str().unwrap().contains("read failed"));
    }

    // ===== ADR-0025 integration pass: `/admin-ui/*` HTML page tests =====

    async fn admin_ui_html_get(app: &Router, path: &str, cookie: Option<&str>) -> Response {
        let mut b = Request::builder().method("GET").uri(path).header("accept", "text/html,application/xhtml+xml");
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap()
    }

    /// A logged-out visitor to any `/admin-ui/*` PAGE gets a clean redirect to the
    /// existing login entry point, never a bare `401` -- job #2's own requirement.
    /// Distinct from [`admin_ui_route_with_no_session_at_all_is_401_not_a_redirect`],
    /// which proves the JSON API surface keeps its own `401` contract; content
    /// negotiation ([`wants_html`]) is what tells the two cases apart.
    #[tokio::test]
    async fn admin_ui_page_with_no_session_redirects_to_portal_login() {
        let (app, ..) = test_admin_ui_app();
        let resp = admin_ui_html_get(&app, "/admin-ui/", None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "axum's Redirect defaults to 303");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(
            loc, "/portal/login?next=/admin-ui",
            "the same login entry point, returning to the console on the portal host"
        );
    }

    /// A verified-but-not-an-admin session gets a real, rendered `403` page (a
    /// non-empty HTML body), never a bare status code -- job #2's other half.
    #[tokio::test]
    async fn admin_ui_page_for_a_non_admin_session_is_a_real_rendered_403() {
        let (app, ..) = test_admin_ui_app();
        let non_admin = session_header_with_email("kc-someone", "not-an-admin@example.com");
        let resp = admin_ui_html_get(&app, "/admin-ui/", Some(&non_admin)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("<html"), "a real page, not an empty/bare 403: {html}");
        assert!(html.contains("access denied") || html.contains("Access denied"));
    }

    /// Every `/admin-ui/*` page renders `200` with real HTML for a verified admin
    /// session -- one broad smoke test across all seven pages, so a future change
    /// that silently breaks one page's render (a panic, a bad format! arg) is
    /// caught here rather than only in a screenshot review.
    #[tokio::test]
    async fn every_admin_ui_page_renders_ok_for_an_admin_session() {
        let (app, ledger, _tunnels, admin) = test_admin_ui_app();
        ledger.account_for_subject("kc-someone").unwrap();
        admin.add_admin(SUPER_ADMIN, "second@example.com").unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        for path in [
            "/admin-ui/",
            "/admin-ui/traffic",
            "/admin-ui/accounts",
            "/admin-ui/domains",
            "/admin-ui/admins",
            "/admin-ui/certs",
            "/admin-ui/audit",
        ] {
            let resp = admin_ui_html_get(&app, path, Some(&super_session)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path} must render OK for an admin session");
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains("<html"), "{path} must render a real page: {html}");
        }
    }

    /// Operator feedback (2026-08-26): every `/admin-ui/*` data table should be
    /// sortable by clicking a column header. The click-to-sort behavior itself
    /// lives in browser JS and isn't exercisable from a Rust test, but the hook
    /// every page's table relies on (`window.ctSortableInit`, wired from
    /// `admin_page`'s shared chrome) must ship on every page -- this is the
    /// regression guard that a future edit to the shared chrome doesn't silently
    /// drop it from one page while leaving it on the others.
    #[tokio::test]
    async fn every_admin_ui_page_ships_the_sortable_table_hook() {
        let (app, ledger, _tunnels, admin) = test_admin_ui_app();
        ledger.account_for_subject("kc-someone").unwrap();
        admin.add_admin(SUPER_ADMIN, "second@example.com").unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        for path in [
            "/admin-ui/",
            "/admin-ui/traffic",
            "/admin-ui/accounts",
            "/admin-ui/domains",
            "/admin-ui/admins",
            "/admin-ui/certs",
            "/admin-ui/audit",
        ] {
            let resp = admin_ui_html_get(&app, path, Some(&super_session)).await;
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(
                html.contains("function ctSortableInit") && html.contains("window.ctSortableInit = ctSortableInit"),
                "{path} must ship the sortable-table hook: {html}"
            );
        }
    }

    /// Without an explicit `Accept: text/html`, the four paths this pass shares
    /// with an earlier phase's already-tested JSON contract (`/admin-ui/traffic`,
    /// `/admin-ui/admins`, `/admin-ui/domains`, `/admin-ui/certs`) still answer
    /// JSON -- the content-negotiation branch this pass adds must never change
    /// their default behavior for an existing caller (a test, a script, another
    /// service) that doesn't ask for HTML.
    #[tokio::test]
    async fn shared_json_html_paths_still_default_to_json_without_an_html_accept_header() {
        let (app, ..) = test_admin_ui_app();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        for path in ["/admin-ui/traffic", "/admin-ui/admins", "/admin-ui/domains", "/admin-ui/certs"] {
            let resp = app
                .clone()
                .oneshot(Request::get(path).header("cookie", &super_session).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let html = String::from_utf8_lossy(&body);
            assert!(!html.contains("<html"), "{path} must still default to JSON, not HTML: {html}");
            serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_else(|e| panic!("{path} must still be valid JSON: {e}"));
        }
    }

    /// ADR-0025's own hard requirement, proven at the RENDER layer (not just the
    /// route-level 403 [`admin_management_routes_refuse_a_regular_non_super_admin`]
    /// already proves): a non-super-admin's admins page has NO remove control for
    /// ANY row (not even for a regular admin they could otherwise imagine removing)
    /// and no add-admin form -- the task's explicit "don't show a button that will
    /// just 403" bar, which only a fail-first proof against the rendered markup
    /// actually establishes.
    #[tokio::test]
    async fn admins_page_hides_every_remove_control_and_the_add_form_for_a_non_super_admin() {
        let (app, _ledger, _tunnels, admin) = test_admin_ui_app();
        admin.add_admin(SUPER_ADMIN, "regular@example.com").unwrap();
        let regular = session_header_with_email("kc-regular", "regular@example.com");
        let resp = admin_ui_html_get(&app, "/admin-ui/admins", Some(&regular)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(!html.contains("removeAdmin(event)"), "no row may carry a working remove control: {html}");
        assert!(!html.contains("id=\"addAdminForm\""), "the add-admin form must not render at all: {html}");
    }

    /// The super-admin's OWN row never carries a remove control, even when the
    /// viewer IS the super-admin and every other row does -- "no delete control
    /// rendered for that row at all", proven per-row, not merely "the page has a
    /// remove button somewhere".
    #[tokio::test]
    async fn admins_page_never_renders_a_remove_control_on_the_super_admins_own_row() {
        let (app, _ledger, _tunnels, admin) = test_admin_ui_app();
        admin.add_admin(SUPER_ADMIN, "regular@example.com").unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let resp = admin_ui_html_get(&app, "/admin-ui/admins", Some(&super_session)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        // The regular admin's row DOES get a remove control...
        assert!(
            html.contains(&format!(r#"data-email="regular@example.com""#)),
            "the regular admin's row must carry a working remove control: {html}"
        );
        // ...but the super-admin's own row must not, even though this viewer IS
        // the super-admin and the add/remove form is otherwise shown.
        assert!(
            !html.contains(&format!(r#"data-email="{SUPER_ADMIN}""#)),
            "the super-admin's own row must never carry a remove control: {html}"
        );
        assert!(html.contains("cannot be removed"));
        assert!(html.contains("id=\"addAdminForm\""), "the super-admin DOES see the add form");
    }

    /// `GET /admin-ui/accounts` lists a real account (from the SAME durable
    /// ledger every other admin route reads) and its search box filters by
    /// subject substring server-side -- proving both the new `list_accounts`
    /// plumbing and the page's `?q=` filter actually work end-to-end, not just
    /// that the storage method returns rows in isolation.
    #[tokio::test]
    async fn accounts_page_lists_real_accounts_and_search_filters_by_subject() {
        let (app, ledger, _tunnels, _admin) = test_admin_ui_app();
        let alice = ledger.account_for_subject("kc-alice").unwrap();
        ledger.credit(&alice, 250).unwrap();
        ledger.account_for_subject("kc-bob").unwrap();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);

        let resp = admin_ui_html_get(&app, "/admin-ui/accounts", Some(&super_session)).await;
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("kc-alice") && html.contains("kc-bob"), "both accounts listed: {html}");
        assert!(html.contains("250"), "the real credited balance is shown: {html}");

        let filtered = admin_ui_html_get(&app, "/admin-ui/accounts?q=alice", Some(&super_session)).await;
        let body = to_bytes(filtered.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("kc-alice"), "matching subject still shown: {html}");
        assert!(!html.contains("kc-bob"), "non-matching subject filtered out: {html}");
    }

    /// `GET /admin-ui/logout` clears the session cookie -- the one thing an
    /// admin-console sign-out needs to do locally (see `admin_ui_page_authed`'s
    /// doc for why the underlying session's origin is otherwise still open).
    #[tokio::test]
    async fn admin_ui_logout_clears_the_session_cookie() {
        let (app, ..) = test_admin_ui_app();
        let super_session = session_header_with_email("kc-super", SUPER_ADMIN);
        let resp = app
            .clone()
            .oneshot(Request::get("/admin-ui/logout").header("cookie", &super_session).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains("ct_portal_session=;"), "clears the session cookie: {set_cookie}");
        assert!(set_cookie.contains("Max-Age=0"));
    }

    // ===== end ADR-0025 integration pass: `/admin-ui/*` HTML page tests =====

    // ===== end ADR-0025 `/admin-ui/*` tests =====

    #[tokio::test]
    async fn install_page_carries_the_tunnels_own_assigned_hostname_not_a_bare_mesh_tunnel() {
        // The agent should never have to copy its own already-assigned hostname
        // by hand from the tunnels list -- the install page's .env carries it
        // directly, for CT_AGENT_MODE=browser and `ct-agent certificate`.
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let desec = ct_dns::provider::DesecClient::from_lookup(|k| match k {
            "DESEC_TOKEN" => Some("t".into()),
            "DESEC_DOMAIN" => Some("bunsenbrenner.org".into()),
            _ => None,
        })
        .unwrap();
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            Some((desec, "1.2.3.4".to_string())),
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(mesh_store, Arc::from("primary")),
            None,
        );

        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK);
        let tunnel = &tunnels.list_for_subject("alice").unwrap()[0];
        let expected_host = tunnel.hostname.clone().expect("DNS configured -- auto-assigned a hostname");

        let (status, html) = get(&app, &format!("/portal/tunnels/{}/install", tunnel.id), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            html.contains(&format!("CT_AGENT_HOSTNAME={expected_host}")),
            "carries this tunnel's own hostname, not left for the agent to copy by hand: {html}"
        );
        // #721: a hostname means real public HTTPS traffic, which only ever routes
        // via the Browser Plane (`register_host`) -- without this line the agent
        // registers Mesh-Plane-only and the edge never learns the hostname, so every
        // real browser connection fails with "no tunnel registered for host" even
        // though onboarding itself reports success.
        assert!(
            html.contains("CT_AGENT_MODE=browser"),
            "a tunnel with an assigned hostname must set CT_AGENT_MODE=browser or the edge never routes it: {html}"
        );

        // A tunnel with no hostname (no DNS configured at all) must not show a
        // bogus/empty CT_AGENT_HOSTNAME line -- omitted entirely, not blank.
        let no_dns_tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let no_dns_mesh = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let no_dns_app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            no_dns_tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None, // oidc_issuer (test)
            EdgeMeshHandle::new(no_dns_mesh, Arc::from("primary")),
            None,
        );
        assert_eq!(get(&no_dns_app, "/portal/tunnels", Some("bob")).await.0, StatusCode::OK);
        let bare_tunnel = &no_dns_tunnels.list_for_subject("bob").unwrap()[0];
        assert!(bare_tunnel.hostname.is_none(), "no DNS configured -- no hostname assigned");
        let (_, bare_html) =
            get(&no_dns_app, &format!("/portal/tunnels/{}/install", bare_tunnel.id), Some("bob")).await;
        assert!(!bare_html.contains("CT_AGENT_HOSTNAME"), "omitted, not blank, when there's no hostname to carry");
        // #721: a Mesh-Plane-only tunnel (no hostname) must NOT get CT_AGENT_MODE=browser
        // -- that would push it into raw-TLS-passthrough for a tunnel that was never
        // meant to serve public HTTPS traffic at all.
        assert!(
            !bare_html.contains("CT_AGENT_MODE=browser"),
            "a bare Mesh-Plane tunnel with no hostname must not be pushed into browser mode: {bare_html}"
        );
    }

    #[tokio::test]
    async fn tunnel_hostname_creates_and_deletes_its_dns_a_record() {
        // #38 DL2: set a hostname -> A record created at the edge IP; revoke ->
        // A record cleared, so no orphaned DNS.
        use axum::extract::State as AxState;
        use axum::routing::patch;
        use std::sync::Mutex;

        let bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mock = Router::new()
            .route(
                "/domains/:domain/rrsets/",
                patch(|AxState(b): AxState<Arc<Mutex<Vec<String>>>>, body: String| async move {
                    b.lock().unwrap().push(body);
                    StatusCode::OK
                }),
            )
            .with_state(bodies.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let desec = ct_dns::provider::DesecClient::from_lookup(|k| match k {
            "DESEC_TOKEN" => Some("t".into()),
            "DESEC_DOMAIN" => Some("bunsenbrenner.org".into()),
            "DESEC_API_BASE" => Some(format!("http://{addr}")),
            _ => None,
        })
        .unwrap();

        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let enrollment = Arc::new(SqliteEnrollment::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels.clone(),
            enrollment,
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            Some((desec, "45.133.9.145".to_string())),
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
        );

        // Viewing the tunnels page auto-provisions the tunnel with its auto-assigned
        // hostname -> an A record for that hostname's label, pointing at the edge IP.
        assert_eq!(get(&app, "/portal/tunnels", Some("alice")).await.0, StatusCode::OK);
        let tunnel = &tunnels.list_for_subject("alice").unwrap()[0];
        let id = tunnel.id.clone();
        let subname = tunnel
            .hostname
            .as_deref()
            .expect("auto-assigned a hostname")
            .split('.')
            .next()
            .unwrap()
            .to_string();
        assert!(
            bodies.lock().unwrap().iter().any(|x| x.contains(&format!("\"subname\":\"{subname}\""))
                && x.contains("\"type\":\"A\"")
                && x.contains("45.133.9.145")),
            "A record created on hostname-set"
        );

        // Revoke -> A record cleared (empty records list).
        post_form(&app, &format!("/portal/tunnels/{id}/delete"), "alice", "").await;
        assert!(
            bodies.lock().unwrap().iter().any(|x| x.contains(&format!("\"subname\":\"{subname}\""))
                && x.contains("\"records\":[]")),
            "A record cleared on revoke"
        );
    }

    #[tokio::test]
    async fn create_tunnel_rejects_an_empty_name() {
        let app = test_app();
        assert_eq!(
            post_form(&app, "/portal/tunnels", "alice", "name=%20").await,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn dns_label_from_sanitizes_arbitrary_names_into_valid_labels() {
        // #226-tiers: the hostname is now auto-assigned from the tunnel name, not
        // typed by the user, so it must always sanitize into something DNS-valid
        // rather than rejecting a "bad" name outright (there's no form to reject on).
        assert_eq!(dns_label_from("My Cool App!!"), "my-cool-app");
        assert_eq!(dns_label_from("...."), "tunnel", "an all-invalid name falls back, never empty");
        assert_eq!(dns_label_from(""), "tunnel");
        assert_eq!(dns_label_from("a..b"), "a-b", "collapses runs of separators, no empty labels");
    }

    #[test]
    fn auto_hostname_is_deterministic_and_account_scoped() {
        // Idempotent: revoking and re-viewing (tunnels_page) must land the same
        // account back on the same hostname, not a fresh random one each time.
        let h1 = auto_hostname("bunsenbrenner.org", "site", "alice");
        assert_eq!(h1, auto_hostname("bunsenbrenner.org", "site", "alice"), "deterministic per (name, subject)");
        assert_ne!(
            h1,
            auto_hostname("bunsenbrenner.org", "site", "bob"),
            "different accounts never collide on the same default name"
        );
        assert!(h1.ends_with(".bunsenbrenner.org"));
        assert!(h1.starts_with("site-"));
    }

    #[tokio::test]
    async fn install_page_is_owner_only_and_surfaces_a_genuinely_working_path() {
        let app = test_app();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);

        // Non-owner (bob) is refused; unauthenticated is bounced.
        assert_eq!(
            get(&app, &format!("/portal/tunnels/{id}/install"), Some("bob")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get(&app, &format!("/portal/tunnels/{id}/install"), None).await.0,
            StatusCode::SEE_OTHER
        );

        // Owner sees the env-carried tokens.
        let (status, html) = get(&app, &format!("/portal/tunnels/{id}/install"), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("CT_AGENT_JOIN_TOKEN="), "join token carried via env");
        assert!(html.contains("CT_AGENT_TOKEN="), "tunnel routing token carried via env (#27 RB2)");
        assert!(html.contains("single-use") || html.contains("Single-use"), "warns token is single-use");
        // #69 T69.3: the page must frame WHERE to run the command (on the origin,
        // not the browsing device) and signpost recovery for a lost single-use
        // token (reopen the page for a fresh one).
        assert!(
            html.contains("machine you want to expose"),
            "explains the command runs on the origin, not the browsing device"
        );
        assert!(
            html.contains("reopen this Install page"),
            "signposts lost-token recovery (a fresh token per visit)"
        );
        // #75: /install.sh + /install.ps1 don't exist yet, so their one-liners must
        // NOT be shown as if they worked -- the page surfaces only the genuinely
        // working manual path, tucked behind a <details> disclosure, not the tokens
        // themselves (those stay visible up front).
        assert!(!html.contains("curl -fsSL"), "no non-functional one-liner shown");
        assert!(!html.contains("irm "), "no non-functional PowerShell one-liner shown");
        // 2026-08-14 audit: the build step must produce a CURRENT released agent.
        // The old command cloned CADS-Tunnel and built its git-pinned `ct-agent`
        // dependency -- stuck at a v0.3.0-era rev, months behind the releases --
        // so every self-service install got a stale agent.
        // #512: asserted against the ONE pin source (repo-root CT_AGENT_RELEASE),
        // not a version prefix -- the old `git checkout v0.4` check would have
        // stayed green on a frozen pin until v0.5.
        let tag = ct_agent_release_tag();
        {
            // The source itself must be a plausible release tag: `v` + three
            // dot-separated numeric parts (a corrupted/empty file must fail HERE,
            // not ship a broken install command).
            let parts: Vec<&str> = tag.trim_start_matches('v').split('.').collect();
            assert!(
                tag.starts_with('v') && parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
                "CT_AGENT_RELEASE must hold a vX.Y.Z tag, got {tag:?}"
            );
        }
        assert!(
            html.contains("clone https://github.com/scimbe/ct-agent.git")
                && html.contains(&format!("git checkout {tag}"))
                && html.contains(&format!("releases/tag/{tag}")),
            "the install build clones the standalone agent repo at the pinned release tag"
        );
        // #512: the help-site example (the other user-facing install surface) must
        // default to the same source -- this is what keeps the pin scatter from
        // re-growing (seven pins with four different values caused the #502 class).
        assert!(
            include_str!("../../../examples/help-site/Agent.Dockerfile").contains(&format!("ARG CT_AGENT_REF={tag}")),
            "help-site Agent.Dockerfile default must match CT_AGENT_RELEASE ({tag})"
        );
        assert!(
            include_str!("../../../examples/help-site/compose.help-site.yml").contains(&format!("CT_AGENT_REF:-{tag}")),
            "help-site compose fallback must match CT_AGENT_RELEASE ({tag})"
        );
        // The two assertions above name two files. `every_ct_agent_pin_matches_the_release`
        // below covers the rest -- they are kept because they also pin the exact SHAPE of
        // each line, which the repo-wide scan deliberately does not.
        assert!(
            !html.contains("clone https://github.com/scimbe/CADS-Tunnel.git"),
            "must not build the workspace's stale git-pinned agent dependency"
        );
        assert!(
            html.contains("<details>") && html.contains("<summary>"),
            "the how-to-run steps are collapsible, not dumped inline"
        );
        assert!(
            html.contains("Build") && html.contains("ct-agent onboard"),
            "surfaces the working manual onboarding path with the tokens"
        );
        // The manual path must be genuinely runnable today: a real hermetic Docker
        // build command (no Rust toolchain assumed) and the correct env var names
        // ct-agent's onboard flow actually reads (CT_AGENT_CP_URL/CT_AGENT_EDGE),
        // not just a vague pointer to "the onboarding guide".
        assert!(
            html.contains("docker run") && html.contains("cargo build --release --locked -p ct-agent"),
            "gives a real, working build command (locked to the release tag's lockfile), not just a link"
        );
        assert!(
            html.contains("CT_AGENT_CP_URL=https://portal.example"),
            "carries the real control-plane URL, not a placeholder"
        );
        assert!(
            html.contains("CT_AGENT_EDGE=portal.example:4433"),
            "carries the real edge host:mesh-port, not a placeholder"
        );
        // A real onboarding attempt hung forever waiting for /shared/edge-cert.der:
        // without CT_AGENT_EDGE_CERT_URL, ct-agent's cert fetch falls back to
        // polling a shared-docker-volume path that doesn't exist for an external
        // (non-docker-compose) agent, and waits indefinitely by design (main.rs) --
        // the fix is this page must always set it, not a behavior change to the
        // fallback itself (other deployments rely on that indefinite wait).
        assert!(
            html.contains("CT_AGENT_EDGE_CERT_URL=https://portal.example"),
            "sets the cert URL so an external agent self-fetches the CA root instead of \
             hanging forever waiting for the shared-volume path"
        );
        assert!(
            html.contains(".env"),
            "advises copying the tokens into a .env file on the exposing machine"
        );
        assert!(
            html.contains("copyCode(this)") && html.matches("copy-btn").count() >= 3,
            "every code block (tokens + build + run) has a copy button"
        );
        // The tokens section reads before the (collapsible) how-to-run steps.
        assert!(
            html.find("Save your tunnel's tokens").unwrap() < html.find("<details>").unwrap(),
            "the tokens are the first thing shown, ahead of the collapsible how-to"
        );

        // Windows/PowerShell users previously had no working "Run it" equivalent
        // at all (bash-only `source .env` + a forward-slash, extension-less
        // binary path). Both the bash and PowerShell variants must now be
        // present -- as a tab toggle, not a second full page -- and the .env
        // block itself must stay a single, unduplicated source of truth.
        assert!(html.contains(">bash<") && html.contains(">PowerShell<"), "both a bash and PowerShell tab are present");
        assert!(
            html.contains("set -a; source .env; set +a") && html.contains("./target/release/ct-agent onboard"),
            "the original bash run command is unchanged"
        );
        assert!(
            html.contains(".\\target\\release\\ct-agent.exe onboard"),
            "the PowerShell run command uses the Windows binary extension and backslash path"
        );
        assert!(
            html.contains("SetEnvironmentVariable") && html.contains("Get-Content .env"),
            "the PowerShell step does the same real work as bash's `source .env` -- parses \
             the file and exports each var into the process, since ct-agent only reads live \
             process env vars (no dotenv support)"
        );
        assert!(!html.contains("irm "), "no non-functional PowerShell one-liner shown (#75 still applies)");
        assert!(
            html.contains(r#"onclick="showTab(this,'run-bash')""#) && html.contains(r#"onclick="showTab(this,'run-powershell')""#),
            "the tabs actually toggle via the shared showTab() inline script, same style as copyCode()"
        );
        // The .env block itself is OS-agnostic and must appear exactly once,
        // not duplicated in a PowerShell-specific rendering.
        assert_eq!(html.matches("CT_AGENT_JOIN_TOKEN=").count(), 1, ".env content is not duplicated for PowerShell");
        // #113-ui-issuer: test_app() has no OIDC configured, so the channel-login
        // section (and its .env line) must be omitted entirely -- never a broken
        // placeholder shown as if it worked.
        assert!(!html.contains("CT_OIDC_ISSUER="), "no OIDC issuer line when OIDC isn't configured");
        assert!(!html.contains("ct-agent login"), "no channel-login section when OIDC isn't configured");
    }

    #[tokio::test]
    async fn install_page_bakes_the_real_oidc_issuer_into_the_env_block_when_configured() {
        // Same shape as test_app() (see above) but with oidc_issuer actually set --
        // isolate this one test rather than changing test_app()'s default, since
        // most other tests in this module assert install-page content assuming OIDC
        // is unconfigured (the more common self-hosted case without SSO set up).
        let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = portal_api_router(
            KEY,
            ledger,
            tunnels,
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            Some("https://auth.example/realms/ct-demo".to_string()),
            test_edge_mesh(),
            None,
        );
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        let (status, html) = get(&app, &format!("/portal/tunnels/{id}/install"), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);

        // The real value rides in the SAME .env block as the other tokens -- not a
        // separate copy-paste step, and never a placeholder the reader has to fill in.
        assert!(
            html.contains("CT_OIDC_ISSUER=https://auth.example/realms/ct-demo"),
            "the real issuer URL is baked directly into the .env block"
        );
        assert_eq!(html.matches("CT_OIDC_ISSUER=").count(), 1, "the issuer line is not duplicated");
        // The login command itself needs nothing typed beyond the binary name --
        // the .env sourced just above it already carries CT_OIDC_ISSUER.
        assert!(html.contains("<pre><code>./target/release/ct-agent login</code></pre>"), "bare login command, no repeated/placeholder issuer");
        assert!(html.contains("Agent-Fabric channels"), "the optional channel-login section is shown");
    }

    /// #512 was written to stop the ct-agent pin from scattering again — "seven pins with
    /// four different values caused the #502 class". It checked three of them.
    ///
    /// The portal HTML, `examples/help-site/Agent.Dockerfile` and that example's compose
    /// file were named explicitly; `docker/Dockerfile`, `scripts/build-ct-agent-wasm.sh`,
    /// `scripts/e2e-video-call/run.sh` and the two `Cargo.toml` git pins were not. They agree
    /// today only because someone bumped them by hand. The next bump that touches the three
    /// covered surfaces would pass this crate's tests with three pins left behind — which is
    /// exactly the failure #512 exists to prevent, reproduced by the guard's own scope.
    ///
    /// So the file set is derived: walk the repository and check every pin-shaped occurrence.
    /// A pin added in a file nobody thought of is covered on the day it is written.
    #[test]
    fn every_ct_agent_pin_matches_the_release() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("crates/<name> sits two levels below the repo root")
            .to_path_buf();
        let tag = std::fs::read_to_string(root.join("CT_AGENT_RELEASE"))
            .expect("CT_AGENT_RELEASE is readable")
            .trim()
            .to_string();

        // Only pin-SHAPED occurrences. A bare `vX.Y.Z` anywhere would drag in prose like
        // ct-client's "#507: was a v0.3.0-era rev", which is history, not a pin.
        let pin_forms = |line: &str| -> Vec<String> {
            let mut found = Vec::new();
            for (needle, skip) in [("CT_AGENT_REF=", 13), ("CT_AGENT_REF:-", 14)] {
                let mut rest = line;
                while let Some(i) = rest.find(needle) {
                    let v: String = rest[i + skip..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == 'v')
                        .collect();
                    if v.starts_with('v') && v.contains('.') {
                        found.push(v);
                    }
                    rest = &rest[i + skip..];
                }
            }
            if line.contains("ct-agent") {
                if let Some(i) = line.find("tag = \"") {
                    let v: String = line[i + 7..].chars().take_while(|c| *c != '"').collect();
                    if v.starts_with('v') {
                        found.push(v);
                    }
                }
            }
            found
        };

        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let skip = ["target", ".git", ".claude", "node_modules"];
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for e in entries.flatten() {
                let p = e.path();
                let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
                if p.is_dir() {
                    if !skip.contains(&name.as_str()) {
                        walk(&p, out);
                    }
                } else if matches!(
                    p.extension().and_then(|x| x.to_str()),
                    Some("toml") | Some("yml") | Some("yaml") | Some("sh")
                ) || name.starts_with("Dockerfile")
                    || name.ends_with(".Dockerfile")
                {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        walk(&root, &mut files);

        let mut checked = 0usize;
        let mut wrong: Vec<String> = Vec::new();
        for f in &files {
            let Ok(src) = std::fs::read_to_string(f) else { continue };
            for (n, line) in src.lines().enumerate() {
                for v in pin_forms(line) {
                    checked += 1;
                    if v != tag {
                        wrong.push(format!("{}:{} pins {v}", f.strip_prefix(&root).unwrap_or(f).display(), n + 1));
                    }
                }
            }
        }
        // A walk that found nothing passes exactly like a walk that found everything in
        // order. The count is the difference between "checked and clean" and "never ran".
        assert!(
            checked >= 5,
            "expected at least the five known pin sites, found {checked} -- the scan is not \
             reaching the repository (root: {})",
            root.display()
        );
        assert!(
            wrong.is_empty(),
            "these ct-agent pins disagree with CT_AGENT_RELEASE ({tag}) -- bump them together \
             or the fleet runs mixed versions (#502/#512): {wrong:#?}"
        );
    }

    #[tokio::test]
    async fn grants_are_owner_managed_via_http() {
        let app = test_app();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);

        // Non-owner cannot even view the sharing page.
        assert_eq!(
            get(&app, &format!("/portal/tunnels/{id}/grants"), Some("bob")).await.0,
            StatusCode::NOT_FOUND
        );
        // Non-owner cannot grant.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{id}/grants"), "bob", "grantee=mallory").await,
            StatusCode::NOT_FOUND
        );

        // Owner grants bob, then sees him listed.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", "grantee=bob").await,
            StatusCode::SEE_OTHER
        );
        let (status, html) = get(&app, &format!("/portal/tunnels/{id}/grants"), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("bob"), "grantee listed");

        // Owner revokes bob -> no longer listed.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{id}/grants/bob/delete"), "alice", "").await,
            StatusCode::SEE_OTHER
        );
        let (_s, after) = get(&app, &format!("/portal/tunnels/{id}/grants"), Some("alice")).await;
        assert!(after.contains("Not shared with anyone"), "grant removed");
    }

    #[tokio::test]
    async fn a_grant_lets_the_grantee_see_and_install_the_shared_tunnel() {
        // #29 fix: grants have real effect — the grantee sees the tunnel (read-only)
        // and is authorized to install an agent for it; a non-grantee gets neither.
        let app = test_app();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", "grantee=bob").await,
            StatusCode::SEE_OTHER
        );

        // bob sees the shared tunnel, marked, without owner actions. Key on the
        // tunnel's unique id (its install row), not the name — a common word like
        // "web" also appears in the create-form help text (#69 T69.1).
        let (_s, bob_list) = get(&app, "/portal/tunnels", Some("bob")).await;
        assert!(
            bob_list.contains(&format!("/portal/tunnels/{id}/install"))
                && bob_list.contains("shared with you"),
            "grantee sees the shared tunnel row"
        );
        assert!(!bob_list.contains(&format!("/portal/tunnels/{id}/delete")), "no revoke for a grantee");
        // ...and can install an agent for it (authorized, not just owner).
        assert_eq!(
            get(&app, &format!("/portal/tunnels/{id}/install"), Some("bob")).await.0,
            StatusCode::OK
        );

        // carol (no grant) sees nothing and cannot install. Key on the tunnel's
        // unique install row, not the name "web" (now a substring of the form help).
        assert!(
            !get(&app, "/portal/tunnels", Some("carol"))
                .await
                .1
                .contains(&format!("/portal/tunnels/{id}/install")),
            "non-grantee sees no row for the tunnel"
        );
        assert_eq!(
            get(&app, &format!("/portal/tunnels/{id}/install"), Some("carol")).await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn add_grant_rejects_empty_subject() {
        let app = test_app();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", "grantee=%20").await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn install_mints_a_fresh_single_use_token_each_request() {
        let app = test_app();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        let extract = |h: &str| {
            h.split("CT_AGENT_JOIN_TOKEN=")
                .nth(1)
                .and_then(|s| s.split([' ', '<']).next())
                .unwrap()
                .to_string()
        };
        let a = extract(&get(&app, &format!("/portal/tunnels/{id}/install?os=linux"), Some("alice")).await.1);
        let b = extract(&get(&app, &format!("/portal/tunnels/{id}/install?os=linux"), Some("alice")).await.1);
        assert_ne!(a, b, "a fresh token is minted per request");
        assert!(!a.is_empty());
    }

    /// #514: after a self-service claim, the SAME account's session re-fetches the
    /// owner-deposited grant from `GET /portal/channels/:channel/grant` -- before the
    /// deposit the claimed identity is listed with `grant: null` ("waiting"), and an
    /// unauthenticated fetch is refused. The persistent replacement for demo-side
    /// one-shot grant delivery (the sort#26 class).
    #[tokio::test]
    async fn a_claimed_member_refetches_its_deposited_grant_514() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::{GrantDepositOutcome, SqliteChannelStore};
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x6eu8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        assert!(channels.allowlist_add(&ch, "alice-owner", "nat@example.com", 1_000).unwrap());
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let holder_sk = SigningKey::from_bytes(&[0xc5u8; 32]);
        let holder_bytes = holder_sk.verifying_key().to_bytes();
        let noise = [0xd6u8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder_bytes, &noise)).to_bytes();
        let ch_hex = hex(&ch.0);
        let cookie = format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "subj-nat", "nat@example.com"));

        // Unauthenticated fetch: refused.
        let resp = app
            .clone()
            .oneshot(Request::get(format!("/portal/channels/{ch_hex}/grant")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Claim with the session, then fetch: identity listed, grant still null.
        let claim_body = serde_json::json!({
            "holder": hex(&holder_bytes),
            "noise_pubkey": hex(&noise),
            "noise_attestation": hex(&attest),
        })
        .to_string();
        let resp = app
            .clone()
            .oneshot(
                Request::post(format!("/portal/channels/{ch_hex}/claim"))
                    .header("content-type", "application/json")
                    .header("cookie", cookie.clone())
                    .body(Body::from(claim_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "claim succeeds");
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/portal/channels/{ch_hex}/grant"))
                    .header("cookie", cookie.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["identities"][0]["holder"], serde_json::json!(hex(&holder_bytes)));
        assert!(v["identities"][0]["grant"].is_null(), "no deposit yet: waiting state");

        // Owner deposits; the member's next fetch carries the grant bytes.
        // sig(128 hex) ‖ channel(64) ‖ holder(64) ‖ DIR ‖ rights ‖ deleg ‖ expires:
        // byte 128 (hex 256..258) is the direction -- 02 = Accept, so the page
        // prefills CT_CHANNEL_ROLE=accept (the #517-follow tester finding).
        let grant_hex = format!("{}{}{}02{}", "ab".repeat(64), hex(&ch.0), hex(&holder_bytes), "cd".repeat(10));
        assert_eq!(grant_hex.len(), 278, "wire-encoding length the endpoint validates");
        assert_eq!(
            channels.deposit_grant(&ch, "alice-owner", &holder_bytes, &grant_hex, 3_000).unwrap(),
            GrantDepositOutcome::Deposited
        );
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/portal/channels/{ch_hex}/grant"))
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["identities"][0]["grant"], serde_json::json!(grant_hex));

        // #514 slice 2: the RETURNING member's claim PAGE ships the deposited grant
        // filled into the onboarding block -- re-fetchable delivery in the UI, not
        // only the JSON endpoint.
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/portal/channels/{ch_hex}/claim"))
                    .header(
                        "cookie",
                        format!(
                            "ct_portal_session={}",
                            sign_session_with_email_for_test(KEY, "subj-nat", "nat@example.com")
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        assert!(
            html.contains(&format!("CT_CHANNEL_GRANT={grant_hex}")),
            "the returning member's page fills the deposited grant into the env block"
        );
        // #517-follow: the grant's direction byte (accept = "02" at hex 256..258)
        // prefills CT_CHANNEL_ROLE instead of the ask-your-owner placeholder.
        assert!(
            html.contains("CT_CHANNEL_ROLE=accept"),
            "the deposited grant's accept direction prefills the role"
        );
        // #523: the returning member's page carries the claimed-holder list (so the
        // claim script can detect a fresh-browser mismatch) and the hidden warn box.
        assert!(
            html.contains(&format!(r#"<script id="claimed-holders" type="application/json">["{}"]"#, hex(&holder_bytes))),
            "the claimed holder is embedded for client-side mismatch detection"
        );
        assert!(
            html.contains(r#"<div id="identity-mismatch" class="warn" style="display:none"></div>"#),
            "the (hidden) mismatch warn box is present for the script to fill"
        );
        assert!(
            !html.contains("CT_CHANNEL_ROLE=PASTE_INITIATE_OR_ACCEPT"),
            "no placeholder once the role is known from the grant"
        );
        assert!(
            !html.contains("PASTE_YOUR_CT_CHANNEL_GRANT_HERE") || html.contains("Your identities on this channel"),
            "the existing-identity block renders"
        );
    }

    /// #514 claim-invite: the shared fixture -- a channel owned by `alice-owner`, a
    /// holder identity with a real attestation, and the claim router. `nat` is NEVER
    /// allow-listed here: the invitation itself is the authorization under test.
    fn claim_invite_fixture() -> (
        Arc<crate::storage::SqliteChannelStore>,
        Router,
        ct_common::channel::ChannelId,
        [u8; 32],
        [u8; 32],
        [u8; 64],
    ) {
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x7au8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        let app = channel_claim_router(
            KEY,
            channels.clone(),
            None,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            "https://portal.example",
            "/nonexistent/ct-edge-ca.der",
        );
        let holder_sk = SigningKey::from_bytes(&[0xc9u8; 32]);
        let holder = holder_sk.verifying_key().to_bytes();
        let noise = [0xdau8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder, &noise)).to_bytes();
        (channels, app, ch, holder, noise, attest)
    }

    async fn get_invite_page(app: &Router, token: &str, cookie: Option<&str>) -> (StatusCode, String) {
        let mut req = Request::get(format!("/portal/claim?invite={token}"));
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn post_invite_confirm(app: &Router, token: &str, cookie: &str) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::post("/portal/claim/confirm")
                    .header("cookie", cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("invite={token}")))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// #514 claim-invite: an invite URL is a deep link like the per-channel claim page
    /// (#521) -- logged out, the visitor goes through login and comes BACK to this exact
    /// invitation, query string and all; only a well-formed token ever reaches the
    /// `Location` header.
    #[tokio::test]
    async fn claim_invite_page_bounces_a_logged_out_visitor_back_to_the_invite_514() {
        let (_channels, app, ..) = claim_invite_fixture();
        let token = "A".repeat(43);
        let resp = app
            .clone()
            .oneshot(Request::get(format!("/portal/claim?invite={token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(
            loc,
            format!("/portal?next=%2Fportal%2Fclaim%3Finvite%3D{token}"),
            "the login round-trip returns to the invitation itself"
        );
        // (that the portal accepts this target after the round-trip is asserted next to
        // `sanitized_next` itself, in portal.rs)

        for bad in ["%3Cscript%3E", "ab%0D%0ASet-Cookie%3A%20x%3D1", ""] {
            let resp = app
                .clone()
                .oneshot(Request::get(format!("/portal/claim?invite={bad}")).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                resp.headers().get("location").unwrap().to_str().unwrap(),
                "/portal",
                "{bad:?} must not reach a Location header"
            );
        }
        assert_eq!(claim_invite_login_target(None), "/portal");
        assert_eq!(claim_invite_login_target(Some("A".repeat(44).as_str())), "/portal", "wrong length");
    }

    /// #514 claim-invite: the whole path the decision describes -- owner mints, the
    /// participant (never allow-listed by hand) opens the link in their OWN session,
    /// sees channel + label, confirms, and the ordinary claim lands under THEIR subject.
    /// The link is then used up: a replay (same or another session) is a 410.
    #[tokio::test]
    async fn claim_invite_round_trip_claims_under_the_confirming_sessions_subject_514() {
        use crate::portal::sign_session_with_email_for_test;
        let (channels, app, ch, holder, noise, attest) = claim_invite_fixture();
        let ch_hex = hex(&ch.0);
        let now = unix_now();
        let (token, _expires_at) = channels
            .mint_claim_invite(&ch, "alice-owner", &holder, &noise, &attest, Some("sorter-7"), now)
            .unwrap()
            .expect("the owner mints");
        let nat = format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "subj-nat", "nat@example.com"));

        // The page: what the invitation is for, and a confirm form -- no claim yet.
        let (status, html) = get_invite_page(&app, &token, Some(nat.as_str())).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("sorter-7"), "label shown");
        assert!(html.contains(&format!("<code>{}…</code>", &ch_hex[..16])), "short channel id shown");
        assert!(html.contains(&format!(r#"name="invite" value="{token}""#)), "the form carries the token");
        assert!(html.contains(r#"action="/portal/claim/confirm""#));
        assert!(!channels.is_member(&ch, &holder).unwrap(), "GET never claims");

        // Confirm: membership under nat's subject, e-mail allow-listed under the owner,
        // redirect to the channels page with the notice.
        let resp = post_invite_confirm(&app, &token, &nat).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get("location").unwrap().to_str().unwrap(),
            format!("/portal/channels?claimed={ch_hex}")
        );
        assert!(channels.is_member(&ch, &holder).unwrap(), "the claim landed");
        let rows = channels.deposited_grants_for_subject(&ch, "subj-nat").unwrap();
        assert_eq!(rows.len(), 1, "recorded under the CONFIRMING session's subject");
        assert_eq!(rows[0].0, holder);
        assert!(rows[0].1.is_none(), "no grant deposited yet -- waiting state, as after any claim");
        assert!(
            channels.allowlist_contains(&ch, "nat@example.com").unwrap(),
            "the invitation allow-listed the confirming e-mail (visible on the owner console)"
        );
        let (status, _) = get(&app, &format!("/portal/channels?claimed={ch_hex}"), None).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "logged out, the channels page still bounces");
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/portal/channels?claimed={ch_hex}"))
                    .header("cookie", nat.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Claimed -- you're now a"), "success notice on the channels page");
        assert!(html.contains(&format!("/portal/channels/{ch_hex}/claim")), "links to the onboarding page");
        assert!(html.contains("Claimed</span>"), "and the invitation row shows as claimed");

        // Replays: 410 for the same session, 410 for another session, no second claim.
        let resp = post_invite_confirm(&app, &token, &nat).await;
        assert_eq!(resp.status(), StatusCode::GONE, "second confirm");
        let (status, html) = get_invite_page(&app, &token, Some(nat.as_str())).await;
        assert_eq!(status, StatusCode::GONE, "the page itself after use");
        assert!(html.contains("already been used"));
        let mallory = format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "subj-mallory", "mallory@example.com"));
        assert_eq!(post_invite_confirm(&app, &token, &mallory).await.status(), StatusCode::GONE);
        assert!(channels.deposited_grants_for_subject(&ch, "subj-mallory").unwrap().is_empty());
        assert!(!channels.allowlist_contains(&ch, "mallory@example.com").unwrap(), "a burnt link authorizes nobody");
    }

    /// #514 claim-invite: an expired invitation is a 410, an unknown one a 404, and a
    /// session with no verified e-mail is refused BEFORE the single-use token is spent
    /// -- in every case, nothing is claimed.
    #[tokio::test]
    async fn claim_invite_expired_is_410_unknown_is_404_and_never_a_claim_514() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::ClaimInviteLookup;
        let (channels, app, ch, holder, noise, attest) = claim_invite_fixture();
        let nat = format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "subj-nat", "nat@example.com"));

        // Minted at unix 1_000 -> expired 15 minutes later, long before "now".
        let (stale, _) = channels
            .mint_claim_invite(&ch, "alice-owner", &holder, &noise, &attest, None, 1_000)
            .unwrap()
            .unwrap();
        let (status, html) = get_invite_page(&app, &stale, Some(nat.as_str())).await;
        assert_eq!(status, StatusCode::GONE);
        assert!(html.contains("expired"));
        assert_eq!(post_invite_confirm(&app, &stale, &nat).await.status(), StatusCode::GONE);
        assert!(!channels.is_member(&ch, &holder).unwrap());

        // Well-formed but never minted, and outright malformed: 404 either way.
        for unknown in ["B".repeat(43), "not-a-token".to_string()] {
            let (status, _) = get_invite_page(&app, &unknown, Some(nat.as_str())).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");
            assert_eq!(post_invite_confirm(&app, &unknown, &nat).await.status(), StatusCode::NOT_FOUND, "{unknown}");
        }
        assert!(!channels.is_member(&ch, &holder).unwrap());

        // A valid invitation opened by a session WITHOUT a verified e-mail: refused, and
        // the invitation stays usable for a session that has one.
        let now = unix_now();
        let (fresh, _) = channels
            .mint_claim_invite(&ch, "alice-owner", &holder, &noise, &attest, Some("sorter-8"), now)
            .unwrap()
            .unwrap();
        let no_email = session_header("subj-anon");
        let (status, _) = get_invite_page(&app, &fresh, Some(no_email.as_str())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(post_invite_confirm(&app, &fresh, &no_email).await.status(), StatusCode::FORBIDDEN);
        assert!(
            matches!(channels.claim_invite(&fresh, now).unwrap(), ClaimInviteLookup::Valid(_)),
            "not burnt by the refused attempt"
        );
        assert!(!channels.is_member(&ch, &holder).unwrap());
        assert_eq!(post_invite_confirm(&app, &fresh, &nat).await.status(), StatusCode::SEE_OTHER);
        assert!(channels.is_member(&ch, &holder).unwrap(), "the verified session still gets to use it");
    }

    #[tokio::test]
    async fn channel_claim_requires_a_verified_session_email_on_the_allowlist_248() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x5cu8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        assert!(channels.allowlist_add(&ch, "alice-owner", "nat@example.com", 1_000).unwrap());
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let holder_sk = SigningKey::from_bytes(&[0xc3u8; 32]);
        let holder_bytes = holder_sk.verifying_key().to_bytes();
        let noise = [0xd4u8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder_bytes, &noise)).to_bytes();
        let body = |holder: &[u8; 32], noise: &[u8; 32], attest: &[u8; 64]| {
            serde_json::json!({
                "holder": hex(holder),
                "noise_pubkey": hex(noise),
                "noise_attestation": hex(attest),
            })
            .to_string()
        };
        let ch_hex = hex(&ch.0);
        let post = |cookie: Option<String>, body: String| {
            let mut req = Request::post(format!("/portal/channels/{ch_hex}/claim")).header("content-type", "application/json");
            if let Some(c) = &cookie {
                req = req.header("cookie", c.clone());
            }
            app.clone().oneshot(req.body(Body::from(body)).unwrap())
        };

        // No session at all -> 401.
        assert_eq!(
            post(None, body(&holder_bytes, &noise, &attest)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        // A session with NO verified email (plain `sign_session_for_test`) -> 403.
        let unverified_cookie = format!("ct_portal_session={}", sign_session_for_test(KEY, "someone"));
        assert_eq!(
            post(Some(unverified_cookie), body(&holder_bytes, &noise, &attest)).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "no verified email on the session -> can't claim"
        );

        // A verified email NOT on the allow-list -> 403, and no member is recorded.
        let stranger_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "stranger", "stranger@example.com"));
        assert_eq!(
            post(Some(stranger_cookie), body(&holder_bytes, &noise, &attest)).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert!(!channels.is_member(&ch, &holder_bytes).unwrap());

        // The allow-listed verified email succeeds and becomes a real member.
        let allowed_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "nat-subject", "nat@example.com"));
        let resp = post(Some(allowed_cookie.clone()), body(&holder_bytes, &noise, &attest)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(channels.is_member(&ch, &holder_bytes).unwrap());

        // A forged/unattested Noise key is rejected even for an allow-listed email (#101).
        let other_holder = [0x99u8; 32];
        let s = post(Some(allowed_cookie), body(&other_holder, &noise, &[0u8; 64])).await.unwrap().status();
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(!channels.is_member(&ch, &other_holder).unwrap());
    }

    /// Proves the CLIENT-SIDE JS preimage builder in [`CLAIM_SCRIPT_TEMPLATE`]'s
    /// `memberNoiseAttestBytes` is byte-identical to the server-side
    /// [`ct_common::channel::member_noise_attest_bytes`] a browser-generated claim signature
    /// must match to verify. A real browser can't run inside this test suite, so this mirrors
    /// the JS algorithm in Rust byte-for-byte -- domain length-prefixed `u32-LE` || domain ||
    /// channel(32) || holder(32) || noise_pubkey(32), read straight off `CLAIM_SCRIPT_TEMPLATE`'s
    /// `memberNoiseAttestBytes`/`hexToBytes`/`concatBytes` above -- and checks it against
    /// [`ct_common::channel::member_noise_attest_bytes`] (`crates/common/src/channel.rs:760-771`)
    /// built via [`ct_common::preimage::Preimage`] (`crates/common/src/preimage.rs:39-58` for the
    /// `u32-LE length || domain` seed, `:91-95` for `var_bytes`, though this preimage only uses
    /// `.fixed()` after the domain since channel/holder/noise_pubkey are all fixed-32-byte
    /// fields). Then signs the JS-computed preimage with a real ed25519 key and confirms the
    /// SAME verifier `do_claim` calls, [`ct_common::channel::verify_member_noise_attestation`],
    /// accepts it -- proving a browser-generated signature really does verify server-side, not
    /// just that the byte builder happens to match in isolation. A byte-layout drift here would
    /// be a SILENT correctness bug (every browser-generated claim would fail verification with
    /// no clear error, since `holderSign` itself can't tell it signed the "wrong" bytes) -- this
    /// is the regression guard for that.
    #[test]
    fn member_noise_attest_bytes_js_reimplementation_matches_the_server_side_byte_layout() {
        use ct_common::channel::{verify_member_noise_attestation, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        // Byte-for-byte port of CLAIM_SCRIPT_TEMPLATE's memberNoiseAttestBytes (JS
        // reimplemented in Rust here, since the test suite can't execute browser JS).
        fn js_member_noise_attest_bytes(channel: &[u8; 32], holder: &[u8; 32], noise_pubkey: &[u8; 32]) -> Vec<u8> {
            let domain = b"ct-a2a-noise-attest-v1";
            let mut out = Vec::new();
            out.extend_from_slice(&(domain.len() as u32).to_le_bytes());
            out.extend_from_slice(domain);
            out.extend_from_slice(channel);
            out.extend_from_slice(holder);
            out.extend_from_slice(noise_pubkey);
            out
        }

        let channel = ChannelId([0x11u8; 32]);
        let holder_sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let holder_pub = holder_sk.verifying_key().to_bytes();
        let noise_pubkey = [0x33u8; 32];

        let js_bytes = js_member_noise_attest_bytes(&channel.0, &holder_pub, &noise_pubkey);
        let server_bytes = ct_common::channel::member_noise_attest_bytes(&channel, &holder_pub, &noise_pubkey);
        assert_eq!(js_bytes, server_bytes, "the JS reimplementation's preimage bytes must match the server's exactly");

        // Sign the JS-computed preimage with a real holder key -- exactly what wasm.holderSign
        // does in the browser -- and confirm the real server-side verifier accepts it.
        let signature: [u8; 64] = holder_sk.sign(&js_bytes).to_bytes();
        assert!(
            verify_member_noise_attestation(&channel, &holder_pub, &noise_pubkey, &signature),
            "a signature over the JS-computed preimage must verify against the real server-side verifier"
        );

        // A signature over a DIFFERENT noise_pubkey must NOT verify against the original --
        // proves this check isn't accidentally too weak to catch a real byte-layout mismatch.
        let wrong_noise = [0x44u8; 32];
        let wrong_bytes = js_member_noise_attest_bytes(&channel.0, &holder_pub, &wrong_noise);
        let wrong_sig: [u8; 64] = holder_sk.sign(&wrong_bytes).to_bytes();
        assert!(!verify_member_noise_attestation(&channel, &holder_pub, &noise_pubkey, &wrong_sig));
    }

    /// A malformed channel id (only reachable via a hand-crafted URL) must render a plain error
    /// card with NO `<script>` emitted at all -- `claim_html` splices `channel_hex` straight into
    /// a `<script>` body for a valid one, so an attacker-controlled value must never reach that
    /// path unvalidated (see `claim_html`'s own doc comment on why HTML-escaping alone isn't
    /// sufficient there).
    #[tokio::test]
    async fn claim_page_rejects_a_malformed_channel_id_before_ever_emitting_the_identity_script() {
        use crate::storage::SqliteChannelStore;

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let app = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        let (status, html) = get(&app, "/portal/channels/not-hex-and-also-not-64-chars/claim", Some("nat-subject")).await;
        assert_eq!(status, StatusCode::OK, "renders an error page, not a raw error status");
        assert!(html.contains("Malformed channel id"));
        assert!(!html.contains("<script type=\"module\">"), "no identity-generation script for a malformed channel id");
        assert!(!html.contains("ct_agent_wasm.js"), "never references the wasm bundle for a malformed channel id");
    }

    /// The claim page's in-browser identity-generation script: present for a real channel,
    /// loads the SAME `ct-agent-wasm` bundle [`serve_ct_agent_wasm_js`]/[`serve_ct_agent_wasm_bg`]
    /// serve, and has the real (hex-validated) channel id spliced in -- not the CLI-paste form
    /// this replaced.
    #[tokio::test]
    async fn claim_page_embeds_the_in_browser_identity_script_with_the_real_channel_hex() {
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::ChannelId;

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x6bu8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        let app = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let ch_hex = hex(&ch.0);

        let (status, html) = get(&app, &format!("/portal/channels/{ch_hex}/claim"), Some("nat-subject")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(r#"<script type="module">"#), "the identity-generation script is present");
        assert!(html.contains(r#"import init, * as wasm from "/portal/static/ct_agent_wasm.js""#));
        assert!(html.contains(&format!(r#"const CHANNEL_HEX = "{ch_hex}""#)), "the real channel hex is spliced in");
        assert!(!html.contains("ct-agent channel member-material"), "the old CLI-paste instructions are gone");
        assert!(html.contains(r#"id="f-holder""#) && html.contains(r#"id="f-noise-pubkey""#) && html.contains(r#"id="f-noise-attestation""#));
        assert!(html.contains(r#"id="claim-submit" disabled"#), "submit starts disabled until identity generation finishes");
    }

    /// The two static routes the in-browser script depends on: present, and served with the
    /// exact `Content-Type`s a browser needs (`application/javascript` for the glue module,
    /// `application/wasm` for the binary -- the latter is what gates
    /// `WebAssembly.instantiateStreaming`'s fast path).
    #[tokio::test]
    async fn ct_agent_wasm_static_routes_serve_with_the_correct_content_types() {
        use crate::storage::SqliteChannelStore;

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let app = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        let resp = app
            .clone()
            .oneshot(Request::get("/portal/static/ct_agent_wasm.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap(), "application/javascript");

        let resp = app
            .oneshot(Request::get("/portal/static/ct_agent_wasm_bg.wasm").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap(), "application/wasm");
    }

    #[tokio::test]
    async fn claim_page_renders_the_form_when_logged_in_and_claims_via_the_html_form_248() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x7au8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        assert!(channels.allowlist_add(&ch, "alice-owner", "nat@example.com", 1_000).unwrap());
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let ch_hex = hex(&ch.0);

        // Logged out -> bounced to the portal, not the form.
        let (status, _) = get(&app, &format!("/portal/channels/{ch_hex}/claim"), None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        // Logged in -> the form renders with the channel pre-filled.
        let (status, html) = get(&app, &format!("/portal/channels/{ch_hex}/claim"), Some("nat-subject")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&ch_hex), "channel hex is pre-filled into the form");
        assert!(html.contains("name=\"holder\""));
        let holder_sk = SigningKey::from_bytes(&[0xc3u8; 32]);
        let holder_bytes = holder_sk.verifying_key().to_bytes();
        let noise = [0xd4u8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder_bytes, &noise)).to_bytes();
        let form = format!(
            "holder={}&noise_pubkey={}&noise_attestation={}",
            hex(&holder_bytes),
            hex(&noise),
            hex(&attest)
        );

        // A verified session email NOT on the allow-list -> the page re-renders with an error, no member recorded.
        let stranger_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "stranger", "stranger@example.com"));
        let resp = app
            .clone()
            .oneshot(
                Request::post(format!("/portal/channels/{ch_hex}/claim-form"))
                    .header("cookie", stranger_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "re-renders the page (not a raw 403) with the error inline");
        let body_text = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body_text.contains("Could not claim"));
        assert!(!channels.is_member(&ch, &holder_bytes).unwrap());

        // The allow-listed verified email succeeds via the HTML form and becomes a real member.
        let allowed_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "nat-subject", "nat@example.com"));
        let resp = app
            .clone()
            .oneshot(
                Request::post(format!("/portal/channels/{ch_hex}/claim-form"))
                    .header("cookie", allowed_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_text = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body_text.contains("Claimed"));
        assert!(channels.is_member(&ch, &holder_bytes).unwrap());
    }

    /// Post-claim onboarding follow-up (live support case: a Windows client whose
    /// network blocked the channel broker/relay ports outright, 4435/4436). A
    /// successful claim must now hand the member a real, ready-to-fill `.env`
    /// (broker/relay/front-door filled in for real, exactly like `install_page`'s
    /// tunnel `.env`) -- but the two PRIVATE keys AND the operator-signed grant
    /// must never be anything but clearly-labeled placeholders, since this server
    /// has never held any of the three private keys involved (the member's holder
    /// key, the member's Noise key, or the channel operator's key).
    #[tokio::test]
    async fn successful_claim_shows_a_real_onboarding_env_with_private_material_as_placeholders() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x5eu8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        assert!(channels.allowlist_add(&ch, "alice-owner", "nat@example.com", 1_000).unwrap());

        // A real edge CA root DER on disk -- the front door must be live-fetched
        // from here, never hardcoded/baked in (the whole point of #345/GET /pki/ca
        // being the live source of truth this reuses).
        let der: &[u8] = b"\x30\x82\x01\x0a-fake-edge-ca-root-der";
        let cert_path = std::env::temp_dir().join(format!("ct-cp-claim-onboarding-ca-{}.der", std::process::id()));
        std::fs::write(&cert_path, der).unwrap();
        let cert_path_str = cert_path.to_string_lossy().into_owned();

        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", &cert_path_str);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let ch_hex = hex(&ch.0);
        let holder_sk = SigningKey::from_bytes(&[0xc7u8; 32]);
        let holder_bytes = holder_sk.verifying_key().to_bytes();
        let holder_hex = hex(&holder_bytes);
        let noise = [0xd8u8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder_bytes, &noise)).to_bytes();
        let form = format!("holder={}&noise_pubkey={}&noise_attestation={}", holder_hex, hex(&noise), hex(&attest));

        let allowed_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "nat-subject", "nat@example.com"));
        let resp = app
            .oneshot(
                Request::post(format!("/portal/channels/{ch_hex}/claim-form"))
                    .header("cookie", allowed_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        let _ = std::fs::remove_file(&cert_path);

        assert!(html.contains("Claimed"));

        // Real, filled-in deployment-wide values -- broker/relay always real; the
        // front door real too since the CA root file existed above.
        assert!(html.contains("CT_CHANNEL_BROKER=portal.example:4435"), "real broker host:port");
        assert!(html.contains("CT_CHANNEL_RELAY=portal.example:4436"), "real relay host:port");
        assert!(html.contains("CT_CHANNEL_FRONT_DOOR=portal.example:443"), "real front-door host:port");
        assert!(
            html.contains(&format!("CT_CHANNEL_FRONT_DOOR_CERT={}", hex(der))),
            "the front-door cert is the REAL edge CA root DER read live from disk, hex-encoded -- \
             the same bytes GET /pki/ca serves, not a hardcoded value that goes stale on rotation"
        );

        // The grant command is pre-filled with the REAL channel id + the member's
        // just-claimed holder key, so the owner only pastes one command.
        assert!(html.contains(&format!("CT_GRANT_CHANNEL={ch_hex}")), "grant command carries the real channel id");
        assert!(
            html.contains(&format!("CT_GRANT_MEMBER_HOLDER={holder_hex}")),
            "grant command carries the member's real just-claimed holder key"
        );
        assert!(html.contains("ct-agent channel grant"), "the real ct-agent CLI invocation the owner runs");

        // SECURITY: never a real private key, never a real grant -- both are
        // categorically impossible for this server to produce, and must stay
        // obvious, unmistakable placeholders. Assert the placeholder text is
        // present and that neither of the member's actually-generated SECRET
        // values (which this test never even submits to the server) could
        // possibly appear.
        assert!(
            html.contains("CT_CHANNEL_HOLDER_KEY=PASTE_YOUR_PRIVATE_HOLDER_KEY_HERE"),
            "holder private key stays an unmistakable placeholder"
        );
        assert!(
            html.contains("CT_CHANNEL_NOISE_KEY=PASTE_YOUR_PRIVATE_NOISE_KEY_HERE"),
            "Noise private key stays an unmistakable placeholder"
        );
        assert!(
            html.contains("CT_CHANNEL_GRANT=PASTE_YOUR_CT_CHANNEL_GRANT_HERE"),
            "the grant stays an unmistakable placeholder -- this server never held the operator \
             key and categorically cannot issue one"
        );
        assert!(
            html.contains("this server has never held either") || html.contains("this server never holds the operator key"),
            "explains WHY these stay placeholders, not just that they do"
        );

        // Both bash and PowerShell "Run it" tabs, same toggle mechanism as install_page.
        assert!(html.contains(r#"onclick="showTab(this,'channel-run-bash')""#));
        assert!(html.contains(r#"onclick="showTab(this,'channel-run-powershell')""#));
        assert!(html.contains("set -a; source .env; set +a") && html.contains("ct-agent channel"), "bash run command");
        assert!(html.contains(".\\ct-agent.exe channel"), "PowerShell run command");
        assert!(
            html.matches("CT_CHANNEL_BROKER=").count() == 1,
            "the .env block itself is not duplicated for the PowerShell tab"
        );
    }

    /// Graceful "absent -> omitted" behavior (matching `install_page`'s own
    /// convention, e.g. its `hostname_line`): a deployment that hasn't published
    /// its edge CA root yet must cleanly omit the `:443` front-door lines, not
    /// error the whole onboarding block.
    #[tokio::test]
    async fn onboarding_omits_the_front_door_cleanly_when_the_edge_hasnt_published_its_cert_yet() {
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x5fu8; 32]);
        assert!(channels.register_channel(&ch, &[0x22u8; 32], "alice-owner").unwrap());
        assert!(channels.allowlist_add(&ch, "alice-owner", "nat@example.com", 1_000).unwrap());

        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let ch_hex = hex(&ch.0);
        let holder_sk = SigningKey::from_bytes(&[0xc9u8; 32]);
        let holder_bytes = holder_sk.verifying_key().to_bytes();
        let noise = [0xdau8; 32];
        let attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder_bytes, &noise)).to_bytes();
        let form = format!("holder={}&noise_pubkey={}&noise_attestation={}", hex(&holder_bytes), hex(&noise), hex(&attest));

        let allowed_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "nat-subject", "nat@example.com"));
        let resp = app
            .oneshot(
                Request::post(format!("/portal/channels/{ch_hex}/claim-form"))
                    .header("cookie", allowed_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();

        assert!(html.contains("Claimed"));
        assert!(html.contains("CT_CHANNEL_BROKER=portal.example:4435"), "broker/relay stay real+present");
        assert!(html.contains("CT_CHANNEL_RELAY=portal.example:4436"));
        assert!(!html.contains("CT_CHANNEL_FRONT_DOOR="), "front-door lines cleanly absent, not an error");
        assert!(!html.contains("CT_CHANNEL_FRONT_DOOR_CERT="));
        assert!(
            html.contains("hasn't published its edge CA root yet"),
            "explains WHY the fallback is unavailable on this deployment"
        );
    }

    #[tokio::test]
    async fn channels_page_lists_only_the_sessions_own_invitations_with_claim_status() {
        // Self-service discoverability (2026-08-01): GET /portal/channels is the
        // account page's "Your Channels" view -- must show only the logged-in
        // session's own (verified-email-matched) invitations, with correct
        // pending/claimed status, and never another subject's.
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::ChannelId;

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ch_pending = ChannelId([0x91u8; 32]);
        let ch_claimed = ChannelId([0x92u8; 32]);
        let ch_other_user = ChannelId([0x93u8; 32]);
        let op = [0x22u8; 32];
        assert!(channels.register_channel(&ch_pending, &op, "owner").unwrap());
        assert!(channels.register_channel(&ch_claimed, &op, "owner").unwrap());
        assert!(channels.register_channel(&ch_other_user, &op, "owner").unwrap());
        assert!(channels.allowlist_add(&ch_pending, "owner", "nat@example.com", 1_000).unwrap());
        assert!(channels.allowlist_add(&ch_claimed, "owner", "nat@example.com", 1_100).unwrap());
        assert!(channels.allowlist_add(&ch_other_user, "owner", "someone-else@example.com", 1_200).unwrap());
        assert!(channels
            .claim_via_allowlist(&ch_claimed, "nat@example.com", &[0xc3u8; 32], &[0xd4u8; 32], &[0u8; 64], 2_000, None)
            .unwrap().claimed());

        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

        // Logged out -> bounced, not a raw 401/500.
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/channels").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);

        // Logged in as nat -> sees exactly her two invitations, correct status each,
        // and never the other user's channel (no cross-subject leakage).
        let nat_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "nat-subject", "nat@example.com"));
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/channels").header("cookie", nat_cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains(&hex(&ch_pending.0)), "pending channel listed");
        assert!(body.contains(&hex(&ch_claimed.0)), "claimed channel listed");
        assert!(!body.contains(&hex(&ch_other_user.0)), "another user's invitation never shown");
        assert!(body.contains("Pending"), "pending status shown");
        assert!(body.contains("Claimed"), "claimed status shown");
        // The pending channel gets a Claim link; a claimed one shouldn't repeat it.
        assert!(body.contains(&format!("/portal/channels/{}/claim", hex(&ch_pending.0))));

        // A different verified email with no invitations -> empty state, not an error.
        let stranger_cookie = format!(
            "ct_portal_session={}",
            sign_session_with_email_for_test(KEY, "stranger-subject", "stranger@example.com")
        );
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/channels").header("cookie", stranger_cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("No channel invitations yet"));
    }

    #[tokio::test]
    async fn channels_page_shows_the_account_s_channel_quota_like_tunnels_page_does() {
        // 2026-09-01 operator ask: `/portal/tunnels` has always shown "using X of Y
        // included in your plan" -- `/portal/channels` never did, even though the
        // same per-account `max_channels` limit (`new_channel_submit`) already
        // governs it. This is the parity fix.
        use crate::portal::sign_session_with_email_for_test;
        use crate::storage::SqliteChannelStore;
        use ct_common::channel::ChannelId;

        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let ledger = Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap());
        let op = [0x22u8; 32];
        assert!(channels.register_channel(&ChannelId([0x01u8; 32]), &op, "alice-subject").unwrap());
        assert!(channels.register_channel(&ChannelId([0x02u8; 32]), &op, "alice-subject").unwrap());
        let account = ledger.account_for_subject("alice-subject").unwrap();
        ledger.set_max_channels(&account, 5).unwrap();

        let app = channel_claim_router(KEY, channels, None, ledger, "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "alice-subject", "alice@example.com"));
        let resp = app
            .oneshot(Request::get("/portal/channels").header("cookie", cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            body.contains(r#"Using <strong>2</strong> of <strong>5</strong> channels included in your plan"#),
            "quota bar missing or wrong -- body: {body}"
        );
        assert!(body.contains(r#"class="quota-bar""#), "quota-bar widget missing -- body: {body}");
    }

    /// The owner-side console added alongside the "search by name" picker: create a
    /// channel entirely from the browser, see it in "Channels you own", and confirm a
    /// non-owner is refused the manage page -- the exact gap #666-follow-up found live
    /// (no portal path existed anywhere for this before).
    #[tokio::test]
    async fn new_channel_creates_it_and_lists_it_owner_scoped() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let operator_hex = "aa".repeat(32);

        // Logged out -> bounced.
        assert_eq!(get(&app, "/portal/channels/new", None).await.0, StatusCode::SEE_OTHER);

        // Malformed operator_pubkey -> re-renders the form with an error, not a 500.
        let status = post_form(&app, "/portal/channels/new", "alice", "operator_pubkey=not-hex").await;
        assert_eq!(status, StatusCode::OK, "re-renders the form (200), doesn't redirect on a validation error");

        // A real create redirects straight to the new channel's manage page.
        let resp = post_form_response(&app, "/portal/channels/new", "alice", &format!("operator_pubkey={operator_hex}")).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap().to_string();
        assert!(location.starts_with("/portal/channels/") && location.contains("/manage?created=true"), "{location}");
        let channel_hex = location.trim_start_matches("/portal/channels/").split('/').next().unwrap().to_string();

        // Owned channels round-trip through the storage layer for real.
        let owned = channels.channels_owned_by("alice").unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(hex(&owned[0].0), channel_hex);
        assert_eq!(channels.operator_pubkey(&owned[0]).unwrap().map(|o| hex(&o)), Some(operator_hex.clone()));

        // Shows up on the owner's "your channels" page...
        let (_s, list_html) = get(&app, "/portal/channels", Some("alice")).await;
        assert!(list_html.contains(&channel_hex), "owned channel listed");
        assert!(list_html.contains(&format!("/portal/channels/{channel_hex}/manage")), "links to manage");

        // ...the owner can open the manage page (with the just-created banner)...
        let (status, manage_html) = get(&app, &format!("/portal/channels/{channel_hex}/manage?created=true"), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(manage_html.contains("Channel created"));
        assert!(manage_html.contains(&operator_hex), "operator pubkey shown");
        // A copy-to-clipboard button for both the channel id and the operator pubkey
        // -- pasting these into `ct-agent channel` env config is the whole point of
        // showing them, and triple-click-select is unnecessary friction a one-click
        // copy removes.
        assert!(manage_html.contains(&format!("copyText(this,'{channel_hex}')")), "channel id has a copy button");
        assert!(manage_html.contains(&format!("copyText(this,'{operator_hex}')")), "operator pubkey has a copy button");

        // ...but a non-owner is refused, not shown a leaked page.
        assert_eq!(get(&app, &format!("/portal/channels/{channel_hex}/manage"), Some("bob")).await.0, StatusCode::FORBIDDEN);
        // An unknown channel id -> not found, distinct from a real 403.
        assert_eq!(
            get(&app, &format!("/portal/channels/{}/manage", "bb".repeat(32)), Some("alice")).await.0,
            StatusCode::FORBIDDEN,
            "members_of can't distinguish unknown-channel from not-owner by design -- both 403"
        );
    }

    /// #113-ui-email follow-up to #492: every OTHER channel page (the owned-channels
    /// list, the manage page) threads the session's verified email into `page()`'s
    /// shared "Signed in as" nav line -- `/portal/channels/new` alone forgot to,
    /// both on first load and on every re-render after a validation error. Found
    /// live by the operator ("bei der channel registrierung sehe ich keine mail
    /// adresse") while creating a channel via SSO.
    #[tokio::test]
    async fn new_channel_page_shows_the_signed_in_email_113() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let app = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        let resp = app
            .clone()
            .oneshot(
                Request::get("/portal/channels/new")
                    .header("cookie", session_header_with_email("alice", "alice@example.com"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Signed in as") && html.contains("alice@example.com"), "GET /new: {html}");

        // Also on the re-rendered form after a validation error -- not just the
        // clean initial load (this is exactly the path new_channel_html's second
        // and third call sites take, both previously hardcoded `None`).
        let resp = app
            .oneshot(
                Request::post("/portal/channels/new")
                    .header("cookie", session_header_with_email("alice", "alice@example.com"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("operator_pubkey=not-hex"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Signed in as") && html.contains("alice@example.com"), "POST /new validation error: {html}");
    }

    /// #113-ui-limits: channels had no cap at all before this. Proves the portal's
    /// own creation path (not just the storage-layer method) actually enforces the
    /// per-account limit end to end, and that a refused attempt creates nothing.
    #[tokio::test]
    async fn new_channel_submit_enforces_the_per_account_channel_limit() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ledger = Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap());
        let account = ledger.account_for_subject("alice").unwrap();
        ledger.set_max_channels(&account, 1).unwrap();
        let app = channel_claim_router(KEY, channels.clone(), None, ledger, "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let operator_hex = "aa".repeat(32);

        // First channel: under the limit, succeeds.
        let resp = post_form_response(&app, "/portal/channels/new", "alice", &format!("operator_pubkey={operator_hex}")).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "first channel is under the limit of 1");
        assert_eq!(channels.channels_owned_by("alice").unwrap().len(), 1);

        // Second channel: alice is already at her limit of 1 -- refused, not created.
        let resp2 = post_form_response(&app, "/portal/channels/new", "alice", &format!("operator_pubkey={operator_hex}")).await;
        assert_eq!(resp2.status(), StatusCode::OK, "over the limit re-renders the form, doesn't redirect as if it worked");
        let body = String::from_utf8(to_bytes(resp2.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("100 channels per account"), "names the actual limit reason: {body}");
        assert_eq!(channels.channels_owned_by("alice").unwrap().len(), 1, "still just the one channel -- the refused attempt created nothing");
    }

    /// Adding a member from the manage page enforces the exact same #101 SEC101b
    /// attestation check the JSON API (`channel_add_member`) and the claim flow
    /// (`do_claim`) already do -- proven here rather than assumed, since this is a
    /// THIRD independent call site for the same security-critical check.
    #[tokio::test]
    async fn manage_add_member_enforces_attestation_and_round_trips_removal() {
        use ct_common::channel::{member_noise_attest_bytes, ChannelId};
        use ed25519_dalek::{Signer, SigningKey};

        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x11; 32]);
        channels.register_channel(&ch, &[0x22; 32], "alice").unwrap();
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let ch_hex = hex(&ch.0);

        let holder_sk = SigningKey::from_bytes(&[0x33; 32]);
        let holder = holder_sk.verifying_key().to_bytes();
        let noise = [0x44u8; 32];
        let good_attest = holder_sk.sign(&member_noise_attest_bytes(&ch, &holder, &noise)).to_bytes();
        let holder_hex = hex(&holder);
        let noise_hex = hex(&noise);

        // A forged/wrong attestation is refused, not silently accepted.
        let bad_attest_hex = "00".repeat(64);
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/add-member"),
            "alice",
            &format!("holder={holder_hex}&noise_pubkey={noise_hex}&noise_attestation={bad_attest_hex}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(resp.headers().get("location").unwrap().to_str().unwrap().contains("error="));
        assert!(channels.members_of(&ch, "alice").unwrap().unwrap().is_empty(), "forged attestation never added");

        // A non-owner can't add a member either, even with a genuinely valid attestation.
        let good_attest_hex = hex(&good_attest);
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/add-member"),
            "mallory",
            &format!("holder={holder_hex}&noise_pubkey={noise_hex}&noise_attestation={good_attest_hex}"),
        )
        .await;
        assert!(resp.headers().get("location").unwrap().to_str().unwrap().contains("not+the+channel+owner"));
        assert!(channels.members_of(&ch, "alice").unwrap().unwrap().is_empty());

        // The real owner, with a genuinely valid attestation, succeeds.
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/add-member"),
            "alice",
            &format!("holder={holder_hex}&noise_pubkey={noise_hex}&noise_attestation={good_attest_hex}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(!resp.headers().get("location").unwrap().to_str().unwrap().contains("error="));
        let members = channels.members_of(&ch, "alice").unwrap().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(hex(&members[0].0), holder_hex);

        let (_s, manage_html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(manage_html.contains(&holder_hex), "new member listed on the manage page");
        assert!(manage_html.contains(&format!("copyText(this,'{holder_hex}')")), "member holder pubkey has a copy button");
        assert!(
            manage_html.contains(&format!("/portal/channels/{ch_hex}/manage/remove-member/{holder_hex}")),
            "a remove form is offered for it"
        );
        // #514-follow: added directly by the owner (never claimed via the self-service
        // link), so no identity is on file for it -- shown as such, not silently blank.
        assert!(
            manage_html.contains("unclaimed (added directly)"),
            "a directly-added member is labeled unclaimed, not misattributed"
        );

        // Remove round-trips cleanly.
        assert_eq!(
            post_form(&app, &format!("/portal/channels/{ch_hex}/manage/remove-member/{holder_hex}"), "alice", "").await,
            StatusCode::SEE_OTHER
        );
        assert!(channels.members_of(&ch, "alice").unwrap().unwrap().is_empty(), "removed");
    }

    /// #514-follow: scimbe's own feedback on the manage dialog -- members were
    /// listed with a working Remove button already, but a CLAIMED member's row
    /// showed only the opaque holder pubkey, never who (which portal identity)
    /// claimed it. `channel_member_subjects` already recorded this at claim time;
    /// this proves the manage page now surfaces it.
    #[tokio::test]
    async fn manage_page_shows_who_claimed_a_member() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ct_common::channel::ChannelId([0x66; 32]);
        channels.register_channel(&ch, &[0x77; 32], "alice").unwrap();
        channels.allowlist_add(&ch, "alice", "bob@example.com", 500).unwrap();

        let holder = [0x88u8; 32];
        // The store method itself doesn't verify the attestation cryptographically
        // (that's `do_claim`'s job before it calls this, per the method's own doc) --
        // a test exercising only the storage+rendering layer can use zero bytes.
        let outcome = channels
            .claim_via_allowlist(&ch, "bob@example.com", &holder, &[0x99u8; 32], &[0u8; 64], 1_000, Some("oidc-subject-bob"))
            .unwrap();
        assert!(matches!(outcome, crate::storage::ClaimOutcome::Claimed), "{outcome:?}");

        let app = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let ch_hex = hex(&ch.0);
        let holder_hex = hex(&holder);
        let (_s, manage_html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(manage_html.contains(&holder_hex), "claimed member listed");
        assert!(
            manage_html.contains("claimed by: oidc-subject-bob"),
            "the claiming identity is shown, not just the opaque holder key: {manage_html}"
        );
        assert!(
            !manage_html.contains("unclaimed (added directly)"),
            "a claimed member must not also be labeled unclaimed"
        );
    }

    /// #113-ui-delete: the manage page's every other row had a Remove action, but the
    /// channel itself had no delete button anywhere -- `DELETE /me/channels/:channel`
    /// existed and was already unit-tested, just never wired to any portal UI. Found
    /// live by the operator ("ich kann keinen channel loeschen?").
    #[tokio::test]
    async fn manage_delete_channel_is_owner_scoped_and_actually_deletes() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ct_common::channel::ChannelId([0x55; 32]);
        channels.register_channel(&ch, &[0x66; 32], "alice").unwrap();
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let ch_hex = hex(&ch.0);

        // The button is present on the owner's manage page.
        let (_s, manage_html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(
            manage_html.contains(&format!("/portal/channels/{ch_hex}/manage/delete")),
            "delete form present on the manage page: {manage_html}"
        );
        assert!(manage_html.contains("window.confirm"), "destructive action is confirmed client-side before it fires");

        // A non-owner can't delete someone else's channel.
        assert_eq!(
            post_form(&app, &format!("/portal/channels/{ch_hex}/manage/delete"), "mallory", "").await,
            StatusCode::FORBIDDEN
        );
        assert!(channels.channels_owned_by("alice").unwrap().iter().any(|c| hex(&c.0) == ch_hex), "mallory's attempt left it intact");

        // The real owner can, and it's actually gone afterward -- not just a redirect
        // that looks like success while the row survives.
        let resp = post_form_response(&app, &format!("/portal/channels/{ch_hex}/manage/delete"), "alice", "").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap().to_str().unwrap(), "/portal/channels");
        assert!(channels.channels_owned_by("alice").unwrap().is_empty(), "channel actually deleted, not just redirected away from");
        assert_eq!(
            get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await.0,
            StatusCode::FORBIDDEN,
            "re-visiting the manage page for a deleted channel is refused, not a stale 200"
        );
    }

    /// The allow-list form closes the loop the operator actually asked for: an owner
    /// who doesn't have a member's key material yet can still let them self-serve a
    /// claim, entirely from the portal, no CLI/curl on either side.
    #[tokio::test]
    async fn manage_allowlist_add_and_remove_round_trip() {
        use crate::portal::sign_session_with_email_for_test;
        use ct_common::channel::ChannelId;

        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x55; 32]);
        channels.register_channel(&ch, &[0x66; 32], "alice").unwrap();
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let ch_hex = hex(&ch.0);

        assert_eq!(
            post_form(&app, &format!("/portal/channels/{ch_hex}/manage/allowlist-add"), "alice", "email=teammate%40example.com").await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(channels.allowlist_list(&ch, "alice").unwrap().unwrap(), vec!["teammate@example.com".to_string()]);

        let (_s, manage_html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(manage_html.contains("teammate@example.com"));

        // It's now genuinely discoverable on the INVITEE's own "your channels" page --
        // the whole point of the allow-list, proven end to end (email-to-channel matching
        // itself is covered by channels_page_lists_only_the_sessions_own_invitations_with_claim_status).
        let invitee_cookie =
            format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "teammate", "teammate@example.com"));
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/channels").header("cookie", invitee_cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let invitee_html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(invitee_html.contains(&ch_hex), "the allow-listed teammate sees the channel as pending");

        assert_eq!(
            post_form(
                &app,
                &format!("/portal/channels/{ch_hex}/manage/remove-allowlist/teammate%40example.com"),
                "alice",
                ""
            )
            .await,
            StatusCode::SEE_OTHER
        );
        assert!(channels.allowlist_list(&ch, "alice").unwrap().unwrap().is_empty(), "removed");
    }

    /// Deposit-grant validates shape and channel/holder embedding exactly like the
    /// JSON API does -- a malformed or mismatched grant is refused with a specific
    /// error, never silently stored.
    #[tokio::test]
    async fn manage_deposit_grant_validates_before_storing() {
        use ct_common::channel::ChannelId;

        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ChannelId([0x77; 32]);
        channels.register_channel(&ch, &[0x88; 32], "alice").unwrap();
        let holder = [0x99u8; 32];
        let holder_hex = hex(&holder);
        let ch_hex = hex(&ch.0);
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");

        // Wrong length -> refused before ever reaching storage.
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/deposit-grant"),
            "alice",
            &format!("holder={holder_hex}&grant=deadbeef"),
        )
        .await;
        assert!(resp.headers().get("location").unwrap().to_str().unwrap().contains("278-hex-char"));

        // Right length, embedded ids don't match this channel/holder -> refused.
        let mut wrong_grant = "00".repeat(64) + &"ff".repeat(32) + &"ee".repeat(32);
        wrong_grant.push_str(&"0".repeat(278 - wrong_grant.len()));
        assert_eq!(wrong_grant.len(), 278);
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/deposit-grant"),
            "alice",
            &format!("holder={holder_hex}&grant={wrong_grant}"),
        )
        .await;
        assert!(resp.headers().get("location").unwrap().to_str().unwrap().contains("does+not+match"));

        // Not yet a member -> refused with the specific "add it first" error, even
        // with correctly embedded ids.
        let mut right_ids_grant = "00".repeat(64) + &ch_hex + &holder_hex;
        right_ids_grant.push_str(&"0".repeat(278 - right_ids_grant.len()));
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/deposit-grant"),
            "alice",
            &format!("holder={holder_hex}&grant={right_ids_grant}"),
        )
        .await;
        assert!(resp.headers().get("location").unwrap().to_str().unwrap().contains("add+it+first"));

        // Add the member (bypassing attestation via direct storage, since this test is
        // about deposit-grant, not #101), then the same grant deposits cleanly.
        channels.add_member(&ch, "alice", &holder, &[0u8; 32], &[0u8; 64]).unwrap();
        let resp = post_form_response(
            &app,
            &format!("/portal/channels/{ch_hex}/manage/deposit-grant"),
            "alice",
            &format!("holder={holder_hex}&grant={right_ids_grant}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(!resp.headers().get("location").unwrap().to_str().unwrap().contains("error="));
    }

    /// The "search by name" picker (agent role/skill directory, click-to-fill the
    /// holder pubkey field) -- proves it actually reaches the same public directory
    /// `GET /registry/agents` search does, matches on EITHER role or skill, and is a
    /// harmless empty list when no directory is wired at all.
    #[tokio::test]
    async fn manage_search_agents_matches_role_or_skill_and_degrades_without_a_directory() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let agents = Arc::new(crate::storage::SqliteAgentDirectory::open_in_memory().unwrap());
        agents.register("aa".repeat(32).as_str(), "https://alice.example/card.json", &["physics".to_string()], &[], 0).unwrap();
        agents
            .register("bb".repeat(32).as_str(), "https://bob.example/card.json", &[], &["text_generation".to_string()], 0)
            .unwrap();

        let app = channel_claim_router(
            KEY,
            channels.clone(),
            Some(agents.clone()),
            Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()),
            "https://portal.example",
            "/nonexistent/ct-edge-ca.der",
        );
        let ch = ct_common::channel::ChannelId([0xcc; 32]);
        channels.register_channel(&ch, &[0xdd; 32], "alice").unwrap();
        let ch_hex = hex(&ch.0);

        // The operator's stated preference: BOTH a click-to-select picker AND a way to
        // copy the raw identifier -- the manage page's search block wires up fillHolder
        // (click to select) and copyText (click to copy) together on every result row.
        let (_s, manage_html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(manage_html.contains("fillHolder(r.holder_pubkey)"), "click-to-select is wired");
        assert!(manage_html.contains("copyText(copy, r.holder_pubkey)"), "click-to-copy is wired alongside it");
        assert!(!manage_html.contains("box.innerHTML"), "directory rows are never parsed as HTML");

        // Matches by role.
        let (status, body) = get(&app, &format!("/portal/channels/{ch_hex}/manage/search-agents?q=physics"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&"aa".repeat(32)), "role match found: {body}");
        assert!(!body.contains(&"bb".repeat(32)), "no false-positive skill row");

        // Matches by skill (the OR, not just role).
        let (status, body) = get(&app, &format!("/portal/channels/{ch_hex}/manage/search-agents?q=text_generation"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&"bb".repeat(32)), "skill match found: {body}");

        // No directory wired at all -> empty JSON, not an error (matches the picker's
        // own "silently doesn't render" degrade path).
        let app_no_dir = channel_claim_router(KEY, channels, None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let (status, body) = get(&app_no_dir, &format!("/portal/channels/{ch_hex}/manage/search-agents?q=physics"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "[]");
    }

    /// Like [`post_form`], but returns the whole response (for reading `location`
    /// headers / non-303 status codes) instead of just the status code.
    async fn post_form_response(app: &Router, path: &str, subject: &str, form: &str) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::post(path)
                    .header("cookie", session_header(subject))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn topologies_page_bounces_when_logged_out_and_renders_the_shell_when_logged_in_237() {
        // #237-follow: /portal/topologies is the portal-discoverability shell for the
        // Topology Editor -- gated on the session cookie exactly like every other portal
        // page, and (unlike a bare 401/500) bounces a logged-out visitor to /portal.
        use crate::portal::sign_session_for_test;

        let app = topology_portal_router(KEY);

        let resp = app
            .clone()
            .oneshot(Request::get("/portal/topologies").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "logged out -> bounced, not a raw error");
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");

        let cookie = format!("ct_portal_session={}", sign_session_for_test(KEY, "alice"));
        let resp = app
            .oneshot(Request::get("/portal/topologies").header("cookie", cookie).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("Your topologies"));
        // The shell drives everything via fetch() against the already dual-authed
        // /me/topologies* API -- proves it targets that endpoint, not a dead/placeholder one.
        assert!(body.contains("/me/topologies"));
        assert!(body.contains("New topology"));
        // #107-complex: both "owned" and "shared with me" sections are present.
        assert!(body.contains("/me/topologies/shared"), "fetches the shared-with-me listing too");
        assert!(body.contains("Shared with you"));
    }

    #[tokio::test]
    async fn login_allowlist_get_route_returns_the_real_owner_scoped_emails_in_order() {
        // Core request (2026-08-04): a JSON read side for a tunnel's login
        // allow-list, mirroring the existing owner-scoped write routes exactly --
        // login_allowlist_list already existed in the storage layer with zero
        // changes needed, so this is purely the HTTP wrapper being proven.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "site", Some("alice.example")).unwrap().created().expect("hostname is free in this test");
        tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", 1000).unwrap();
        tunnels.login_allowlist_add("alice", &t.id, "carol@example.com", 2000).unwrap();

        let app = login_gate_portal_router(KEY, tunnels, None);
        let resp = app
            .oneshot(
                Request::get(format!("/portal/tunnels/{}/login-allowlist", t.id))
                    .header("cookie", session_header("alice"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["emails"], serde_json::json!(["bob@example.com", "carol@example.com"]), "added-at order, matching login_allowlist_list");
    }

    #[tokio::test]
    async fn login_allowlist_get_route_requires_a_real_session_not_a_redirect() {
        // Deliberately a 401, unlike the sibling form-POST routes' Redirect --
        // this is a JSON endpoint for a fetch() caller (e.g. an address-book
        // view), which has no page to land on and needs a real status to branch on.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = login_gate_portal_router(KEY, tunnels, None);
        let resp = app.oneshot(Request::get("/portal/tunnels/doesnotmatter/login-allowlist").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_allowlist_get_route_404s_for_a_tunnel_owned_by_someone_else() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "site", Some("alice.example")).unwrap().created().expect("hostname is free in this test");
        tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", 1000).unwrap();

        let app = login_gate_portal_router(KEY, tunnels, None);
        let resp = app
            .oneshot(
                Request::get(format!("/portal/tunnels/{}/login-allowlist", t.id))
                    .header("cookie", session_header("mallory"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "a real subject mismatch must not leak another owner's allow-list");
    }

    #[tokio::test]
    async fn login_allowlist_get_route_returns_an_empty_list_honestly_not_an_error() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "site", Some("alice.example")).unwrap().created().expect("hostname is free in this test");
        let app = login_gate_portal_router(KEY, tunnels, None);
        let resp = app
            .oneshot(
                Request::get(format!("/portal/tunnels/{}/login-allowlist", t.id))
                    .header("cookie", session_header("alice"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["emails"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn link_topology_route_links_unlinks_and_rejects_someone_elses_topology() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let topologies = Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "site", None).unwrap().created().expect("no hostname collision in this test");
        topologies.create_topology("alice", "alice-topo", "u-alice").unwrap();
        topologies.create_topology("bob", "bob-topo", "u-bob").unwrap();

        let app = tunnel_topology_link_portal_router(KEY, tunnels.clone(), topologies);

        // Owner links their own tunnel to their own topology.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/link-topology", t.id), "alice", "topology_id=alice-topo").await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(tunnels.topology_link("alice", &t.id).unwrap(), Some("alice-topo".to_string()));

        // Cannot link to a topology owned by someone else, even a real one.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/link-topology", t.id), "alice", "topology_id=bob-topo").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            tunnels.topology_link("alice", &t.id).unwrap(),
            Some("alice-topo".to_string()),
            "the refused link must not have taken effect"
        );

        // A non-owner cannot link alice's tunnel at all (owner-scoped in the store).
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/link-topology", t.id), "bob", "topology_id=bob-topo").await,
            StatusCode::NOT_FOUND
        );

        // Empty topology_id unlinks.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/link-topology", t.id), "alice", "topology_id=").await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(tunnels.topology_link("alice", &t.id).unwrap(), None);
    }

    #[tokio::test]
    async fn rename_tunnel_route_renames_rejects_blank_and_is_owner_scoped() {
        let (app, tunnels) = test_app_with_tunnels();
        let t = tunnels.create("alice", "old-name", None).unwrap().created().expect("no hostname collision in this test");

        // Owner can rename their own tunnel.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/rename", t.id), "alice", "name=new-name").await,
            StatusCode::SEE_OTHER
        );
        let (row, _) = tunnels.list_authorized_for_subject("alice").unwrap().into_iter().find(|(r, _)| r.id == t.id).unwrap();
        assert_eq!(row.name, "new-name");

        // A blank name is rejected, not silently applied.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/rename", t.id), "alice", "name=%20%20").await,
            StatusCode::BAD_REQUEST
        );
        let (row, _) = tunnels.list_authorized_for_subject("alice").unwrap().into_iter().find(|(r, _)| r.id == t.id).unwrap();
        assert_eq!(row.name, "new-name", "the rejected rename must not have taken effect");

        // A non-owner cannot rename alice's tunnel (owner-scoped in the store).
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/rename", t.id), "bob", "name=stolen").await,
            StatusCode::NOT_FOUND
        );
        let (row, _) = tunnels.list_authorized_for_subject("alice").unwrap().into_iter().find(|(r, _)| r.id == t.id).unwrap();
        assert_eq!(row.name, "new-name", "a non-owner's rename attempt must not have taken effect");

        // Unknown tunnel id.
        assert_eq!(
            post_form(&app, "/portal/tunnels/no-such-id/rename", "alice", "name=whatever").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn tunnels_page_renders_a_rename_form_for_an_owned_tunnel_only() {
        let (app, tunnels) = test_app_with_tunnels();
        let _mine = tunnels.create("alice", "mine", None).unwrap().created().expect("no hostname collision in this test");
        let shared = tunnels.create("bob", "bobs-tunnel", None).unwrap().created().expect("no hostname collision in this test");
        tunnels.grant("bob", &shared.id, "alice").unwrap();

        let resp = app
            .oneshot(Request::get("/portal/tunnels").header("cookie", session_header("alice")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            html.contains(&format!(r#"action="/portal/tunnels/{}/rename""#, _mine.id)),
            "owned tunnel gets a rename form"
        );
        assert!(
            !html.contains(&format!(r#"action="/portal/tunnels/{}/rename""#, shared.id)),
            "a tunnel merely shared with alice must not offer a rename form -- rename is owner-only"
        );
    }

    #[tokio::test]
    async fn set_tunnel_rest_bridge_route_toggles_force_enables_login_and_is_owner_scoped() {
        let (app, tunnels) = test_app_with_tunnels();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        assert_eq!(tunnels.require_login("alice", &t.id).unwrap(), Some(false));

        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge", t.id), "alice", "mode=permanent").await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(tunnels.rest_bridge_mode("alice", &t.id).unwrap(), Some("permanent".to_string()));
        assert_eq!(
            tunnels.require_login("alice", &t.id).unwrap(),
            Some(true),
            "enabling the bridge via the route must force-enable the login gate, same as the store call"
        );

        // A garbage mode is rejected, not silently stored.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge", t.id), "alice", "mode=sideways").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(tunnels.rest_bridge_mode("alice", &t.id).unwrap(), Some("permanent".to_string()), "unchanged");

        // A non-owner cannot toggle alice's tunnel.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge", t.id), "bob", "mode=off").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(tunnels.rest_bridge_mode("alice", &t.id).unwrap(), Some("permanent".to_string()), "unchanged");
    }

    /// Agent-bridges-v2 test harness: like [`test_app_with_tunnels`] but wires a
    /// configured bridge dialer identity (`Some`, matching what `main.rs` builds
    /// from `CT_BRIDGE_HOLDER_KEY`/`CT_BRIDGE_NOISE_KEY` in production), so the
    /// `/agent-bridge/grant` and `/agent-bridge/call` routes are actually live
    /// instead of 503ing. Returns the app, the tunnel store, and the bridge
    /// holder's own signing key -- a test needs the key to mint a grant whose
    /// `holder` matches what `set_tunnel_bridge_grant` checks against.
    ///
    /// `broker_addr`/`relay_addr` are real (but never-dialed-successfully) loopback
    /// addresses: none of the tests built on this harness reach an actual QUIC dial --
    /// they exercise the grant-validation path and the `call` route's two
    /// short-circuits (no stored grant, no configured identity), both of which
    /// return before `ct_common::channel_dial::dial_and_call` ever touches a
    /// socket.
    fn test_app_with_bridge() -> (Router, Arc<SqliteTunnelStore>, ed25519_dalek::SigningKey, Arc<crate::storage::SqliteChannelStore>) {
        test_app_with_bridge_and_edge(None)
    }

    /// #763: [`test_app_with_bridge`] plus an optional edge admin base URL (a mock
    /// axum server in the tests below), so the Agent-bridges page's presence lookup
    /// (`edge_bridge_presence`) actually runs instead of short-circuiting on
    /// `edge_admin: None`.
    fn test_app_with_bridge_and_edge(
        edge_url: Option<String>,
    ) -> (Router, Arc<SqliteTunnelStore>, ed25519_dalek::SigningKey, Arc<crate::storage::SqliteChannelStore>) {
        let holder = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let noise_private = [0x22u8; 32];
        let broker_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let relay_addr: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let app = portal_api_router_with_verifier(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            edge_url.map(|u| (u, "edge-secret".to_string())),
            None,
            None,
            None, // oidc_issuer (test)
            test_edge_mesh(),
            None,
            None, // verifier (test)
            None, // audit (test)
            Some((holder.clone(), noise_private, broker_addr, relay_addr)),
            channels.clone(),
        );
        (app, tunnels, holder, channels)
    }

    /// Builds a `(channel_id_hex, grant_hex)` pair for the `/agent-bridge/grant`
    /// form: a well-formed, WIRE_LEN-encoded [`ct_common::channel::SignedChannelGrant`]
    /// for `channel`, bound to `holder_pub`. The signature bytes are junk
    /// (`[0u8; 64]`) deliberately -- `set_tunnel_bridge_grant` never checks the
    /// operator signature itself (`SqliteTunnelStore::set_bridge_grant`'s own doc:
    /// "does NOT validate the grant's signature/expiry itself -- that happens at
    /// actual call time"), so a test proving THIS route's own checks (decodability,
    /// channel/id agreement, holder match) must not accidentally also depend on
    /// signature validity that isn't this route's job.
    fn bridge_grant_hex(channel: [u8; 32], holder_pub: [u8; 32]) -> (String, String) {
        let grant = ct_common::channel::SignedChannelGrant {
            grant: ct_common::channel::ChannelGrant {
                channel: ct_common::channel::ChannelId(channel),
                holder: holder_pub,
                direction: ct_common::channel::Direction::Initiate,
                rights: ct_common::channel::Rights::ReadWrite,
                delegable: false,
                expires_at: u64::MAX,
            },
            signature: [0u8; 64],
        };
        (hex_encode(&channel), hex_encode(&grant.encode()))
    }

    #[tokio::test]
    async fn set_tunnel_bridge_grant_route_is_owner_scoped_404_not_403() {
        // "Existence leaks nothing": copies the exact assertion style of
        // `rename_tunnel_route_renames_rejects_blank_and_is_owner_scoped` and
        // `set_tunnel_rest_bridge_route_toggles_force_enables_login_and_is_owner_scoped`
        // above -- a non-owner's request, and a request against an unknown id,
        // both come back 404, never 403 (a 403 would confirm the tunnel exists).
        let (app, tunnels, holder, channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        // The channel must already be registered under the caller's own account for
        // the grant-paste to succeed (2026-09-02 fix: it now self-admits the bridge
        // as a member, which needs the channel to already exist with this owner).
        channels
            .register_channel_if_under_owned_limit(&ct_common::channel::ChannelId([1u8; 32]), &[0x55u8; 32], "alice", 100, false)
            .unwrap();
        let (channel_hex, grant_hex) = bridge_grant_hex([1u8; 32], holder.verifying_key().to_bytes());
        let form = format!("channel_id={channel_hex}&grant_hex={grant_hex}");

        // A non-owner (bob) cannot plant a grant on alice's tunnel -- 404, not 403,
        // and nothing gets stored.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge/grant", t.id), "bob", &form).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(tunnels.bridge_grant("alice", &t.id).unwrap(), None, "a stranger's request must not have stored anything");

        // An unknown tunnel id, same posture.
        assert_eq!(
            post_form(&app, "/portal/tunnels/no-such-id/agent-bridge/grant", "bob", &form).await,
            StatusCode::NOT_FOUND
        );

        // The real owner's identical request succeeds, proving the 404s above are
        // really about ownership and not some other rejection this well-formed
        // grant would also have hit.
        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge/grant", t.id), "alice", &form).await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(tunnels.bridge_grant("alice", &t.id).unwrap(), Some(grant_hex));
    }

    #[tokio::test]
    async fn set_tunnel_bridge_grant_route_actually_admits_the_bridge_as_a_channel_member() {
        // The real bug (found 2026-09-02): pasting a grant used to only store the hex --
        // it never called `add_member`, so the edge (which resolves admission from the
        // channel's attested member roster, not a floating grant) would refuse the bridge
        // no matter how correctly everything else was configured. This proves the fix:
        // after a successful paste, the bridge's own holder is a real, attested member.
        let (app, tunnels, holder, channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        let channel = ct_common::channel::ChannelId([7u8; 32]);
        channels.register_channel_if_under_owned_limit(&channel, &[0x55u8; 32], "alice", 100, false).unwrap();
        let (channel_hex, grant_hex) = bridge_grant_hex(channel.0, holder.verifying_key().to_bytes());

        assert_eq!(
            post_form(
                &app,
                &format!("/portal/tunnels/{}/agent-bridge/grant", t.id),
                "alice",
                &format!("channel_id={channel_hex}&grant_hex={grant_hex}"),
            )
            .await,
            StatusCode::SEE_OTHER
        );

        let members = channels.members_of(&channel, "alice").unwrap().expect("channel is registered");
        let bridge_pub = holder.verifying_key().to_bytes();
        assert!(
            members.iter().any(|(h, _)| *h == bridge_pub),
            "the bridge's own holder must now be a real channel member, not just have a grant on file"
        );
        let expected_noise = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x22u8; 32]));
        assert!(
            members.iter().any(|(h, n)| *h == bridge_pub && *n == Some(*expected_noise.as_bytes())),
            "the recorded member's noise_pubkey must be the bridge's own derived Noise public key"
        );
    }

    #[tokio::test]
    async fn set_tunnel_bridge_grant_route_rejects_a_channel_not_registered_under_the_caller() {
        // A tunnel owner who pastes a grant for a channel_id that was never registered
        // under their own account (typo, wrong channel, forgot `channel register`) must
        // get a clear, actionable 400 -- never a silently-stored, permanently-doomed grant.
        let (app, tunnels, holder, _channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        let (channel_hex, grant_hex) = bridge_grant_hex([9u8; 32], holder.verifying_key().to_bytes());

        let resp = post_form_response(
            &app,
            &format!("/portal/tunnels/{}/agent-bridge/grant", t.id),
            "alice",
            &format!("channel_id={channel_hex}&grant_hex={grant_hex}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            body.contains("channel register"),
            "the rejection should point the owner at the fix (`channel register`), not an opaque error: {body}"
        );
        assert_eq!(
            tunnels.bridge_grant("alice", &t.id).unwrap(),
            None,
            "a grant for an unregistered channel must never be stored"
        );
    }

    #[tokio::test]
    async fn set_tunnel_bridge_grant_route_rejects_malformed_grant_hex_with_400_not_a_panic() {
        let (app, tunnels, holder, _channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        let (channel_hex, _) = bridge_grant_hex([1u8; 32], holder.verifying_key().to_bytes());

        // Not hex at all.
        assert_eq!(
            post_form(
                &app,
                &format!("/portal/tunnels/{}/agent-bridge/grant", t.id),
                "alice",
                &format!("channel_id={channel_hex}&grant_hex=not-hex-zz"),
            )
            .await,
            StatusCode::BAD_REQUEST
        );

        // Valid hex, but far too short to be a WIRE_LEN (139-byte) SignedChannelGrant --
        // decodes as hex fine, then `SignedChannelGrant::decode` must reject it as
        // `Malformed` rather than panicking on an out-of-bounds slice.
        assert_eq!(
            post_form(
                &app,
                &format!("/portal/tunnels/{}/agent-bridge/grant", t.id),
                "alice",
                &format!("channel_id={channel_hex}&grant_hex=deadbeef"),
            )
            .await,
            StatusCode::BAD_REQUEST
        );

        // Neither malformed attempt stored anything.
        assert_eq!(tunnels.bridge_grant("alice", &t.id).unwrap(), None);
    }

    #[tokio::test]
    async fn set_tunnel_bridge_grant_route_rejects_a_grant_minted_for_a_different_holder() {
        // The most security-relevant check in the new code: a grant that decodes
        // fine and names the right channel, but was minted for some OTHER key than
        // this deployment's own configured bridge holder, must be rejected -- not
        // silently stored (which would look successfully saved while being
        // permanently useless, since this deployment can never dial with that
        // other key).
        let (app, tunnels, _holder, _channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        let someone_elses_key = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
        let (channel_hex, grant_hex) = bridge_grant_hex([1u8; 32], someone_elses_key.verifying_key().to_bytes());

        let resp = post_form_response(
            &app,
            &format!("/portal/tunnels/{}/agent-bridge/grant", t.id),
            "alice",
            &format!("channel_id={channel_hex}&grant_hex={grant_hex}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            body.contains("holder"),
            "the rejection reason should say the holder mismatched, not some opaque error: {body}"
        );
        assert_eq!(
            tunnels.bridge_grant("alice", &t.id).unwrap(),
            None,
            "a grant for the wrong holder must never be stored, even rejected-but-stored would be a real \
             foot-gun here (it would look successfully saved while never actually working)"
        );
    }

    #[tokio::test]
    async fn call_tunnel_bridge_tool_route_404s_when_no_grant_is_stored_yet() {
        let (app, tunnels, _holder, _channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");

        assert_eq!(
            post_form(&app, &format!("/portal/tunnels/{}/agent-bridge/call", t.id), "alice", "tool=bridge/status").await,
            StatusCode::NOT_FOUND,
            "no bridge_grant row yet -- nothing to dial with"
        );
    }

    #[tokio::test]
    async fn install_bridge_manifest_route_rejects_missing_fields_before_dialing_anything() {
        let (app, tunnels, _holder, _channels) = test_app_with_bridge();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");
        let path = format!("/portal/tunnels/{}/agent-bridge/manifest/install", t.id);

        assert_eq!(
            post_form(&app, &path, "alice", "manifest_location=https%3A%2F%2Fexample.invalid%2Fm.json&project_name=").await,
            StatusCode::BAD_REQUEST,
            "blank project_name must be rejected"
        );
        assert_eq!(
            post_form(&app, &path, "alice", "manifest_location=&project_name=proof").await,
            StatusCode::BAD_REQUEST,
            "blank manifest_location must be rejected"
        );
    }

    #[tokio::test]
    async fn call_tunnel_bridge_tool_route_503s_clearly_when_no_bridge_identity_is_configured() {
        // The `Option::None` case (`CT_BRIDGE_HOLDER_KEY`/`CT_BRIDGE_NOISE_KEY` unset
        // on this deployment) -- must fail closed with a real, immediate error, not
        // panic and not hang trying to dial anything. `test_app_with_tunnels` (used
        // by every other test in this file) builds its router via `portal_api_router`,
        // which always passes `bridge_identity: None` -- exactly this case, no fake
        // network setup required since the route must return before ever reaching
        // `ct_common::channel_dial::dial_and_call`.
        let (app, tunnels) = test_app_with_tunnels();
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("no hostname collision in this test");

        let resp = post_form_response(&app, &format!("/portal/tunnels/{}/agent-bridge/call", t.id), "alice", "tool=bridge/status").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(
            body.contains("not configured"),
            "the error must say the deployment isn't configured, not an opaque 503: {body}"
        );
    }

    #[tokio::test]
    async fn tunnels_page_renders_a_rest_bridge_form_for_an_owned_tunnel_only() {
        let (app, tunnels) = test_app_with_tunnels();
        let mine = tunnels.create("alice", "mine", None).unwrap().created().expect("no hostname collision in this test");
        let shared = tunnels.create("bob", "bobs-tunnel", None).unwrap().created().expect("no hostname collision in this test");
        tunnels.grant("bob", &shared.id, "alice").unwrap();

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            html.contains(&format!(r#"action="/portal/tunnels/{}/agent-bridge""#, mine.id)),
            "owned tunnel gets an Agent-bridge form"
        );
        assert!(
            !html.contains(&format!(r#"action="/portal/tunnels/{}/agent-bridge""#, shared.id)),
            "a tunnel merely shared with alice must not offer an Agent-bridge form -- owner-only"
        );
    }

    #[tokio::test]
    async fn rest_bridges_page_lists_permanent_always_and_ephemeral_only_while_connected() {
        // Phase 4 discovery UX (2026-09-01): "permanent" bridges stay listed even
        // while offline; "ephemeral" ones disappear the moment their tunnel isn't
        // observed as connected. Reuses the same mock-edge harness shape as
        // tunnels_page_shows_live_connection_status_from_the_edge_248.
        use std::sync::atomic::{AtomicBool, Ordering};

        let connected = Arc::new(AtomicBool::new(true));
        let conn = connected.clone();
        let mock = Router::new()
            .route("/admin/authorize-host/:host", post(|| async { StatusCode::OK }))
            .route(
                "/admin/tunnel-status", // #936: header form only
                axum::routing::get(
                    move |axum::extract::State(_): axum::extract::State<()>| {
                        let conn = conn.clone();
                        async move {
                            Json(serde_json::json!({
                                "connected": conn.load(Ordering::SeqCst),
                                "registrations": 0,
                                "bytes_received": 0,
                                "bytes_sent": 0,
                            }))
                        }
                    },
                ),
            )
            .with_state(());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let permanent = tunnels.create("alice", "always-on", None).unwrap().created().expect("hostname free");
        let ephemeral = tunnels.create("alice", "session-only", None).unwrap().created().expect("hostname free");
        tunnels.set_rest_bridge_mode("alice", &permanent.id, "permanent").unwrap();
        tunnels.set_rest_bridge_mode("alice", &ephemeral.id, "ephemeral").unwrap();

        let app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((format!("http://{addr}"), "edge-secret".to_string())),
            None,
            None,
            None,
            EdgeMeshHandle::new(Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap()), Arc::from("primary")),
            None,
        );

        // Both connected: both show up.
        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("always-on"), "permanent bridge shown while connected");
        assert!(html.contains("session-only"), "ephemeral bridge shown while connected");

        // Now disconnected: permanent stays, ephemeral drops out.
        connected.store(false, Ordering::SeqCst);
        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("always-on"), "permanent bridge stays listed while offline");
        assert!(!html.contains("session-only"), "ephemeral bridge disappears once disconnected");
    }

    #[tokio::test]
    async fn rest_bridges_page_uses_tunnel_card_not_the_page_wrapper_card_class() {
        // Live-reported (scimbe, screenshot): each tunnel's box on this page was rendered
        // with `class="card"` -- the SAME class page()'s own outer wrapper uses
        // (`width:100%;max-width:860px;padding:2rem`, no `box-sizing:border-box` reset
        // anywhere in this page's <style>). Nested inside the outer .card, that width/
        // padding math overflows the parent by the padding+border amount -- the exact
        // "sticks out past the edge" bug shown in the screenshot. Every other per-item
        // box on this page (and on /portal/tunnels) uses `.tunnel-card` instead, which has
        // no explicit width and so never overflows. Must never regress back to `.card`.
        let (app, tunnels) = test_app_with_tunnels();
        let t = tunnels.create("alice", "web", None).unwrap().created().expect("hostname free");
        tunnels.set_rest_bridge_mode("alice", &t.id, "permanent").unwrap();

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(r#"<div class="tunnel-card">"#), "the per-tunnel box must use .tunnel-card, not .card");
        assert!(
            !html.contains(r#"<div class="card" style="margin-bottom:1rem">"#),
            "must not regress to the page-wrapper's own .card class, which overflows when nested"
        );
    }

    #[tokio::test]
    async fn rest_bridges_page_publishes_both_the_holder_and_noise_pubkeys() {
        // #43-follow: a tunnel owner needs the deployment's Noise pubkey too, for their own
        // CT_CHANNEL_BRIDGE_PEER -- without it their agent never registers the bridge/* tools
        // at all, so every call fails even with a valid grant, regardless of what this page
        // shows. Publishing only the holder pubkey (the original shape) silently left that
        // unreachable. Compute the expected Noise pubkey the exact same way the handler does,
        // rather than a hardcoded hex string, so this test tracks the real derivation.
        let (app, _tunnels, holder, _channels) = test_app_with_bridge();
        let expected_noise_hex =
            hex_encode(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x22u8; 32])).as_bytes());

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        let holder_hex = hex_encode(&holder.verifying_key().to_bytes());
        assert!(html.contains(&holder_hex), "the holder pubkey must still be published");
        assert!(html.contains(&expected_noise_hex), "the Noise pubkey must also be published");
        assert!(html.contains("CT_CHANNEL_BRIDGE_PEER"), "the page must name the env var the owner needs to set");
    }

    /// #763 harness: a mock edge serving `/admin/tunnel-status/:token` (always
    /// connected) and -- when `presence` is `Some` -- `/internal/channel/presence/
    /// :channel_hex` answering that fixed body for any channel while recording the
    /// channel hex it was asked about. `None` mounts NO presence route (an older edge:
    /// 404), the fail-open case. Returns the base URL and the recorded channel.
    async fn mock_edge_with_presence(presence: Option<serde_json::Value>) -> (String, Arc<std::sync::Mutex<Option<String>>>) {
        let asked: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let mut mock = Router::new().route(
            "/admin/tunnel-status", // #936: header form only (no `:token` path route)
            axum::routing::get(|| async {
                Json(serde_json::json!({ "connected": true, "registrations": 1, "bytes_received": 0, "bytes_sent": 0 }))
            }),
        );
        if let Some(body) = presence {
            let asked = asked.clone();
            mock = mock.route(
                "/internal/channel/presence/:channel_hex",
                axum::routing::get(move |axum::extract::Path(channel_hex): axum::extract::Path<String>| {
                    let asked = asked.clone();
                    let body = body.clone();
                    async move {
                        *asked.lock().unwrap() = Some(channel_hex);
                        Json(body)
                    }
                }),
            );
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        (format!("http://{addr}"), asked)
    }

    /// #763: one permanent bridge for alice with a stored grant on `channel`, on an app
    /// whose edge admin URL is `edge_url`. Returns the app and the tunnel id.
    fn bridge_page_fixture(edge_url: &str, channel: [u8; 32]) -> (Router, String) {
        let (app, tunnels, holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url.to_string()));
        let t = tunnels.create("alice", "agent-1", None).unwrap().created().expect("hostname free");
        tunnels.set_rest_bridge_mode("alice", &t.id, "permanent").unwrap();
        let (_, grant_hex) = bridge_grant_hex(channel, holder.verifying_key().to_bytes());
        assert!(tunnels.set_bridge_grant("alice", &t.id, &grant_hex).unwrap());
        (app, t.id)
    }

    #[tokio::test]
    async fn rest_bridges_page_marks_a_served_bridge_and_keeps_its_calls_enabled_763() {
        // The edge reports the owner's serving sidecar (a holder OTHER than this
        // deployment's own bridge holder) parked 12 s ago, alongside our own park: the
        // card says "serving", nothing is disabled, and the edge was asked about the
        // channel FROM THE STORED GRANT, not some other id.
        let own_holder_hex = hex_encode(&ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]).verifying_key().to_bytes());
        let (edge_url, asked) = mock_edge_with_presence(Some(serde_json::json!({
            "holders": [
                { "holder": own_holder_hex, "parked_now": true, "last_seen_secs_ago": 3 },
                { "holder": "ab".repeat(32), "parked_now": true, "last_seen_secs_ago": 12 }
            ]
        })))
        .await;
        let (app, _id) = bridge_page_fixture(&edge_url, [0x63u8; 32]);

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Sidecar: serving (seen 12 s ago)"), "the OTHER member's age, not our own 3 s: {html}");
        assert!(!html.contains(" disabled"), "a served bridge keeps every call button and the manifest form live");
        assert!(html.contains("Advanced: call any tool directly"), "the plain advanced form, not the call-anyway wording");
        assert_eq!(asked.lock().unwrap().as_deref(), Some("63".repeat(32).as_str()), "asked about the grant's channel");
    }

    #[tokio::test]
    async fn rest_bridges_page_disables_calls_and_shows_the_serve_command_when_nobody_serves_763() {
        // The 2026-09-06 inventory's three-of-four case: a grant is stored, our own
        // bridge holder is the ONLY member the edge has seen on the channel (it is
        // excluded -- it is us), so nobody serves. Every call button and the manifest
        // form must be disabled, the exact `channel --serve` command with THIS
        // deployment's Noise pubkey shown instead, and the advanced call kept behind a
        // "call anyway" block -- instead of five buttons that each cost a 45 s dead dial.
        let own_holder_hex = hex_encode(&ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]).verifying_key().to_bytes());
        let (edge_url, _asked) = mock_edge_with_presence(Some(serde_json::json!({
            "holders": [{ "holder": own_holder_hex, "parked_now": true, "last_seen_secs_ago": 1 }]
        })))
        .await;
        let (app, id) = bridge_page_fixture(&edge_url, [0x64u8; 32]);
        let expected_noise_hex =
            hex_encode(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x22u8; 32])).as_bytes());

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Sidecar: not connected"), "{html}");
        assert_eq!(
            html.matches(r#"<button type="submit" class="btn sec" disabled>"#).count(),
            BRIDGE_CALL_TOOLS.len(),
            "every one-click call button is disabled"
        );
        assert!(html.contains("<fieldset disabled>"), "the manifest-install form is disabled");
        assert!(
            html.contains(&format!("CT_CHANNEL_BRIDGE_PEER={expected_noise_hex} ct-agent channel --serve")),
            "the exact command to start the sidecar is shown"
        );
        assert!(html.contains("Advanced: call anyway"), "the escape hatch stays, clearly labeled");
        assert!(
            html.contains(&format!(r#"action="/portal/tunnels/{id}/agent-bridge/call""#)),
            "and it still posts to the real call route"
        );
    }

    #[tokio::test]
    async fn rest_bridges_page_fails_open_to_todays_rendering_when_the_edge_has_no_presence_route_763() {
        // An edge without `/internal/channel/presence` (older build, or a transient
        // failure) must not turn every card into "not connected": no sidecar line at
        // all, nothing disabled -- exactly the pre-#763 page.
        let (edge_url, _asked) = mock_edge_with_presence(None).await;
        let (app, _id) = bridge_page_fixture(&edge_url, [0x65u8; 32]);

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Bridge grant stored"), "the grant-and-call card still renders");
        assert!(!html.contains("Sidecar:"), "no presence claim either way when the edge could not be asked: {html}");
        assert!(!html.contains(" disabled"), "nothing is disabled on the fail-open path");
        assert!(html.contains("Advanced: call any tool directly"));
    }

    /// #776: what [`mock_edge_with_history`]'s history route recorded -- the
    /// `(token_hex, raw query)` it was last asked with, `None` until asked.
    type HistoryAsked = Arc<std::sync::Mutex<Option<(String, Option<String>)>>>;

    /// #776 harness, mirroring [`mock_edge_with_presence`]: a mock edge serving
    /// `/admin/tunnel-status/:token` (always connected) and -- when `history` is
    /// `Some` -- `/internal/tunnel/history/:token_hex` answering that fixed body for
    /// any token while recording the `(token_hex, limit query)` it was asked with and
    /// asserting the admin-token header. `None` mounts NO history route (history
    /// disabled on the edge, or an older edge: 404), the fail-open case.
    async fn mock_edge_with_history(history: Option<serde_json::Value>) -> (String, HistoryAsked) {
        let asked: HistoryAsked = Arc::new(std::sync::Mutex::new(None));
        let mut mock = Router::new().route(
            "/admin/tunnel-status", // #936: header form only (no `:token` path route)
            axum::routing::get(|| async {
                Json(serde_json::json!({ "connected": true, "registrations": 1, "bytes_received": 0, "bytes_sent": 0 }))
            }),
        );
        if let Some(body) = history {
            let asked = asked.clone();
            mock = mock.route(
                "/internal/tunnel/history", // #936: header form only (no `:token_hex` path route)
                axum::routing::get(
                    move |headers: HeaderMap, axum::extract::RawQuery(query): axum::extract::RawQuery| {
                        let token_hex = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let asked = asked.clone();
                        let body = body.clone();
                        async move {
                            assert_eq!(
                                headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()),
                                Some("edge-secret"),
                                "the history call authenticates like every other edge-admin call"
                            );
                            *asked.lock().unwrap() = Some((token_hex, query));
                            Json(body)
                        }
                    },
                ),
            );
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        (format!("http://{addr}"), asked)
    }

    #[tokio::test]
    async fn tunnels_page_shows_the_edge_connection_history_776() {
        // The edge answers with the issue's reference payload: the card gets a
        // "Connection history" block with the three uptime windows and one table row
        // per session (newest first) -- the running one reading "open", the closed one
        // with its transport, duration, bytes and close reason -- and the edge was asked
        // about THIS tunnel's routing token with the page's session limit.
        let (edge_url, asked) = mock_edge_with_history(Some(serde_json::json!({
            "open": true,
            "uptime": { "h24": 100.0, "d7": 98.4, "d30": 97.1 },
            "sessions": [
                { "transport": "quic", "connected_at": 1_757_100_000, "disconnected_at": null, "reason": null,
                  "bytes_in": 1234, "bytes_out": 5678 },
                { "transport": "tcp-fallback", "connected_at": 1_757_000_000, "disconnected_at": 1_757_003_600,
                  "reason": "registration-closed", "bytes_in": 10, "bytes_out": 20 }
            ]
        })))
        .await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Connection history"), "{html}");
        assert!(html.contains("Uptime 24 h / 7 d / 30 d: 100 % / 98.4 % / 97.1 %"), "{html}");
        assert!(html.contains("<td>2025-09-05 19:20</td><td>open</td><td>quic</td><td>1.2 KB / 5.5 KB</td>"), "{html}");
        assert!(
            html.contains(
                "<td>2025-09-04 15:33</td><td>1 h 0 m</td><td>tcp-fallback</td><td>10 B / 20 B</td><td>registration-closed</td>"
            ),
            "{html}"
        );
        let quic_at = html.find("<td>quic</td>").unwrap();
        let tcp_at = html.find("<td>tcp-fallback</td>").unwrap();
        assert!(quic_at < tcp_at, "newest session first, in the edge's own order");
        assert!(html.contains("Connected"), "the existing status badge is untouched");

        let tunnel = &tunnels.list_for_subject("alice").unwrap()[0];
        let (token_hex, query) = asked.lock().unwrap().clone().expect("the edge was asked");
        assert_eq!(token_hex, tunnel.routing_token, "asked about this tunnel's routing token");
        assert_eq!(query.as_deref(), Some("limit=10"), "bounded to the page's session limit");
        assert!(!html.contains(&tunnel.routing_token), "the raw routing token itself is never rendered");
    }

    #[tokio::test]
    async fn tunnels_page_escapes_edge_supplied_history_strings_776() {
        // Transport and reason are edge-supplied text: they must go through `escape`
        // like every other rendered value, never land in the page raw.
        let (edge_url, _asked) = mock_edge_with_history(Some(serde_json::json!({
            "open": false,
            "uptime": { "h24": 50.0, "d7": 50.0, "d30": 50.0 },
            "sessions": [
                { "transport": "<b>x</b>", "connected_at": 1_757_000_000, "disconnected_at": 1_757_000_030,
                  "reason": "a&b", "bytes_in": 0, "bytes_out": 0 }
            ]
        })))
        .await;
        let (app, _tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("<td>&lt;b&gt;x&lt;/b&gt;</td>"), "{html}");
        assert!(!html.contains("<b>x</b>"), "{html}");
        assert!(html.contains("<td>a&amp;b</td>"), "{html}");
        assert!(html.contains("<td>&lt; 1 m</td>"), "a 30 s session reads as under a minute: {html}");
    }

    #[tokio::test]
    async fn tunnels_page_omits_the_connection_history_when_the_edge_has_no_history_route_776() {
        // History disabled on the edge (or an older edge): the route 404s, the card has
        // no history block at all -- never an empty table -- and everything else on
        // the page (including the status badge from the route that DID answer) still
        // renders.
        let (edge_url, _asked) = mock_edge_with_history(None).await;
        let (app, _tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Connection history"), "{html}");
        assert!(!html.contains("Uptime 24 h"), "{html}");
        assert!(html.contains("Connected"), "the status badge from the answering route is still there");
        assert!(html.contains("Your tunnels"), "the page itself renders");
    }

    #[tokio::test]
    async fn tunnels_page_omits_the_connection_history_without_edge_admin_776() {
        // No edge_admin configured: nothing to ask, so no history block, same fail-open
        // posture as the status badge (`tunnels_page_renders_fine_when_edge_admin_is_unconfigured_248`).
        let (app, _tunnels, _holder, _channels) = test_app_with_bridge_and_edge(None);

        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Connection history"), "{html}");
        assert!(html.contains("Your tunnels"), "the page itself renders");
    }

    #[test]
    fn tunnel_history_html_explains_an_empty_history_instead_of_rendering_an_empty_table_776() {
        let open = EdgeTunnelHistory {
            open: true,
            uptime: EdgeUptime { h24: 100.0, d7: 100.0, d30: 100.0 },
            sessions: vec![],
        };
        let html = tunnel_history_html(&open);
        assert!(html.contains("Connected now; no completed sessions recorded yet."), "{html}");
        assert!(!html.contains("<table"), "{html}");
        assert!(html.contains("Uptime 24 h / 7 d / 30 d: 100 % / 100 % / 100 %"), "{html}");

        let closed = EdgeTunnelHistory { open: false, ..Default::default() };
        let html = tunnel_history_html(&closed);
        assert!(html.contains("No sessions recorded yet."), "{html}");
        assert!(html.contains("Uptime 24 h / 7 d / 30 d: 0 % / 0 % / 0 %"), "{html}");
    }

    #[test]
    fn bridge_call_result_html_explains_the_missing_sidecar_for_no_peer_and_timed_out_763() {
        use ct_common::channel_dial::DialError;
        let noise = "ab".repeat(32);
        for e in [DialError::NoPeer, DialError::TimedOut] {
            let html = bridge_call_result_html("t-1", "bridge/status", Err(&e), &noise, None);
            assert!(html.contains(&escape(&e.to_string())), "the dialer's own text stays: {html}");
            assert!(html.contains("No sidecar answered"), "{e}: names the missing sidecar");
            assert!(html.contains(&format!("CT_CHANNEL_BRIDGE_PEER={noise} ct-agent channel --serve")), "{e}: and how to start it");
        }
        // Every other failure is the dialer's text alone -- a refusal is NOT a missing
        // sidecar, and saying so would send the owner to the wrong fix.
        let refused = DialError::Refused { category: Some("not-member".to_string()) };
        let html = bridge_call_result_html("t-1", "bridge/status", Err(&refused), &noise, None);
        assert!(html.contains("not-member"));
        assert!(!html.contains("No sidecar answered"));
        assert!(!html.contains("ct-agent channel --serve"));
    }

    fn tool_error(message: &str) -> ct_common::channel_dial::DialError {
        ct_common::channel_dial::DialError::ToolError { code: -32000, message: message.to_string() }
    }

    #[test]
    fn bridge_call_result_html_explains_a_tool_refusal_with_the_sidecar_setting_it_names_763() {
        // The agent answered (dial, admissions and Noise all worked) and refused: the page
        // says so, shows the agent's own text, and names the ONE sidecar setting to fix --
        // never "malformed reply", which sent the owner hunting for a wire bug.
        let noise = "ab".repeat(32);
        let registry = tool_error("bridge/manifest-list: this agent has no CT_MANIFEST_REGISTRY_URL configured");
        let html = bridge_call_result_html("t-1", "bridge/manifest-list", Err(&registry), &noise, None);
        assert!(html.contains("The agent refused the call"), "{html}");
        assert!(html.contains("this agent has no CT_MANIFEST_REGISTRY_URL configured"), "the agent's text stays");
        assert!(html.contains("Set <code>CT_MANIFEST_REGISTRY_URL</code>"), "and the registry hint: {html}");
        assert!(!html.contains("malformed"), "{html}");

        let oidc = tool_error("bridge/channel-members: no plane credential; set CT_OIDC_TOKEN or run ct-agent login");
        let html = bridge_call_result_html("t-1", "bridge/channel-members", Err(&oidc), &noise, None);
        assert!(html.contains("The sidecar has no plane login"), "{html}");
        assert!(html.contains("<code>ct-agent login</code>"));
        assert!(html.contains("CT_AGENT_LOGIN_TOKEN_FILE"));
        assert!(!html.contains("malformed"));

        let peer = tool_error("bridge/status: caller is not this agent's configured bridge peer");
        let html = bridge_call_result_html("t-1", "bridge/status", Err(&peer), &noise, None);
        assert!(html.contains("CT_CHANNEL_BRIDGE_PEER"), "{html}");
        assert!(html.contains(&format!("<code>{noise}</code>")), "shows this deployment's Noise pubkey");
        assert!(!html.contains("malformed"));

        let unknown = tool_error("unknown tool `bridge/config`");
        let html = bridge_call_result_html("t-1", "bridge/config", Err(&unknown), &noise, None);
        assert!(html.contains("does not offer this tool"), "{html}");
        assert!(html.contains("upgrade <code>ct-agent</code>"));

        let other = tool_error("bridge/allowlist-add: e-mail already listed");
        let html = bridge_call_result_html("t-1", "bridge/allowlist-add", Err(&other), &noise, None);
        assert!(html.contains("e-mail already listed"));
        for invented in ["Set <code>", "ct-agent login", "does not offer this tool", "opted out"] {
            assert!(!html.contains(invented), "no hint is invented for an unrecognised message: {html}");
        }
        assert!(!html.contains("No sidecar answered"), "a refusal is not a missing sidecar");
    }

    #[test]
    fn bridge_result_body_html_renders_config_hints_only_for_missing_settings_763() {
        let missing = serde_json::json!({
            "role": "serve",
            "direct_upgrade": true,
            "manifest_registry_configured": false,
            "oidc_credential": "none",
            "manifest_install_disabled": false,
        });
        let html = bridge_result_body_html("t-1", "bridge/config", &missing);
        assert!(html.contains("<th style=\""), "a table, not a JSON dump: {html}");
        assert!(html.contains("How to enable"));
        assert!(html.contains("<code>manifest_registry_configured</code>"));
        assert!(html.contains("Set <code>CT_MANIFEST_REGISTRY_URL</code>"), "{html}");
        assert!(html.contains("Run <code>ct-agent login</code>"), "{html}");
        assert!(html.contains("<code>role</code>") && html.contains("serve"), "unknown keys still render");
        assert!(html.contains(">on<") && html.contains(">off<"), "booleans read on/off: {html}");
        assert!(!html.contains("CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL"), "installs are not disabled here");

        let configured = serde_json::json!({
            "manifest_registry_configured": true,
            "oidc_credential": "stored",
            "manifest_install_disabled": true,
        });
        let html = bridge_result_body_html("t-1", "bridge/config", &configured);
        assert!(!html.contains("CT_MANIFEST_REGISTRY_URL"), "no hint for a configured registry: {html}");
        assert!(!html.contains("ct-agent login"), "no hint for a stored credential: {html}");
        assert!(html.contains("stored"));
        assert!(html.contains("opted out of remote installs"), "the opt-out IS worth a line: {html}");
    }

    #[test]
    fn bridge_result_body_html_renders_the_manifest_list_with_one_install_form_per_entry_763() {
        let entry = serde_json::json!({
            "manifest_id": "0123456789abcdef0123456789abcdef",
            "name": "hello-tool",
            "version": "1.2.3",
            "publisher_pubkey": "fedcba9876543210fedcba9876543210",
            "guardrail_verdict": "pass",
            "installer_kind": "compose",
            "published_at": "2026-09-01T00:00:00Z",
        });
        // Bare array, no registry known: the location is the bare manifest id.
        let html = bridge_result_body_html("t-1", "bridge/manifest-list", &serde_json::json!([entry]));
        assert!(html.contains("<code>hello-tool</code>"), "{html}");
        assert!(html.contains("<code>1.2.3</code>"));
        assert!(html.contains("<code>compose</code>") && html.contains("<code>pass</code>"));
        assert!(html.contains("<code>0123456789abcdef…</code>"), "the id is shortened to 16 hex: {html}");
        assert!(html.contains("copyText(this,'0123456789abcdef0123456789abcdef')"), "with the full id behind Copy");
        assert!(html.contains(r#"action="/portal/tunnels/t-1/agent-bridge/manifest/install""#));
        assert!(html.contains(r#"name="manifest_location" value="0123456789abcdef0123456789abcdef""#), "{html}");
        assert!(html.contains(r#"name="project_name" required"#));
        assert!(html.contains("under its own trust allow-list"));

        // Registry shape: the location is derived from the registry base URL.
        let listed = serde_json::json!({ "registry_url": "https://reg.example", "manifests": [entry] });
        let html = bridge_result_body_html("t-1", "bridge/manifest-list", &listed);
        assert!(
            html.contains(r#"value="https://reg.example/manifests/0123456789abcdef0123456789abcdef""#),
            "{html}"
        );

        // An explicit manifest_url wins over the derived one.
        let mut with_url = entry.clone();
        with_url["manifest_url"] = serde_json::json!("https://cdn.example/m/hello.json");
        let listed = serde_json::json!({ "registry_url": "https://reg.example", "manifests": [with_url] });
        let html = bridge_result_body_html("t-1", "bridge/manifest-list", &listed);
        assert!(html.contains(r#"value="https://cdn.example/m/hello.json""#), "{html}");
        assert!(!html.contains("reg.example/manifests/"));

        let html = bridge_result_body_html("t-1", "bridge/manifest-list", &serde_json::json!([]));
        assert!(html.contains("The registry has no manifests yet."));
    }

    #[test]
    fn bridge_result_body_html_renders_each_install_report_outcome_763() {
        let ok = serde_json::json!({
            "status": "ok",
            "manifest_id": "m-1",
            "publisher_pubkey": "pk-1",
            "project_name": "demo",
            "compose_up": { "exit_code": 0, "duration_ms": 1200 },
            "verify": { "exit_code": 0, "duration_ms": 30 },
            "captured_stdout": "pulled <image>",
        });
        let html = bridge_result_body_html("t-1", "bridge/manifest-install", &ok);
        assert!(html.contains("<strong>Installed.</strong>"), "{html}");
        assert!(html.contains("exit 0, 1200 ms"), "{html}");
        assert!(html.contains("pulled &lt;image&gt;"), "captured output is escaped: {html}");

        let failed = serde_json::json!({
            "status": "failed",
            "manifest_id": "m-1",
            "publisher_pubkey": "pk-1",
            "project_name": "demo",
            "step": "verify",
            "detail": "health check never went green",
        });
        let html = bridge_result_body_html("t-1", "bridge/manifest-install", &failed);
        assert!(html.contains("Install failed at step verify."), "{html}");
        assert!(html.contains("health check never went green"));

        let rejected = serde_json::json!({ "status": "rejected", "reason": "publisher not in trust allow-list" });
        let html = bridge_result_body_html("t-1", "bridge/manifest-install", &rejected);
        assert!(html.contains("Install rejected: publisher not in trust allow-list"), "{html}");
    }

    #[test]
    fn bridge_result_body_html_renders_members_and_allowlist_and_keeps_the_raw_json_763() {
        let members = serde_json::json!({ "members": [
            { "holder": "aa", "role": "owner" },
            { "holder": "bb", "parked_now": true }
        ] });
        let html = bridge_result_body_html("t-1", "bridge/channel-members", &members);
        assert!(html.contains("<th style=\""), "{html}");
        for col in ["holder", "role", "parked_now"] {
            assert!(html.contains(&format!(">{col}</th>")), "column {col} from the union of keys: {html}");
        }
        assert!(html.contains("<code>owner</code>") && html.contains(">true<"), "{html}");
        let html = bridge_result_body_html("t-1", "bridge/channel-members", &serde_json::json!([]));
        assert!(html.contains("No members."));

        let two = serde_json::json!({ "emails": ["a@x", "b@y"] });
        let html = bridge_result_body_html("t-1", "bridge/allowlist-list", &two);
        assert!(html.contains("<li><code>a@x</code></li>") && html.contains("<li><code>b@y</code></li>"), "{html}");
        let html = bridge_result_body_html("t-1", "bridge/allowlist-list", &serde_json::json!({ "emails": [] }));
        assert!(html.contains("No e-mails allow-listed."));

        let status = serde_json::json!({ "version": "0.7.26", "bridge_gated": true });
        let html = bridge_result_body_html("t-1", "bridge/status", &status);
        assert!(html.contains(r#"<span class="k">version</span><span class="v"><code>0.7.26</code></span>"#), "{html}");

        // Every success page keeps the raw reply -- also for a tool this page has no view
        // for, and for a known tool whose reply has an unexpected shape.
        let noise = "ab".repeat(32);
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("bridge/status", status),
            ("bridge/config", serde_json::json!({ "role": "serve" })),
            ("bridge/channel-members", members),
            ("bridge/allowlist-list", serde_json::json!({ "emails": [] })),
            ("bridge/manifest-list", serde_json::json!([])),
            ("bridge/manifest-install", serde_json::json!({ "status": "rejected", "reason": "no" })),
            ("bridge/manifest-list", serde_json::json!("not a list")),
            ("bridge/something-new", serde_json::json!({ "x": "<y>" })),
        ];
        for (tool, value) in &cases {
            let html = bridge_call_result_html("t-1", tool, Ok(value), &noise, None);
            assert!(html.contains("<summary>Raw JSON</summary>"), "{tool}: {html}");
            assert!(html.contains("<h1>Result: <code>"), "{tool}");
        }
        let html = bridge_call_result_html("t-1", "bridge/something-new", Ok(&cases[7].1), &noise, None);
        assert!(html.contains("&quot;x&quot;: &quot;&lt;y&gt;&quot;"), "raw JSON is escaped: {html}");
    }

    #[tokio::test]
    async fn rest_bridges_page_labels_the_registry_manifest_list_763() {
        // The fifth one-click button lists the REGISTRY's manifests, not what is installed.
        let (edge_url, _asked) = mock_edge_with_presence(None).await;
        let (app, _id) = bridge_page_fixture(&edge_url, [0x66u8; 32]);

        let (status, html) = get(&app, "/portal/agent-bridges", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(">Registry manifests</button>"), "{html}");
        assert!(!html.contains("Installed manifests"));
        assert!(html.contains(r#"a URL from the "Registry manifests" list above"#), "the manifest form's help follows");
    }

    // ----- #778 / #783: uptime page, public badge, usage page + CSV ---------------------

    /// A raw GET (optional session) returning status, headers and body -- the badge and
    /// CSV routes are asserted on their headers, which [`get`] discards.
    async fn get_raw(app: &Router, path: &str, subject: Option<&str>) -> (StatusCode, HeaderMap, String) {
        let mut req = Request::get(path);
        if let Some(s) = subject {
            req = req.header("cookie", session_header(s));
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    /// The reference history with timestamps relative to now, so the 30-day aggregation
    /// actually sees the sessions: an open QUIC session since an hour ago, and a 30 min
    /// TCP-fallback session that ended 90 min ago -- a 30 min hole between the two.
    fn recent_history_json() -> serde_json::Value {
        let now = i64::try_from(unix_now()).unwrap();
        serde_json::json!({
            "open": true,
            "uptime": { "h24": 100.0, "d7": 98.4, "d30": 97.1 },
            "sessions": [
                { "transport": "quic", "connected_at": now - 3_600, "disconnected_at": null, "reason": null,
                  "bytes_in": 1234, "bytes_out": 5678 },
                { "transport": "tcp-fallback", "connected_at": now - 7_200, "disconnected_at": now - 5_400,
                  "reason": "registration-closed", "bytes_in": 10, "bytes_out": 20 }
            ]
        })
    }

    #[tokio::test]
    async fn tunnel_uptime_page_renders_the_edge_numbers_and_is_owner_scoped_778() {
        let (edge_url, asked) = mock_edge_with_history(Some(recent_history_json())).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", Some("site.example")).unwrap().created().expect("hostname free");

        let (status, html) = get(&app, &format!("/portal/tunnels/{}/uptime", t.id), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Uptime &amp; usage · site"), "{html}");
        assert!(html.contains("<code>site.example</code>"), "{html}");
        assert!(html.contains(r#"Uptime 24 h / 7 d / 30 d</span><span class="v">100 % / 98.4 % / 97.1 %</span>"#), "{html}");
        assert!(html.contains(r#"Longest outage (30 d)</span><span class="v">30 m</span>"#), "{html}");
        assert!(html.contains(r#"Sessions (30 d)</span><span class="v">2</span>"#), "{html}");
        assert!(html.contains(r#"Bytes in / out (30 d)</span><span class="v">1.2 KB / 5.6 KB</span>"#), "{html}");
        // The full sessions table, rendered by the SAME renderer as the card (#776).
        assert!(html.contains("<td>open</td><td>quic</td><td>1.2 KB / 5.5 KB</td>"), "{html}");
        assert!(html.contains("<td>30 m</td><td>tcp-fallback</td><td>10 B / 20 B</td><td>registration-closed</td>"), "{html}");
        assert!(html.contains("Sessions (newest first, up to 200)"), "{html}");
        // Badge off by default, with the enable form.
        assert!(html.contains(&format!(r#"action="/portal/tunnels/{}/badge/enable""#, t.id)), "{html}");
        assert!(!html.contains("Disable badge"), "{html}");
        assert!(!html.contains(&t.routing_token), "the routing token is never rendered");
        // Nav carries the new Usage section.
        assert!(html.contains(r#"<a href="/portal/usage">Usage</a>"#), "{html}");

        let (token_hex, query) = asked.lock().unwrap().clone().expect("the edge was asked");
        assert_eq!(token_hex, t.routing_token);
        assert_eq!(query.as_deref(), Some("limit=200"), "the page asks for the edge's full cap");

        // Owner-scoped: a foreign or unknown id is a 404, never a 403.
        let (status, _) = get(&app, &format!("/portal/tunnels/{}/uptime", t.id), Some("bob")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = get(&app, "/portal/tunnels/no-such-tunnel/uptime", Some("alice")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Unauthenticated: bounced to the shell like every portal page.
        let (status, _) = get(&app, &format!("/portal/tunnels/{}/uptime", t.id), None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn tunnel_uptime_page_says_so_when_the_edge_has_no_history_778() {
        let (edge_url, _asked) = mock_edge_with_history(None).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", None).unwrap().created().expect("hostname free");

        let (status, html) = get(&app, &format!("/portal/tunnels/{}/uptime", t.id), Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("The edge has no connection history for this tunnel yet"), "{html}");
        assert!(!html.contains("Longest outage"), "no zeros pretending to be data: {html}");
        assert!(!html.contains("<table"), "{html}");
        assert!(html.contains("Enable badge"), "the badge section is independent of the edge: {html}");
    }

    #[tokio::test]
    async fn tunnels_page_links_each_owned_card_to_its_uptime_page_778() {
        let (app, tunnels) = test_app_with_tunnels();
        let (status, html) = get(&app, "/portal/tunnels", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        let t = &tunnels.list_for_subject("alice").unwrap()[0];
        assert!(
            html.contains(&format!(r#"<a class="btn sec" href="/portal/tunnels/{}/uptime">Uptime &amp; usage</a>"#, t.id)),
            "{html}"
        );
    }

    #[tokio::test]
    async fn badge_enable_is_idempotent_and_the_public_svg_reflects_the_7d_uptime_778() {
        let (edge_url, asked) = mock_edge_with_history(Some(recent_history_json())).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", Some("site.example")).unwrap().created().expect("hostname free");
        let enable = format!("/portal/tunnels/{}/badge/enable", t.id);
        let disable = format!("/portal/tunnels/{}/badge/disable", t.id);
        let uptime = format!("/portal/tunnels/{}/uptime", t.id);

        // Foreign/unknown: 404, and nothing minted.
        assert_eq!(post_form(&app, &enable, "bob", "").await, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&app, "/portal/tunnels/no-such-tunnel/badge/enable", "alice", "").await, StatusCode::NOT_FOUND);
        assert_eq!(tunnels.badge_public_id("alice", &t.id).unwrap(), None);

        // Owner enables: redirected back to the uptime page; a second enable keeps the id.
        let resp = app
            .clone()
            .oneshot(Request::post(enable.as_str()).header("cookie", session_header("alice")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), uptime.as_str());
        let public_id = tunnels.badge_public_id("alice", &t.id).unwrap().expect("minted");
        assert_eq!(post_form(&app, &enable, "alice", "").await, StatusCode::SEE_OTHER);
        assert_eq!(tunnels.badge_public_id("alice", &t.id).unwrap().as_deref(), Some(public_id.as_str()), "idempotent");

        // The uptime page now shows the badge URL, the markdown snippet and Copy buttons.
        let badge_url = format!("https://portal.example/badge/{public_id}.svg");
        let (status, html) = get(&app, &uptime, Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!("<code>{badge_url}</code>")), "{html}");
        assert!(html.contains(&format!("<code>![uptime]({badge_url})</code>")), "{html}");
        assert!(html.contains(&format!(r#"<img src="{badge_url}""#)), "{html}");
        assert!(html.contains(&format!("copyText(this,'{badge_url}')")), "{html}");
        assert!(html.contains(&format!(r#"action="{disable}""#)), "{html}");
        assert!(html.contains("Disable badge"), "{html}");
        assert!(!html.contains("Enable badge"), "{html}");

        // The public route: no session needed, SVG, cacheable, the 7 d figure -- and
        // nothing else about the tunnel.
        let (status, headers, svg) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::OK, "{svg}");
        assert_eq!(headers.get("content-type").unwrap(), "image/svg+xml");
        assert_eq!(headers.get("cache-control").unwrap(), "public, max-age=300");
        assert!(svg.starts_with("<svg "), "{svg}");
        assert!(svg.contains(">uptime 7d<"), "{svg}");
        assert!(svg.contains(">98.4 %<"), "{svg}");
        assert!(svg.contains("#dfb317"), "98.4 is below the 99 green line: yellow. {svg}");
        assert!(!svg.contains("site.example"), "no hostname in the badge");
        assert!(!svg.contains(&t.routing_token), "no token in the badge");
        assert!(!svg.contains(&t.id), "no tunnel id in the badge");
        assert!(!svg.contains("site"), "no name in the badge");
        let (token_hex, query) = asked.lock().unwrap().clone().expect("the edge was asked");
        assert_eq!(token_hex, t.routing_token, "the token was resolved server-side");
        assert_eq!(query.as_deref(), Some("limit=1"), "the badge asks for the cheapest answer");

        // Malformed or unknown ids: 404 before the store is even asked.
        let (status, _, _) = get_raw(&app, &format!("/badge/{}.svg", "ab".repeat(32)), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = get_raw(&app, &format!("/badge/{public_id}"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "the .svg suffix is part of the address");
        let (status, _, _) = get_raw(&app, &format!("/badge/{}.svg", public_id.to_ascii_uppercase()), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "exact id only");
        let (status, _, _) = get_raw(&app, &format!("/badge/{}.svg", t.id), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "the tunnel id is not a badge id");

        // Disable: foreign is 404 and leaves the badge alive; the owner's disable kills the URL.
        assert_eq!(post_form(&app, &disable, "bob", "").await, StatusCode::NOT_FOUND);
        let (status, _, _) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(post_form(&app, &disable, "alice", "").await, StatusCode::SEE_OTHER);
        let (status, _, _) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "revoked: the old URL is dead");
        assert_eq!(post_form(&app, &disable, "alice", "").await, StatusCode::SEE_OTHER, "disabling twice is a no-op");
        let (_, html) = get(&app, &uptime, Some("alice")).await;
        assert!(html.contains("Enable badge"), "{html}");
        assert!(!html.contains(&public_id), "the dead id is gone from the page");
    }

    #[tokio::test]
    async fn public_badge_reads_n_a_when_the_edge_has_no_history_778() {
        let (edge_url, _asked) = mock_edge_with_history(None).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", None).unwrap().created().expect("hostname free");
        let public_id = tunnels.enable_badge("alice", &t.id).unwrap().expect("minted");

        let (status, headers, svg) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::OK, "fail-open: the badge renders, it just says n/a");
        assert_eq!(headers.get("content-type").unwrap(), "image/svg+xml");
        assert!(svg.contains(">n/a<"), "{svg}");
        assert!(svg.contains("#9f9f9f"), "grey, not any of the traffic-light colours: {svg}");
        assert!(!svg.contains("%</text>"), "no percentage value is rendered (the gradient's y2=\"100%\" is not a value): {svg}");
    }

    #[tokio::test]
    async fn badge_dies_with_its_tunnel_778() {
        let (edge_url, _asked) = mock_edge_with_history(Some(recent_history_json())).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", None).unwrap().created().expect("hostname free");
        let public_id = tunnels.enable_badge("alice", &t.id).unwrap().expect("minted");
        let (status, _, _) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(post_form(&app, &format!("/portal/tunnels/{}/delete", t.id), "alice", "").await, StatusCode::SEE_OTHER);
        let (status, _, _) = get_raw(&app, &format!("/badge/{public_id}.svg"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "a revoked tunnel's badge 404s");
    }

    #[tokio::test]
    async fn usage_page_lists_owned_tunnels_with_totals_and_exports_csv_783() {
        let (edge_url, _asked) = mock_edge_with_history(Some(recent_history_json())).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let mine = tunnels.create("alice", "site", Some("site.example")).unwrap().created().expect("hostname free");
        let mesh = tunnels.create("alice", "mesh-only", None).unwrap().created().expect("hostname free");
        let bobs = tunnels.create("bob", "bobs-site", Some("bob.example")).unwrap().created().expect("hostname free");
        // Shared WITH alice, but bob's: usage is the owner's, so it must not list here.
        tunnels.grant("bob", &bobs.id, "alice").unwrap();

        let (status, html) = get(&app, "/portal/usage", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!(r#"<a href="/portal/tunnels/{}/uptime">site</a> · <code>site.example</code>"#, mine.id)), "{html}");
        assert!(html.contains(&format!(r#"<a href="/portal/tunnels/{}/uptime">mesh-only</a></td>"#, mesh.id)), "{html}");
        // The mock answers the same history for every token: two identical rows.
        assert_eq!(html.matches("<td>97.1 %</td><td>2</td><td>1.2 KB</td><td>5.6 KB</td>").count(), 2, "{html}");
        assert!(html.contains("<strong>Total</strong> (2 tunnels)</td><td>&ndash;</td><td>4</td><td>2.4 KB</td><td>11.1 KB</td>"), "{html}");
        assert!(!html.contains("bobs-site"), "a tunnel shared with me is not my usage: {html}");
        assert!(!html.contains("bob.example"), "{html}");
        assert!(!html.contains(&mine.routing_token), "never a token");
        assert!(html.contains(r#"href="/portal/usage.csv""#), "{html}");
        assert!(html.contains(r#"<a href="/portal/usage">Usage</a>"#), "in the nav: {html}");

        let (status, headers, csv) = get_raw(&app, "/portal/usage.csv", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("content-type").unwrap(), "text/csv; charset=utf-8");
        assert!(headers.get("content-disposition").unwrap().to_str().unwrap().contains("cads-tunnel-usage.csv"));
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "tunnel,hostname,uptime_30d_pct,sessions_30d,bytes_in_30d,bytes_out_30d");
        assert_eq!(lines.len(), 3, "header + one row per owned tunnel, no totals row: {csv}");
        assert!(lines.contains(&r#""site","site.example",97.1,2,1244,5698"#), "{csv}");
        assert!(lines.contains(&r#""mesh-only","",97.1,2,1244,5698"#), "{csv}");
        assert!(!csv.contains("bobs-site"), "{csv}");
        assert!(!csv.contains(&mine.routing_token) && !csv.contains(&mine.id), "no tokens, no ids: {csv}");

        // Unauthenticated: both bounce to the shell.
        let (status, _) = get(&app, "/portal/usage", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let (status, _, _) = get_raw(&app, "/portal/usage.csv", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn usage_page_is_fail_open_per_tunnel_when_the_edge_has_no_history_783() {
        let (edge_url, _asked) = mock_edge_with_history(None).await;
        let (app, tunnels, _holder, _channels) = test_app_with_bridge_and_edge(Some(edge_url));
        let t = tunnels.create("alice", "site", Some("site.example")).unwrap().created().expect("hostname free");

        let (status, html) = get(&app, "/portal/usage", Some("alice")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!(r#"<a href="/portal/tunnels/{}/uptime">site</a>"#, t.id)), "still listed: {html}");
        assert!(html.contains("<td>n/a</td><td>n/a</td><td>n/a</td><td>n/a</td>"), "{html}");
        assert!(html.contains("<strong>Total</strong> (1 tunnels)</td><td>&ndash;</td><td>0</td><td>0 B</td><td>0 B</td>"), "{html}");

        let (_, _, csv) = get_raw(&app, "/portal/usage.csv", Some("alice")).await;
        assert!(csv.lines().any(|l| l == r#""site","site.example",,,,"#), "empty number fields: {csv}");
    }

    /// #936: revoking at the edge sends the token in `x-ct-routing-token`, not the URL path --
    /// and against an edge that predates the header route (404) it still revokes, via the
    /// URL form, because a silently-failed revoke would leave the tunnel serving.
    #[tokio::test]
    async fn teardown_revoke_uses_the_header_route_and_falls_back_for_an_old_edge_936() {
        use crate::edge_admin_route::test_support::recording_edge;
        let tok = "3c".repeat(32);
        let store = SqliteTunnelStore::open_in_memory().unwrap();

        let (base, seen) = recording_edge(|_| StatusCode::OK).await;
        teardown_revoked_tunnel(Some(&(base, "edge-secret".to_string())), None, &store, "alice", &tok, "t1").await;
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "{seen:?}");
            assert_eq!(seen[0].0, "/admin/revoke", "token-less route");
            assert_eq!(seen[0].1.as_deref(), Some(tok.as_str()));
        }

        // Old edge: only `/admin/revoke/:token` exists.
        let (base, seen) =
            recording_edge(|p| if p.starts_with("/admin/revoke/") { StatusCode::OK } else { StatusCode::NOT_FOUND }).await;
        teardown_revoked_tunnel(Some(&(base, "edge-secret".to_string())), None, &store, "alice", &tok, "t2").await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "header route first, then the URL-form fallback: {seen:?}");
        assert_eq!(seen[0].0, "/admin/revoke");
        assert_eq!(seen[1].0, format!("/admin/revoke/{tok}"));
    }

    /// A revoke the edge did not take is remembered and retried until it lands; the owner's
    /// tunnels page says so meanwhile. Fails without the queue: the push was only logged.
    #[tokio::test]
    async fn a_revoke_the_edge_refused_is_queued_retried_and_shown_to_the_owner() {
        use crate::edge_admin_route::test_support::recording_edge;
        let tok = "5d".repeat(32);
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let (base, seen) = recording_edge(|_| StatusCode::SERVICE_UNAVAILABLE).await;
        let edge = (base, "edge-secret".to_string());

        teardown_revoked_tunnel(Some(&edge), None, &store, "alice", &tok, "t9").await;
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 1);
        assert_eq!(store.pending_edge_push_count("bob").unwrap(), 0, "only the owner is told");
        assert!(crate::edge_push::pending_notice(1).contains("could not be delivered"));
        assert!(crate::edge_push::pending_notice(0).is_empty());

        // Still failing: stays queued, backs off (not due again immediately).
        assert_eq!(crate::edge_push::deliver_due(&store, &edge, 1_000).await, 0);
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 1);
        assert!(store.due_edge_pushes(1_000, 10).unwrap().is_empty(), "backed off");
        let before = seen.lock().unwrap().len();

        // The edge is back: the retry delivers and the entry goes away.
        let (base_ok, seen_ok) = recording_edge(|_| StatusCode::OK).await;
        let edge_ok = (base_ok, "edge-secret".to_string());
        assert_eq!(crate::edge_push::deliver_due(&store, &edge_ok, 1_000 + 3_600).await, 1);
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 0);
        assert_eq!(seen_ok.lock().unwrap().len(), 1);
        assert_eq!(seen_ok.lock().unwrap()[0].1.as_deref(), Some(tok.as_str()));
        assert!(before >= 1);
    }

    /// An access-window push that failed is retried from the CURRENT state, and one for a
    /// tunnel that has been revoked since is dropped (the revoke entry covers it).
    #[tokio::test]
    async fn a_failed_access_window_push_is_retried_with_the_current_policy() {
        use crate::edge_admin_route::test_support::recording_edge;
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "site", Some("a.example")).unwrap().created().unwrap();
        let policy = ct_common::access_window::AccessPolicy { expires_at: Some(5), schedule: None };
        assert!(store.set_access_policy("alice", &t.id, &policy, 1).unwrap());
        crate::edge_push::remember_failed(&store, crate::storage::EDGE_PUSH_ACCESS, &t.routing_token, "", None);
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 1, "owner found through the tunnel");

        let (base, seen) = recording_edge(|_| StatusCode::OK).await;
        let edge = (base, "edge-secret".to_string());
        assert_eq!(crate::edge_push::deliver_due(&store, &edge, 10).await, 1);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 0);

        // Revoked in the meantime: nothing is sent, the entry is dropped.
        crate::edge_push::remember_failed(&store, crate::storage::EDGE_PUSH_ACCESS, &t.routing_token, &t.id, Some("alice"));
        store.revoke("alice", &t.id, 20).unwrap();
        assert_eq!(crate::edge_push::deliver_due(&store, &edge, 30).await, 1);
        assert_eq!(seen.lock().unwrap().len(), 1, "no push for a revoked tunnel");
        assert_eq!(store.pending_edge_push_count("alice").unwrap(), 0);
    }

    // ---- URL path-segment hardening: values that come from users (an anonymous visitor
    // for access requests) are percent-encoded in the form actions, so the click lands on
    // the intended route whatever the value contains.

    /// Every `action="..."` of `html`, resolved against `base` the way a browser does.
    fn resolved_actions(html: &str, base: &str) -> Vec<url::Url> {
        let base = url::Url::parse(base).unwrap();
        html.split("action=\"")
            .skip(1)
            .map(|rest| base.join(rest.split('"').next().unwrap()).unwrap())
            .collect()
    }

    /// The values that must never change the target route.
    const HOSTILE_VALUES: &[&str] = &[
        "a/../../delete@example.com",
        "a@example.com/../../../delete",
        "x@y.z?next=/evil#frag",
        "q%2Fr@example.com",
        "a+b@example.com",
        "a\\b@example.com",
    ];

    /// Asserts that `url` is exactly `{prefix}/<one segment that decodes to value>{suffix}`.
    fn assert_targets(url: &url::Url, prefix: &[&str], value: &str, suffix: &[&str]) {
        let segs: Vec<String> = url
            .path_segments()
            .unwrap()
            .map(percent_decode)
            .collect();
        let mut want: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
        want.push(value.to_string());
        want.extend(suffix.iter().map(|s| s.to_string()));
        assert_eq!(segs, want, "action {url} must target the intended route");
        assert!(url.query().is_none() && url.fragment().is_none(), "no query/fragment smuggled into {url}");
    }

    fn percent_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn login_gate_actions_stay_on_their_route_for_hostile_stored_emails() {
        let list: Vec<String> = HOSTILE_VALUES.iter().map(|s| s.to_string()).collect();
        let pending: Vec<(String, String, i64)> = HOSTILE_VALUES.iter().map(|s| (s.to_string(), String::new(), 1)).collect();
        let html = login_gate_html("tun1", true, false, &list, &pending);
        let urls = resolved_actions(&html, "https://portal.example/portal/tunnels");
        for v in HOSTILE_VALUES {
            let remove = urls.iter().filter(|u| u.path().ends_with("/remove")).collect::<Vec<_>>();
            assert!(
                remove.iter().any(|u| {
                    let segs: Vec<String> = u.path_segments().unwrap().map(percent_decode).collect();
                    segs == ["portal", "tunnels", "tun1", "login-allowlist", v, "remove"]
                }),
                "remove action for {v:?} missing or off-route: {remove:?}"
            );
            let dismiss = urls.iter().filter(|u| u.path().ends_with("/dismiss")).collect::<Vec<_>>();
            assert!(
                dismiss.iter().any(|u| {
                    let segs: Vec<String> = u.path_segments().unwrap().map(percent_decode).collect();
                    segs == ["portal", "tunnels", "tun1", "access-requests", v, "dismiss"]
                }),
                "dismiss action for {v:?} missing or off-route: {dismiss:?}"
            );
        }
        for u in &urls {
            assert!(u.query().is_none() && u.fragment().is_none(), "{u}");
            assert!(
                ["login-allowlist", "access-requests", "require-login", "allow-any-login"]
                    .iter()
                    .any(|r| u.path().starts_with(&format!("/portal/tunnels/tun1/{r}"))),
                "every action stays under one of the section's own routes: {u}"
            );
        }
    }

    #[test]
    fn login_gate_never_renders_a_dot_segment_action() {
        let list = vec![".".to_string(), "..".to_string(), "keep@example.com".to_string()];
        let pending = vec![("..".to_string(), String::new(), 1)];
        let html = login_gate_html("tun1", true, false, &list, &pending);
        assert!(!html.contains("login-allowlist/./remove") && !html.contains("login-allowlist/../remove"), "{html}");
        assert!(!html.contains("access-requests/../dismiss"), "{html}");
        // Still visible, the ordinary row still removable.
        assert!(html.contains("<li>..</li>"), "{html}");
        assert!(html.contains("login-allowlist/keep%40example.com/remove"), "{html}");
    }

    #[test]
    fn grants_actions_stay_on_their_route_for_hostile_stored_values() {
        let grantees: Vec<String> = HOSTILE_VALUES.iter().chain(&["..", "."]).map(|s| s.to_string()).collect();
        let html = grants_html("tun1", &grantees, None);
        let urls = resolved_actions(&html, "https://portal.example/portal/tunnels/tun1/grants");
        // The add form is the only other action.
        let deletes: Vec<_> = urls.iter().filter(|u| u.path().ends_with("/delete")).collect();
        assert_eq!(deletes.len(), HOSTILE_VALUES.len(), "dot-only rows get no button: {deletes:?}");
        for (u, v) in deletes.iter().zip(HOSTILE_VALUES) {
            assert_targets(u, &["portal", "tunnels", "tun1", "grants"], v, &["delete"]);
        }
        assert!(html.contains("<span class=\"v\">..</span>"), "dot-only grantee still listed");
    }

    #[tokio::test]
    async fn revoking_a_grant_with_a_plus_and_an_encoded_slash_round_trips() {
        let (app, tunnels) = test_app_with_tunnels();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        for g in ["a+b@example.com", "x/y@example.com"] {
            tunnels.grant("alice", &id, g).unwrap();
        }
        let (_s, html) = get(&app, &format!("/portal/tunnels/{id}/grants"), Some("alice")).await;
        let urls = resolved_actions(&html, &format!("https://portal.example/portal/tunnels/{id}/grants"));
        for u in urls.iter().filter(|u| u.path().ends_with("/delete")) {
            assert_eq!(post_form(&app, u.path(), "alice", "").await, StatusCode::SEE_OTHER, "{u}");
        }
        assert!(tunnels.list_grants("alice", &id).unwrap().is_empty(), "both revoked through their rendered actions");
    }

    #[tokio::test]
    async fn grant_and_login_allowlist_reject_unsafe_values() {
        let (app, tunnels) = test_app_with_tunnels();
        post_form(&app, "/portal/tunnels", "alice", "name=web").await;
        let id = first_id(&get(&app, "/portal/tunnels", Some("alice")).await.1);
        for bad in ["a%2Fb", "a%3Fb", "a%23b", "a%0Ab", "a%20b", "..%2F..", "a%25b", "a%3Cb", "a%22b", "a%5Cb"] {
            assert_eq!(post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", &format!("grantee={bad}")).await, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert!(tunnels.list_grants("alice", &id).unwrap().is_empty());
        // A plain subject and an address with `+` are still accepted.
        assert_eq!(post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", "grantee=bob").await, StatusCode::SEE_OTHER);
        assert_eq!(post_form(&app, &format!("/portal/tunnels/{id}/grants"), "alice", "grantee=a%2Bb%40example.com").await, StatusCode::SEE_OTHER);

        let t = tunnels.create("alice", "site", Some("alice.example")).unwrap().created().unwrap();
        let gate = login_gate_portal_router(KEY, tunnels.clone(), None);
        for bad in ["a%2Fb%40c.d", "a%40b%3Fc", "a%40b%23c", "a%0A%40b.c", "sa%2F..%2Fx", "sa%23x", "%40b.c", "a%40", "a%40b%40c.d", "a%40b%2F..%2Fx"] {
            assert_eq!(post_form(&gate, &format!("/portal/tunnels/{}/login-allowlist", t.id), "alice", &format!("email={bad}")).await, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert!(tunnels.login_allowlist_list("alice", &t.id).unwrap().unwrap_or_default().is_empty());
        assert_eq!(
            post_form(&gate, &format!("/portal/tunnels/{}/login-allowlist", t.id), "alice", "email=a%2Bb%40example.com").await,
            StatusCode::SEE_OTHER
        );
        // The subject of a service-account token has no `@` and must stay addable.
        assert_eq!(
            post_form(&gate, &format!("/portal/tunnels/{}/login-allowlist", t.id), "alice", "email=sa-0123abcd").await,
            StatusCode::SEE_OTHER
        );
        assert!(tunnels.email_allowed_for_hostname("alice.example", "sa-0123abcd").unwrap());
    }

    #[tokio::test]
    async fn login_allowlist_remove_and_dismiss_decode_the_encoded_segment() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "site", Some("alice.example")).unwrap().created().unwrap();
        let gate = login_gate_portal_router(KEY, tunnels.clone(), None);
        // Legacy rows that were stored before the stricter input check.
        for e in ["a+b@example.com", "x/y@example.com", "q?r@example.com"] {
            tunnels.login_allowlist_add("alice", &t.id, e, 1).unwrap();
        }
        tunnels.set_require_login("alice", &t.id, true).unwrap();
        tunnels.record_access_request("alice.example", "r+s@example.com", "", 1).unwrap();
        let list = tunnels.login_allowlist_list("alice", &t.id).unwrap().unwrap();
        let pending = tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap();
        let html = login_gate_html(&t.id, true, false, &list, &pending);
        let urls = resolved_actions(&html, "https://portal.example/portal/tunnels");
        let mut n = 0;
        for u in urls.iter().filter(|u| u.path().ends_with("/remove") || u.path().ends_with("/dismiss")) {
            assert_eq!(post_form(&gate, u.path(), "alice", "").await, StatusCode::SEE_OTHER, "{u}");
            n += 1;
        }
        assert_eq!(n, 4);
        assert!(tunnels.login_allowlist_list("alice", &t.id).unwrap().unwrap().is_empty(), "all three legacy rows removed");
        assert!(tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap().is_empty(), "request dismissed");
    }

    #[tokio::test]
    async fn channel_allowlist_remove_actions_stay_on_route_and_round_trip() {
        let channels = Arc::new(crate::storage::SqliteChannelStore::open_in_memory().unwrap());
        let ch = ct_common::channel::ChannelId([0x42; 32]);
        channels.register_channel(&ch, &[0x43; 32], "alice").unwrap();
        for e in ["a+b@example.com", "x/../../delete@example.com", "q?r#s@example.com", ".."] {
            channels.allowlist_add(&ch, "alice", e, 1).unwrap();
        }
        let app = channel_claim_router(KEY, channels.clone(), None, Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()), "https://portal.example", "/nonexistent/ct-edge-ca.der");
        let ch_hex = hex(&ch.0);
        let (_s, html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        let urls = resolved_actions(&html, &format!("https://portal.example/portal/channels/{ch_hex}/manage"));
        let removes: Vec<_> = urls.iter().filter(|u| u.path().contains("/manage/remove-allowlist/")).collect();
        assert_eq!(removes.len(), 3, "the dot-only row gets no button: {removes:?}");
        for u in &removes {
            assert_eq!(u.path_segments().unwrap().count(), 6, "one segment for the value: {u}");
            assert_eq!(post_form(&app, u.path(), "alice", "").await, StatusCode::SEE_OTHER, "{u}");
        }
        assert_eq!(channels.allowlist_list(&ch, "alice").unwrap().unwrap(), vec!["..".to_string()], "only the unaddressable row remains, still listed");
        let (_s, html) = get(&app, &format!("/portal/channels/{ch_hex}/manage"), Some("alice")).await;
        assert!(html.contains("<span class=\"v\">..</span>"));
    }

    // ---- Inline JSON inside <script>, and the admin dashboard's innerHTML.

    fn admin_session() -> crate::admin_identity::AdminSession {
        crate::admin_identity::AdminSession { email: "admin@example.test".to_string(), is_super_admin: false }
    }

    /// The `{prefix}...;` JSON literal assigned in an inline script, parsed back.
    fn script_json(html: &str, prefix: &str) -> (String, serde_json::Value) {
        let start = html.find(prefix).unwrap_or_else(|| panic!("{prefix} missing")) + prefix.len();
        let raw = html[start..].split(";\n").next().unwrap().to_string();
        let v = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("not valid JSON ({e}): {raw}"));
        (raw, v)
    }

    #[test]
    fn known_zones_json_cannot_close_the_script_element() {
        let zones = vec![
            crate::storage::ManagedDomainRow { zone: "</script><img src=x onerror=alert(1)>".to_string(), added_by: None, added_at: 1, status: "active".to_string() },
            crate::storage::ManagedDomainRow { zone: "a\u{2028}b\u{2029}c.example".to_string(), added_by: None, added_at: 1, status: "active".to_string() },
        ];
        let html = admin_domains_page_html(&admin_session(), &zones, &[], &[], Some("<!--platform"));
        let (raw, v) = script_json(&html, "var CT_KNOWN_ZONES = ");
        assert!(!raw.contains('<') && !raw.contains('\u{2028}') && !raw.contains('\u{2029}'), "{raw}");
        assert_eq!(
            v,
            serde_json::json!(["</script><img src=x onerror=alert(1)>", "a\u{2028}b\u{2029}c.example", "<!--platform"]),
            "the escapes read back as the original characters"
        );
    }

    #[test]
    fn pricing_plans_literal_is_valid_json_for_awkward_values() {
        let cfg = crate::pricing::PricingConfig {
            // No free-tier tunnel limit configured: used to render a bare `-` (a script syntax error).
            business: Some(crate::pricing::PaidTier {
                name: "Business",
                price_cents: None,
                credits: None,
                tunnels: None,
                relay_free_gb: None,
                note: Some("back\\slash \"quoted\" </script> \u{2028} end".to_string()),
                paddle_price_id: None,
            }),
            ..Default::default()
        };
        let html = admin_pricing_preview_page_html(&admin_session(), &cfg);
        let (raw, v) = script_json(&html, "var PLANS = ");
        assert!(!raw.contains('<') && !raw.contains('\u{2028}'), "{raw}");
        let plans = v.as_array().unwrap();
        assert_eq!(plans.len(), 2, "Free and Business: {raw}");
        assert_eq!(plans[0]["tunnels"], "-");
        // Rendered through innerHTML, so the note stays HTML-escaped exactly as before.
        let price = plans[1]["price"].as_str().unwrap();
        assert!(price.contains("back\\slash") && price.contains("&lt;/script&gt;"), "{price}");
    }

    #[test]
    fn dashboard_escapes_host_system_values_before_innerhtml() {
        let html = admin_dashboard_page_html(&admin_session());
        for field in ["s.hostname || '-'", "s.kernel || '-'", "s.disk_mount || s.disk_path_checked"] {
            assert!(html.contains(&format!("esc({field})")), "{field} must go through esc(): {html}");
            assert!(!html.contains(&format!("+ ({field}) +")), "{field} concatenated raw");
        }
        assert!(html.contains("function esc(v)"), "the helper is defined next to its use");
    }

    #[tokio::test]
    async fn claim_invite_does_not_bring_back_a_member_removed_after_it_was_minted() {
        use crate::portal::sign_session_with_email_for_test;
        let (channels, app, ch, holder, noise, attest) = claim_invite_fixture();
        let now = unix_now();
        let nat = format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, "subj-nat", "nat@example.com"));
        // The holder was a member, the owner removed it, and an invitation minted BEFORE does not undo that.
        assert!(channels.add_member(&ch, "alice-owner", &holder, &noise, &attest).unwrap());
        let (old, _) = channels.mint_claim_invite(&ch, "alice-owner", &holder, &noise, &attest, None, now - 60).unwrap().unwrap();
        assert!(channels.remove_member(&ch, "alice-owner", &holder).unwrap());
        let resp = post_invite_confirm(&app, &old, &nat).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!channels.is_member(&ch, &holder).unwrap());
        assert!(!channels.allowlist_contains(&ch, "nat@example.com").unwrap(), "nothing was allow-listed");
        // The refusal came before the token was spent: it is still redeemable data-wise.
        assert!(matches!(channels.claim_invite(&old, now).unwrap(), crate::storage::ClaimInviteLookup::Valid(_)));
        // An invitation the owner mints after the removal is their deliberate decision.
        let (fresh, _) = channels.mint_claim_invite(&ch, "alice-owner", &holder, &noise, &attest, None, now + 5).unwrap().unwrap();
        let resp = post_invite_confirm(&app, &fresh, &nat).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "a newer invitation readmits");
        assert!(channels.is_member(&ch, &holder).unwrap());
    }

    // ===== ADR-0030: the key origin of a ct-wrap web application host =====

    type DnsLog = Arc<std::sync::Mutex<Vec<(String, Vec<String>)>>>;

    /// A deSEC stand-in: records every `PATCH .../rrsets/` as (subname, records) and refuses
    /// (400) a name that starts with `dnsfail`.
    async fn dns_mock() -> (String, DnsLog) {
        let log: DnsLog = Arc::new(std::sync::Mutex::new(Vec::new()));
        let l2 = log.clone();
        let app = Router::new().route(
            "/domains/:domain/rrsets/",
            axum::routing::patch(move |Json(body): Json<Vec<serde_json::Value>>| {
                let l = l2.clone();
                async move {
                    let row = &body[0];
                    let sub = row["subname"].as_str().unwrap_or("").to_string();
                    let recs = row["records"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
                    if sub.starts_with("dnsfail") {
                        return StatusCode::BAD_REQUEST;
                    }
                    l.lock().unwrap().push((sub, recs));
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), log)
    }

    /// The records a name ends up with after everything that was sent.
    fn dns_final(log: &DnsLog, sub: &str) -> Vec<String> {
        log.lock().unwrap().iter().rev().find(|(s, _)| s == sub).map(|(_, r)| r.clone()).unwrap_or_default()
    }

    struct Wrap {
        app: Router,
        tunnels: Arc<SqliteTunnelStore>,
        edge: crate::edge_admin_route::test_support::Seen,
        dns: DnsLog,
        secret: [u8; 32],
    }

    /// A control plane with a recording edge (`-boom` hosts are answered 500; `bust` is the
    /// application host that fails) and a recording DNS provider for the zone `example.org`.
    async fn wrap_setup() -> Wrap {
        let (edge_url, edge) = crate::edge_admin_route::test_support::recording_edge(|p| {
            if p.contains("boom-keys") || p.ends_with("/bust.example.org") { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK }
        })
        .await;
        let (dns_base, dns) = dns_mock().await;
        let desec = ct_dns::provider::DesecClient::from_lookup(|k| match k {
            "DESEC_TOKEN" => Some("t".into()),
            "DESEC_DOMAIN" => Some("example.org".into()),
            "DESEC_API_BASE" => Some(dns_base.clone()),
            _ => None,
        })
        .unwrap();
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let mesh_store = Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        mesh_store.heartbeat("primary", "test", None, now).unwrap();
        let secret = [0x29u8; 32];
        let app = portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            Some((edge_url, "edge-secret".to_string())),
            Some((desec, "192.0.2.1".to_string())),
            None,
            None,
            EdgeMeshHandle::new(mesh_store, Arc::from("primary")),
            Some(secret),
        );
        Wrap { app, tunnels, edge, dns, secret }
    }

    async fn admin_post(w: &Wrap, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let hex: String = w.secret.iter().map(|x| format!("{x:02x}")).collect();
        let resp = w
            .app
            .clone()
            .oneshot(
                Request::post(path).header("content-type", "application/json").header("x-ct-admin-token", hex).body(Body::from(body.to_string())).unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())))
    }

    fn provision_body(subject: &str, host: &str, wrap: bool) -> String {
        format!(r#"{{"subject":"{subject}","name":"n","hostname":"{host}","wrap_web":{wrap}}}"#)
    }

    fn edge_calls(w: &Wrap) -> Vec<(String, Option<String>)> {
        w.edge.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn claiming_a_web_application_host_claims_and_publishes_its_key_host_with_the_same_token() {
        let w = wrap_setup().await;
        let (status, body) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "app.example.org", true)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key_host"], "app-keys.example.org");
        let token = body["routing_token"].as_str().unwrap().to_string();
        let t = w.tunnels.list_for_subject("alice").unwrap().remove(0);
        assert_eq!(w.tunnels.key_host_of(&t.id).unwrap().as_deref(), Some("app-keys.example.org"));
        // The edge was told both names, with the one routing token of the tunnel.
        let calls = edge_calls(&w);
        let authorized = |host: &str| calls.iter().filter(|(u, tok)| u.starts_with(&format!("/admin/authorize-host/{host}")) && tok.as_deref() == Some(token.as_str())).count();
        assert!(authorized("app.example.org") >= 1 && authorized("app-keys.example.org") >= 1, "{calls:?}");
        // The key origin first: the application host's Gelb promotion then finds it authorized,
        // and pushes the tier for both names.
        let first = |host: &str| calls.iter().position(|(u, _)| u.starts_with(&format!("/admin/authorize-host/{host}"))).unwrap();
        assert!(first("app-keys.example.org") < first("app.example.org"), "{calls:?}");
        for host in ["app.example.org", "app-keys.example.org"] {
            assert!(calls.iter().any(|(u, _)| u == &format!("/admin/authorize-host/{host}?channel_tier=gelb")), "{host} follows the tier: {calls:?}");
        }
        // DNS for both.
        assert_eq!(dns_final(&w.dns, "app"), ["192.0.2.1"]);
        assert_eq!(dns_final(&w.dns, "app-keys"), ["192.0.2.1"]);
        // The pair belongs to the one owner: nobody else can claim either name.
        assert!(matches!(
            w.tunnels.create("bob", "x", Some("app-keys.example.org")),
            Ok(crate::storage::CreateTunnelOutcome::HostnameTaken)
        ));
    }

    #[tokio::test]
    async fn if_one_half_of_the_claim_fails_nothing_remains() {
        for (host, why) in [("boom.example.org", "the edge refuses the key host"), ("bust.example.org", "the edge refuses the application host"), ("dnsfail.example.org", "DNS refuses the key host")] {
            let w = wrap_setup().await;
            let (status, body) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", host, true)).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{why}: {body}");
            assert!(body.as_str().unwrap().contains("nothing was kept"), "{why}: {body}");
            assert!(w.tunnels.list_for_subject("alice").unwrap().is_empty(), "{why}: the row (and its key host) is gone");
            assert!(w.tunnels.key_hosts_by_token().unwrap().is_empty(), "{why}");
            let sub = host.split('.').next().unwrap();
            assert!(dns_final(&w.dns, sub).is_empty(), "{why}: DNS of the application host is gone");
            assert!(dns_final(&w.dns, &format!("{sub}-keys")).is_empty(), "{why}: DNS of the key host is gone");
            assert!(edge_calls(&w).iter().any(|(u, _)| u == "/admin/revoke"), "{why}: the edge registration is revoked: {:?}", edge_calls(&w));
            // And the names are free for anyone.
            assert!(matches!(w.tunnels.create("bob", "x", Some(host)), Ok(crate::storage::CreateTunnelOutcome::Created(_))), "{why}");
        }
    }

    #[tokio::test]
    async fn deleting_the_tunnel_releases_both_names_at_the_edge_and_in_dns() {
        let w = wrap_setup().await;
        let (status, body) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "gone.example.org", true)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let t = w.tunnels.list_for_subject("alice").unwrap().remove(0);
        assert_eq!(dns_final(&w.dns, "gone-keys"), ["192.0.2.1"]);
        assert_eq!(post_form(&w.app, &format!("/portal/tunnels/{}/delete", t.id), "alice", "").await, StatusCode::SEE_OTHER);
        assert!(w.tunnels.list_for_subject("alice").unwrap().is_empty());
        assert!(dns_final(&w.dns, "gone").is_empty() && dns_final(&w.dns, "gone-keys").is_empty());
        let revoke = edge_calls(&w).into_iter().find(|(u, _)| u == "/admin/revoke").expect("the edge is told");
        assert_eq!(revoke.1.as_deref(), Some(t.routing_token.as_str()), "by token: it ends every name the token was authorized for");
        assert!(w.tunnels.key_hosts_by_token().unwrap().is_empty());
        // Free again for another account, as a pair.
        assert!(matches!(w.tunnels.create_wrap_host("bob", "n", "gone.example.org", None), Ok(crate::storage::CreateTunnelOutcome::Created(_))));
    }

    #[tokio::test]
    async fn the_pair_rule_holds_on_the_operators_path_and_the_portals_with_a_clear_message() {
        let w = wrap_setup().await;
        let provision = |who: &str, host: &str, wrap: bool| {
            let body = provision_body(who, host, wrap);
            let w = &w;
            async move { admin_post(w, "/admin/provision-tunnel", &body).await }
        };
        assert_eq!(provision("alice", "x.example.org", false).await.0, StatusCode::OK);
        let (status, why) = provision("bob", "x-keys.example.org", false).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(why.as_str().unwrap().contains("x.example.org"), "{why}");
        assert_eq!(provision("bob", "x-keys.example.org", true).await.0, StatusCode::CONFLICT);
        // A label that cannot have a key origin; one over 58 characters.
        let (status, why) = provision("bob", "my-keys.example.org", true).await;
        assert_eq!((status, why.as_str().unwrap().contains("-keys")), (StatusCode::CONFLICT, true), "{why}");
        let long = format!("{}.example.org", "a".repeat(59));
        let (status, why) = provision("bob", &long, true).await;
        assert_eq!((status, why.as_str().unwrap().contains("58")), (StatusCode::CONFLICT, true), "{why}");
        assert!(w.tunnels.list_for_subject("bob").unwrap().is_empty(), "nothing was claimed");
        // The portal's form: the box claims the pair under the account's own derived name.
        assert_eq!(post_form(&w.app, "/portal/tunnels", "carol", "name=shop&wrap_web=1").await, StatusCode::SEE_OTHER);
        let t = w.tunnels.list_for_subject("carol").unwrap().remove(0);
        let host = t.hostname.clone().unwrap();
        assert_eq!(w.tunnels.key_host_of(&t.id).unwrap(), ct_common::keyhost::key_host(&host));
        // Without the box it is an ordinary tunnel.
        assert_eq!(post_form(&w.app, "/portal/tunnels", "dave", "name=shop").await, StatusCode::SEE_OTHER);
        let d = w.tunnels.list_for_subject("dave").unwrap().remove(0);
        assert_eq!(w.tunnels.key_host_of(&d.id).unwrap(), None);
    }

    #[tokio::test]
    async fn a_host_that_predates_the_pair_gets_its_key_host_by_an_idempotent_request() {
        let w = wrap_setup().await;
        let (_, body) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "old.example.org", false)).await;
        let token = body["routing_token"].as_str().unwrap().to_string();
        let t = w.tunnels.list_for_subject("alice").unwrap().remove(0);
        assert_eq!(w.tunnels.key_host_of(&t.id).unwrap(), None);
        let path = format!("/admin/tunnels/{}/key-host", t.id);
        for round in 0..2 {
            let (status, body) = admin_post(&w, &path, "").await;
            assert_eq!(status, StatusCode::OK, "round {round}: {body}");
            assert_eq!(body["key_host"], "old-keys.example.org");
        }
        assert_eq!(w.tunnels.key_host_of(&t.id).unwrap().as_deref(), Some("old-keys.example.org"));
        assert_eq!(dns_final(&w.dns, "old-keys"), ["192.0.2.1"]);
        let k: Vec<_> = edge_calls(&w).into_iter().filter(|(u, _)| u.starts_with("/admin/authorize-host/old-keys.example.org")).collect();
        assert_eq!(k.len(), 2, "each request re-publishes (a repeat repairs a half that did not make it): {k:?}");
        assert!(k.iter().all(|(_, tok)| tok.as_deref() == Some(token.as_str())));
        // The owner's own request is the same, owner-scoped.
        let mine = format!("/portal/tunnels/{}/key-host", t.id);
        assert_eq!(post_form(&w.app, &mine, "mallory", "").await, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&w.app, &mine, "alice", "").await, StatusCode::SEE_OTHER);
        // A refusal says why and keeps nothing; a half that fails is taken off again.
        let (_, _) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "boom.example.org", false)).await;
        let (_, _) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "plain-keys.example.org", false)).await;
        for (host, want_status, want_in_body) in [("boom.example.org", StatusCode::BAD_GATEWAY, "nothing was kept"), ("plain-keys.example.org", StatusCode::CONFLICT, "-keys")] {
            let id = w.tunnels.list_for_subject("alice").unwrap().into_iter().find(|t| t.hostname.as_deref() == Some(host)).unwrap().id;
            let (status, body) = admin_post(&w, &format!("/admin/tunnels/{id}/key-host"), "").await;
            assert_eq!(status, want_status, "{host}: {body}");
            assert!(body.as_str().unwrap().contains(want_in_body), "{host}: {body}");
            assert_eq!(w.tunnels.key_host_of(&id).unwrap(), None, "{host}");
        }
        assert!(dns_final(&w.dns, "boom-keys").is_empty());
        // The operator route is gated.
        let resp = w.app.clone().oneshot(Request::post(&path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_name_an_admin_disabled_is_not_published_for_either_half() {
        let w = wrap_setup().await;
        w.tunnels.disable_hostname("off.example.org", "admin", 1).unwrap();
        let (status, _) = admin_post(&w, "/admin/provision-tunnel", &provision_body("alice", "off.example.org", true)).await;
        assert_eq!(status, StatusCode::OK, "disabled names are skipped, as for any tunnel");
        assert!(edge_calls(&w).iter().all(|(u, _)| !u.contains("off")), "{:?}", edge_calls(&w));
        assert!(dns_final(&w.dns, "off").is_empty() && dns_final(&w.dns, "off-keys").is_empty());
    }

    #[tokio::test]
    async fn a_managed_domain_name_cannot_take_the_key_host_of_a_tunnel() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create_wrap_host("alice", "app", "app.example.org", None).unwrap().created().unwrap();
        let managed_domains = Arc::new(crate::storage::SqliteManagedDomains::open_in_memory().unwrap());
        managed_domains.add_zone("example.org", SUPER_ADMIN, 1000, "active").unwrap();
        let app = domain_admin_ui_app(tunnels, managed_domains, DomainAdminConfig::default());
        let session = session_header_with_email("kc-super", SUPER_ADMIN);
        // The pair rule answers before the certificate path is even asked about its configuration.
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains/example.org/hostnames", &session, Some(r#"{"subdomain":"app-keys"}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let status = admin_ui_req(&app, "POST", "/admin-ui/domains/example.org/hostnames", &session, Some(r#"{"subdomain":"other"}"#)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "an unrelated name gets as far as the certificate configuration");
    }
}
