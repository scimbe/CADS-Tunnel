//! Issuing agent-key bindings (scimbe/ct-agent#524): the control-plane half of the edge's
//! agent-key proof.
//!
//! The edge admits a registration with role `'V'` when the agent shows a
//! [`SignedAgentBinding`] -- an issuer's signature over "this key, for this routing token" --
//! and signs a fresh challenge with that key. Until now nothing minted bindings. This module is
//! the issuer.
//!
//! # The rules
//!
//! * **Possession of both.** `POST /agent-key/bind` carries the routing token (header
//!   `x-ct-routing-token`, never the path) and the public key to bind, plus that key's signature
//!   over a server challenge, the token hash, the purpose and the key
//!   (`ct_common::agent_binding::sign_enrol`). Knowing the token alone gets nothing; neither
//!   does a key without the token.
//! * **First key wins.** The first key to enrol for a tunnel is bound. The same key asking again
//!   is a renewal. A different key is refused -- there is no "newer wins" -- unless
//!   * it comes with a signature by the bound key (`old_signature`, purpose `rotate-from-old`),
//!     or
//!   * the tunnel's owner reset the key in the portal (`POST /portal/tunnels/:id/agent-key/reset`,
//!     session + the portal's cross-site guard) and the reset window (one hour) is still open.
//! * **Nothing leaks.** An unknown token, a revoked or deleted tunnel, a token bound to another
//!   key, a bad signature: one and the same `403 {"error":"refused"}`. Only the request's own
//!   shape (400), an expired challenge (422) and the rate limit (429) answer differently, and
//!   none of them depends on the token. Registry-only tokens (no owner who could reset) get
//!   nothing.
//! * **Rate limits**, always on (not the opt-in per-IP writer limit): per source address and per
//!   token hash.
//! * **Stateless challenges** (`enrol_challenge_mint`): no row per call.
//! * **Lifetime**: a binding lives [`BINDING_LIFETIME_SECS`] (14 days). The edge verifies it
//!   locally at registration, so the control plane may be gone for as long as agents keep their
//!   bindings valid: agents renew from day 4 on (10 days left), so a control-plane outage of
//!   10 days takes no tunnel down, and a reconnect during it still works.
//! * **Reset and delete do not wait for expiry.** A reset or a key change raises the tunnel's
//!   *floor*; the edges poll `GET /internal/agent-key/state` (issuer keys and floors) and refuse
//!   any binding issued before it, also after they restart. Deleting the tunnel deletes the row
//!   and revokes the token.
//!
//! Mail to the owner on a reset is not sent: the control plane has no mailer. The reset is
//! audited (`agent_key_reset`: old fingerprint, bound since) and the tunnel page shows the same.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ct_common::agent_binding::{
    enrol_challenge_check, enrol_challenge_mint, token_hash, verify_enrol, AgentBinding, EnrolChallenge,
    EnrolPurpose, SignedAgentBinding, ENROL_CHALLENGE_LEN,
};
use ct_common::hex::{decode as hex_decode, decode_32 as hex_decode_32, encode as hex_encode};
use ct_common::ratelimit::KeyedRateLimiter;
use ct_common::sync::MutexExt;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit_log::SqliteAuditLog;
use crate::storage::{AgentKeyBind, SqliteTunnelStore};

/// Env var: the issuer's signing key, 64 hex characters (`openssl rand -hex 32`). Unset or
/// malformed disables issuing (the endpoints are not mounted, so agents see "not offered").
pub const ISSUER_KEY_ENV: &str = "CT_CP_AGENT_BINDING_ISSUER_KEY";
/// Env var: the PUBLIC half of the issuer key that is being replaced (64 hex), announced to the
/// edges next to the current one while bindings signed by it are still in circulation.
pub const ISSUER_PREVIOUS_PUBKEY_ENV: &str = "CT_CP_AGENT_BINDING_ISSUER_PUBKEY_PREVIOUS";

/// Env var: binding lifetime in seconds (60 to 30 days). Unset: [`BINDING_LIFETIME_SECS`]. Agents renew at
/// five sevenths of whatever it is, so a shorter value shortens the outage a tunnel survives accordingly.
pub const LIFETIME_ENV: &str = "CT_CP_AGENT_BINDING_LIFETIME_SECS";

/// How long a binding is valid.
pub const BINDING_LIFETIME_SECS: u64 = 14 * 24 * 3600;
/// How long after an owner's reset one other key may take the tunnel over.
pub const RESET_WINDOW_SECS: u64 = 3600;

/// Enrolment requests per source address per minute (challenge + bind).
const PER_IP_PER_MIN: u32 = 300;
/// Bind requests per token hash per minute -- far above any agent's renewals, far below a guess.
const PER_TOKEN_PER_MIN: u32 = 20;
/// Distinct keys each limiter tracks (memory bound).
const LIMITER_KEYS: usize = 4096;

/// The signing side: the issuer key and what is derived from it.
pub struct AgentKeyIssuer {
    signing: SigningKey,
    previous_public: Option<[u8; 32]>,
    /// Keys the stateless enrolment challenges. Derived (domain-separated) from the issuer key so
    /// there is no second secret to generate, store and back up.
    challenge_secret: [u8; 32],
    lifetime_secs: u64,
}

impl AgentKeyIssuer {
    /// From a 32-byte seed.
    pub fn from_seed(seed: [u8; 32], previous_public: Option<[u8; 32]>) -> Self {
        let challenge_secret = Sha256::digest([b"ct-agent-enrol-challenge-secret:v1".as_slice(), &seed].concat()).into();
        Self { signing: SigningKey::from_bytes(&seed), previous_public, challenge_secret, lifetime_secs: BINDING_LIFETIME_SECS }
    }

    /// From the environment; `None` (with one line saying why) when unset or malformed.
    pub fn from_env() -> Option<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let raw = get(ISSUER_KEY_ENV).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let Some(raw) = raw else {
            eprintln!("ct-control-plane: {ISSUER_KEY_ENV} unset -- agent-key binding issuing is off (agents keep registering as before)");
            return None;
        };
        let Some(seed) = hex_decode_32(&raw) else {
            eprintln!("ct-control-plane: {ISSUER_KEY_ENV} is not 64 hex characters -- agent-key binding issuing is off");
            return None;
        };
        let previous = match get(ISSUER_PREVIOUS_PUBKEY_ENV).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            None => None,
            Some(p) => match hex_decode_32(&p) {
                Some(k) => Some(k),
                None => {
                    eprintln!("ct-control-plane: {ISSUER_PREVIOUS_PUBKEY_ENV} is not 64 hex characters -- ignored");
                    None
                }
            },
        };
        let mut issuer = Self::from_seed(seed, previous);
        if let Some(raw) = get(LIFETIME_ENV).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            match raw.parse::<u64>() {
                Ok(secs) if (60..=30 * 24 * 3600).contains(&secs) => issuer.lifetime_secs = secs,
                _ => eprintln!("ct-control-plane: {LIFETIME_ENV}={raw:?} is not 60..=2592000 seconds -- using the default of {BINDING_LIFETIME_SECS}"),
            }
        }
        eprintln!(
            "ct-control-plane: agent-key binding issuer ready (public key {}); put it in CT_EDGE_AGENT_BINDING_ISSUER_PUBKEYS \
             or let the edges fetch it from here (CT_EDGE_CP_URL)",
            hex_encode(&issuer.public_key())
        );
        Some(issuer)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The keys an edge must accept: the current one and, during a rotation, the previous one.
    pub fn accepted_public_keys(&self) -> Vec<[u8; 32]> {
        let mut keys = vec![self.public_key()];
        keys.extend(self.previous_public);
        keys
    }

    fn mint_binding(&self, tunnel_id: &str, token_hash: [u8; 32], agent_pubkey: [u8; 32], now: u64) -> SignedAgentBinding {
        SignedAgentBinding::mint(
            &self.signing,
            AgentBinding {
                tunnel_id: tunnel_id.to_string(),
                token_hash,
                agent_pubkey,
                issued_at: now,
                expires_at: now + self.lifetime_secs,
            },
        )
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// First 16 hex characters of `sha256(pubkey)`: how a key is named in the portal and the audit log.
pub fn fingerprint(pubkey: &[u8; 32]) -> String {
    hex_encode(&Sha256::digest(pubkey)[..8])
}

#[derive(Clone)]
struct IssuerState {
    issuer: Arc<AgentKeyIssuer>,
    tunnels: Arc<SqliteTunnelStore>,
    audit: Option<Arc<SqliteAuditLog>>,
    per_ip: Arc<Mutex<KeyedRateLimiter<IpAddr>>>,
    per_token: Arc<Mutex<KeyedRateLimiter<[u8; 32]>>>,
}

#[derive(Serialize)]
struct ChallengeResp {
    challenge: String,
}

#[derive(Deserialize)]
struct BindReq {
    challenge: String,
    pubkey: String,
    signature: String,
    #[serde(default)]
    old_signature: Option<String>,
}

#[derive(Serialize)]
struct BindResp {
    binding: String,
    issued_at: u64,
    expires_at: u64,
    outcome: &'static str,
}

fn refused() -> Response {
    (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "refused" }))).into_response()
}

fn minute_window() -> u64 {
    now_secs() / 60
}

/// `GET /agent-key/challenge`, `POST /agent-key/bind`, `GET /agent-key/issuer`: the agent-facing
/// endpoints. Mount only with an issuer (without one they are simply absent: `404`, which
/// agents read as "not offered").
pub fn agent_key_router(issuer: Arc<AgentKeyIssuer>, tunnels: Arc<SqliteTunnelStore>, audit: Option<Arc<SqliteAuditLog>>) -> Router {
    Router::new()
        .route("/agent-key/challenge", get(challenge))
        .route("/agent-key/bind", post(bind))
        .route("/agent-key/issuer", get(issuer_pubkey))
        .with_state(IssuerState {
            issuer,
            tunnels,
            audit,
            per_ip: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(PER_IP_PER_MIN, LIMITER_KEYS))),
            per_token: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(PER_TOKEN_PER_MIN, LIMITER_KEYS))),
        })
}

fn ip_allowed(st: &IssuerState, peer: Option<ConnectInfo<SocketAddr>>) -> bool {
    match peer {
        Some(ConnectInfo(addr)) => st.per_ip.lock_safe().allow(&addr.ip(), minute_window()),
        None => true,
    }
}

async fn challenge(State(st): State<IssuerState>, peer: Option<ConnectInfo<SocketAddr>>) -> Response {
    if !ip_allowed(&st, peer) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let mut nonce = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let c = enrol_challenge_mint(&st.issuer.challenge_secret, now_secs(), &nonce);
    Json(ChallengeResp { challenge: hex_encode(&c) }).into_response()
}

async fn issuer_pubkey(State(st): State<IssuerState>) -> Response {
    Json(serde_json::json!({ "issuers": st.issuer.accepted_public_keys().iter().map(|k| hex_encode(k)).collect::<Vec<_>>() }))
        .into_response()
}

fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if !s.is_ascii() {
        return None;
    }
    hex_decode(s)?.try_into().ok()
}

async fn bind(
    State(st): State<IssuerState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<BindReq>,
) -> Response {
    // 1. The shape of the request -- the same answer whatever the token is.
    let token_raw: Option<[u8; 32]> =
        headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).and_then(|s| hex_decode_32(s.trim()));
    let (Some(token), Some(challenge), Some(pubkey), Some(signature)) = (
        token_raw,
        hex_array::<ENROL_CHALLENGE_LEN>(&req.challenge),
        hex_array::<32>(&req.pubkey),
        hex_array::<64>(&req.signature),
    ) else {
        return (StatusCode::BAD_REQUEST, "malformed enrolment request\n").into_response();
    };
    let old_signature: Result<Option<[u8; 64]>, ()> = match req.old_signature.as_deref() {
        None | Some("") => Ok(None),
        Some(s) => hex_array::<64>(s).map(Some).ok_or(()),
    };
    let Ok(old_signature) = old_signature else {
        return (StatusCode::BAD_REQUEST, "malformed enrolment request\n").into_response();
    };
    // 2. Rate limits, by source and by token hash (independent of whether the token exists).
    let th = token_hash(&token);
    if !ip_allowed(&st, peer) || !st.per_token.lock_safe().allow(&th, minute_window()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    // 3. The challenge: ours, and fresh. Says nothing about the token.
    let now = now_secs();
    let challenge: EnrolChallenge = challenge;
    if !enrol_challenge_check(&st.issuer.challenge_secret, &challenge, now) {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": "challenge" }))).into_response();
    }
    // 4. Possession of the key to bind. Needs no database, so a bad signature costs nothing.
    if !verify_enrol(&pubkey, &challenge, &th, EnrolPurpose::Bind, &pubkey, &signature) {
        return refused();
    }
    // 5. The tunnel -- live, with an owner.
    let token_hex = hex_encode(&token);
    let (tunnel_id, _subject) = match st.tunnels.live_tunnel_by_token(&token_hex) {
        Ok(Some(t)) => t,
        Ok(None) => return refused(),
        Err(e) => {
            eprintln!("ct-cp: agent-key bind: tunnel lookup failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // 6. First key wins; the same key renews; another key needs its predecessor's signature or
    //    the owner's open reset window.
    let consents = |old: &[u8; 32]| {
        old_signature.is_some_and(|sig| verify_enrol(old, &challenge, &th, EnrolPurpose::RotateFromOld, &pubkey, &sig))
    };
    let decision = match st.tunnels.agent_key_bind(&tunnel_id, &pubkey, now, &consents) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ct-cp: agent-key bind: store failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let outcome = match &decision {
        AgentKeyBind::Created => {
            record(&st, "agent_key_bound", &tunnel_id, &format!("key={} first", fingerprint(&pubkey)));
            "created"
        }
        AgentKeyBind::Renewed => "renewed",
        AgentKeyBind::Rotated { by_owner_reset, replaced } => {
            let how = if *by_owner_reset { "owner-reset" } else { "old-key" };
            record(
                &st,
                "agent_key_rotated",
                &tunnel_id,
                &format!("key={} replaced={} by={how}", fingerprint(&pubkey), fingerprint(replaced)),
            );
            "rotated"
        }
        AgentKeyBind::Refused => {
            // Operator-side only: somebody with this token (and a key of their own) asked for a
            // tunnel that is bound to another key.
            eprintln!("ct-cp: agent-key bind refused for tunnel {tunnel_id}: key {} is not the bound key", fingerprint(&pubkey));
            return refused();
        }
    };
    // The edges refuse a binding issued at or below the tunnel's floor (the second of the owner's
    // reset or of a key change), so a binding is always issued above it: one the replaced key
    // obtained in that very second cannot pass, and the new key's own is never caught by it.
    let floor = match st.tunnels.agent_key_row(&tunnel_id) {
        Ok(Some(row)) => row.floor,
        _ => 0,
    };
    let issued_at = if floor == 0 { now } else { now.max(floor + 1) };
    let signed = st.issuer.mint_binding(&tunnel_id, th, pubkey, issued_at);
    Json(BindResp {
        binding: hex_encode(&signed.encode()),
        issued_at: signed.binding.issued_at,
        expires_at: signed.binding.expires_at,
        outcome,
    })
    .into_response()
}

fn record(st: &IssuerState, action: &str, tunnel_id: &str, detail: &str) {
    match &st.audit {
        Some(audit) => {
            if let Err(e) = audit.record("agent", action, Some(tunnel_id), Some(detail)) {
                eprintln!("ct-cp: WARNING -- audit write for {action} (tunnel {tunnel_id}) failed: {e}");
            }
        }
        None => eprintln!("ct-cp: {action} for tunnel {tunnel_id}: {detail} (no audit log configured)"),
    }
}

// ---------------------------------------------------------------------------------------------
// Edge-facing: the issuer keys and the floors
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct EdgeState {
    issuer: Arc<AgentKeyIssuer>,
    tunnels: Arc<SqliteTunnelStore>,
    admin_token: [u8; 32],
}

#[derive(Serialize)]
struct FloorEntry {
    token: String,
    floor: u64,
}

#[derive(Serialize)]
struct EdgeStateResp {
    issuers: Vec<String>,
    floors: Vec<FloorEntry>,
}

/// `GET /internal/agent-key/state` + `x-ct-admin-token`: what an edge needs to verify bindings
/// -- the issuer keys -- and to refuse the ones an owner's reset replaced -- the floors.
pub fn internal_agent_key_router(issuer: Arc<AgentKeyIssuer>, tunnels: Arc<SqliteTunnelStore>, admin_token: [u8; 32]) -> Router {
    Router::new()
        .route("/internal/agent-key/state", get(edge_state))
        .with_state(EdgeState { issuer, tunnels, admin_token })
}

async fn edge_state(State(st): State<EdgeState>, headers: HeaderMap) -> Result<Json<EdgeStateResp>, StatusCode> {
    if !crate::service::admin_token_ok(&headers, &st.admin_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let floors = st.tunnels.agent_key_floors().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(EdgeStateResp {
        issuers: st.issuer.accepted_public_keys().iter().map(|k| hex_encode(k)).collect(),
        floors: floors.into_iter().map(|(token, floor)| FloorEntry { token, floor }).collect(),
    }))
}

// ---------------------------------------------------------------------------------------------
// Owner-facing: see the bound key, reset it
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct PortalState {
    session_key: Arc<[u8]>,
    tunnels: Arc<SqliteTunnelStore>,
    audit: Option<Arc<SqliteAuditLog>>,
}

/// `GET /portal/tunnels/:id/agent-key` (what is bound: fingerprint, since when) and `POST
/// /portal/tunnels/:id/agent-key/reset`. Session-authenticated and owner-scoped like every
/// tunnel action; the portal's cross-site guard (`Sec-Fetch-Site`) covers the POST.
pub fn agent_key_portal_router(session_key: &[u8], tunnels: Arc<SqliteTunnelStore>, audit: Option<Arc<SqliteAuditLog>>) -> Router {
    Router::new()
        .route("/portal/tunnels/:id/agent-key", get(portal_page))
        .route("/portal/tunnels/:id/agent-key/reset", post(portal_reset))
        .with_state(PortalState { session_key: Arc::from(session_key.to_vec()), tunnels, audit })
}

fn date(secs: u64) -> String {
    // `YYYY-MM-DD HH:MM UTC`, without a date crate.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3_600, rem % 3_600 / 60)
}

async fn portal_page(State(st): State<PortalState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.owns(&claims.subject, &id) {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(e) => {
            eprintln!("ct-cp: agent-key page: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    let row = st.tunnels.agent_key_row(&id).ok().flatten();
    let now = now_secs();
    let body = match row {
        None => format!(
            r#"<h1>Agent key</h1>
<p>No agent key is bound to this tunnel yet. An agent that has a control-plane address and a state directory binds its own key the first time it connects; until then anyone who knows the tunnel's token can register for it.</p>
<p><a class="btn sec" href="/portal/tunnels">Back to tunnels</a></p>"#
        ),
        Some(r) => {
            let window = if r.rebind_until > now {
                format!(
                    r#"<div class="warn">Reset: until {} the next key that enrols replaces the bound one. Bindings issued before the reset are already refused.</div>"#,
                    crate::portal::escape(&date(r.rebind_until))
                )
            } else {
                String::new()
            };
            format!(
                r#"<h1>Agent key</h1>
<div class="row"><span class="k">Bound key:</span> <code>{fp}</code></div>
<div class="row"><span class="k">Bound since:</span> {since}</div>
<div class="row"><span class="k">Last binding issued:</span> {last}</div>
{window}
<p class="help">Only an agent that holds this key can register for the tunnel once the edge enforces keys. If the agent's machine is gone or its key may have leaked, reset it: bindings issued so far stop being accepted within a minute, and the next key to enrol within one hour takes over. The agent re-enrols by itself when it still has its key; a new machine needs a few minutes to connect once.</p>
<form method="post" action="/portal/tunnels/{id}/agent-key/reset">
 <button type="submit" class="btn">Reset the agent key</button>
</form>
<p><a class="btn sec" href="/portal/tunnels">Back to tunnels</a></p>"#,
                fp = crate::portal::escape(&fingerprint(&r.pubkey)),
                since = crate::portal::escape(&date(r.first_bound_at)),
                last = crate::portal::escape(&date(r.last_issued_at)),
                id = crate::portal::escape(&id),
            )
        }
    };
    Html(crate::portal_api::page("agent key", &body, claims.email.as_deref())).into_response()
}

async fn portal_reset(State(st): State<PortalState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let now = now_secs();
    match st.tunnels.agent_key_reset(&claims.subject, &id, now, RESET_WINDOW_SECS) {
        Ok(Some(before)) => {
            let detail = format!("key={} bound_since={}", fingerprint(&before.pubkey), date(before.first_bound_at));
            let actor = claims.email.as_deref().unwrap_or(&claims.subject);
            match &st.audit {
                Some(audit) => {
                    if let Err(e) = audit.record(actor, "agent_key_reset", Some(&id), Some(&detail)) {
                        eprintln!("ct-cp: WARNING -- audit write for agent_key_reset (tunnel {id}) failed: {e}; the reset was applied");
                    }
                }
                None => eprintln!("ct-cp: agent_key_reset for tunnel {id}: {detail} (no audit log configured)"),
            }
            Redirect::to(&format!("/portal/tunnels/{id}/agent-key")).into_response()
        }
        // Unknown tunnel, someone else's, or nothing bound: the same answer.
        Ok(None) => (StatusCode::NOT_FOUND, "unknown tunnel or no agent key bound").into_response(),
        Err(e) => {
            eprintln!("ct-cp: agent-key reset: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use ct_common::agent_binding::{enrol_signing_bytes, verify_binding, EnrolPurpose};
    use ed25519_dalek::Signer;
    use tower::ServiceExt;

    const SESSION: &[u8] = b"agent-key-test-session";
    const ADMIN: [u8; 32] = [9; 32];

    struct Rig {
        app: Router,
        tunnels: Arc<SqliteTunnelStore>,
        issuer: Arc<AgentKeyIssuer>,
        audit: Arc<SqliteAuditLog>,
    }

    fn rig() -> Rig {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let audit = Arc::new(SqliteAuditLog::open_in_memory().unwrap());
        let issuer = Arc::new(AgentKeyIssuer::from_seed([5; 32], Some([6; 32])));
        let app = agent_key_router(issuer.clone(), tunnels.clone(), Some(audit.clone()))
            .merge(agent_key_portal_router(SESSION, tunnels.clone(), Some(audit.clone())))
            .merge(internal_agent_key_router(issuer.clone(), tunnels.clone(), ADMIN));
        Rig { app, tunnels, issuer, audit }
    }

    fn new_tunnel(r: &Rig, subject: &str) -> (String, [u8; 32]) {
        let t = r.tunnels.create(subject, "t", None).unwrap().created().expect("created");
        (t.id, hex_decode_32(&t.routing_token).expect("token is 32 hex bytes"))
    }

    async fn call(app: &Router, req: Request<Body>) -> (StatusCode, String) {
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        (status, String::from_utf8_lossy(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).into_owned())
    }

    async fn challenge_of(app: &Router) -> EnrolChallenge {
        let (s, body) = call(app, Request::get("/agent-key/challenge").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        hex_array::<ENROL_CHALLENGE_LEN>(v["challenge"].as_str().unwrap()).unwrap()
    }

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    /// A bind request as an agent holding `new` (and, for a rotation, `old`) sends it.
    async fn bind_req(app: &Router, token: &[u8; 32], new: &SigningKey, old: Option<&SigningKey>) -> (StatusCode, String) {
        let c = challenge_of(app).await;
        let pubkey = new.verifying_key().to_bytes();
        let th = token_hash(token);
        let sig = new.sign(&enrol_signing_bytes(&c, &th, EnrolPurpose::Bind, &pubkey)).to_bytes();
        let mut body = serde_json::json!({
            "challenge": hex_encode(&c), "pubkey": hex_encode(&pubkey), "signature": hex_encode(&sig),
        });
        if let Some(old) = old {
            let osig = old.sign(&enrol_signing_bytes(&c, &th, EnrolPurpose::RotateFromOld, &pubkey)).to_bytes();
            body["old_signature"] = hex_encode(&osig).into();
        }
        call(
            app,
            Request::post("/agent-key/bind")
                .header("content-type", "application/json")
                .header("x-ct-routing-token", hex_encode(token))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    fn binding_of(body: &str) -> SignedAgentBinding {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        SignedAgentBinding::decode(&hex_decode(v["binding"].as_str().unwrap()).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_first_key_gets_a_binding_the_edge_accepts_and_the_same_key_renews() {
        let r = rig();
        let (tunnel_id, token) = new_tunnel(&r, "alice");
        let agent = key(1);
        let (s, body) = bind_req(&r.app, &token, &agent, None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let signed = binding_of(&body);
        let now = now_secs();
        assert_eq!(verify_binding(&r.issuer.accepted_public_keys(), &signed, &token, now), Ok(()), "what the edge checks");
        assert_eq!(signed.binding.tunnel_id, tunnel_id);
        assert_eq!(signed.binding.agent_pubkey, agent.verifying_key().to_bytes());
        assert_eq!(signed.binding.expires_at - signed.binding.issued_at, BINDING_LIFETIME_SECS);
        assert!(body.contains("\"created\""));
        let (s, body) = bind_req(&r.app, &token, &agent, None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("\"renewed\""), "{body}");
        assert!(r.audit.recent(10).unwrap().iter().filter(|e| e.action == "agent_key_bound").count() == 1, "only the first bind is audited");
    }

    #[tokio::test]
    async fn another_key_with_only_the_token_is_refused_and_the_answer_is_the_same_as_for_an_unknown_token() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        let thief = bind_req(&r.app, &token, &key(2), None).await;
        let unknown = bind_req(&r.app, &[0xab; 32], &key(2), None).await;
        assert_eq!(thief.0, StatusCode::FORBIDDEN);
        assert_eq!(thief, unknown, "a bound tunnel and a made-up token cannot be told apart");
        // Still the first key's tunnel.
        let (s, body) = bind_req(&r.app, &token, &key(1), None).await;
        assert!(s == StatusCode::OK && body.contains("renewed"));
    }

    #[tokio::test]
    async fn a_new_key_replaces_the_old_one_only_with_the_old_keys_signature() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        // Signed by somebody else: no.
        assert_eq!(bind_req(&r.app, &token, &key(2), Some(&key(3))).await.0, StatusCode::FORBIDDEN);
        // Signed by the bound key: yes, and the floor moves so the old key's bindings die.
        let (s, body) = bind_req(&r.app, &token, &key(2), Some(&key(1))).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("rotated"));
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN, "the old key is out");
        assert_eq!(r.tunnels.agent_key_floors().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_owners_reset_opens_a_window_for_one_other_key_and_is_audited() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        let post = |who: &str| {
            Request::post(format!("/portal/tunnels/{id}/agent-key/reset"))
                .header("cookie", format!("ct_portal_session={}", crate::portal::sign_session_with_email_for_test(SESSION, who, &format!("{who}@example.org"))))
                .body(Body::empty())
                .unwrap()
        };
        // Not the owner / not logged in: nothing happens.
        assert_eq!(call(&r.app, post("mallory")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(bind_req(&r.app, &token, &key(2), None).await.0, StatusCode::FORBIDDEN, "no window yet");
        assert_eq!(call(&r.app, Request::post(format!("/portal/tunnels/{id}/agent-key/reset")).body(Body::empty()).unwrap()).await.0, StatusCode::SEE_OTHER);
        // The owner: reset.
        assert_eq!(call(&r.app, post("alice")).await.0, StatusCode::SEE_OTHER);
        let audit = r.audit.recent(10).unwrap();
        let entry = audit.iter().find(|e| e.action == "agent_key_reset").expect("audit entry");
        assert_eq!(entry.actor_email, "alice@example.org");
        assert!(entry.detail.as_deref().unwrap().contains(&fingerprint(&key(1).verifying_key().to_bytes())), "names the key that was replaced");
        // The old key can still renew (an agent that only lost its binding), the new one takes over.
        assert_eq!(bind_req(&r.app, &token, &key(2), None).await.0, StatusCode::OK);
        assert_eq!(bind_req(&r.app, &token, &key(3), None).await.0, StatusCode::FORBIDDEN, "the window closes with the first taker");
        // The floor is what the edges are told.
        let (s, body) = call(&r.app, Request::get("/internal/agent-key/state").header("x-ct-admin-token", hex_encode(&ADMIN)).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["floors"][0]["token"], hex_encode(&token));
        let floor = v["floors"][0]["floor"].as_u64().unwrap();
        assert!(floor >= now_secs() - 5);
        let (_, body) = bind_req(&r.app, &token, &key(2), None).await;
        assert!(binding_of(&body).binding.issued_at > floor, "the edge refuses issued_at <= floor, so a binding is always minted above it");
        assert_eq!(v["issuers"].as_array().unwrap().len(), 2, "current and previous issuer");
    }

    #[tokio::test]
    async fn a_reset_window_that_has_passed_does_not_let_a_new_key_in() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        // A reset an hour and a bit ago (the route always uses RESET_WINDOW_SECS from now).
        let long_ago = now_secs() - RESET_WINDOW_SECS - 60;
        r.tunnels.agent_key_reset("alice", &id, long_ago, RESET_WINDOW_SECS).unwrap().expect("reset");
        assert_eq!(bind_req(&r.app, &token, &key(2), None).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn deleting_the_tunnel_ends_the_binding_and_nothing_is_issued_for_it_any_more() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        assert!(r.tunnels.agent_key_row(&id).unwrap().is_some());
        r.tunnels.revoke("alice", &id, now_secs()).unwrap();
        assert!(r.tunnels.agent_key_row(&id).unwrap().is_none(), "the row goes with the tunnel");
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN);
        assert!(r.tunnels.agent_key_floors().unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_requests_are_told_apart_by_their_shape_never_by_the_token() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        let c = challenge_of(&r.app).await;
        let agent = key(1);
        let pubkey = agent.verifying_key().to_bytes();
        let th = token_hash(&token);
        let sig = agent.sign(&enrol_signing_bytes(&c, &th, EnrolPurpose::Bind, &pubkey)).to_bytes();
        let post = |tok: Option<String>, body: serde_json::Value| {
            let mut b = Request::post("/agent-key/bind").header("content-type", "application/json");
            if let Some(t) = tok {
                b = b.header("x-ct-routing-token", t);
            }
            b.body(Body::from(body.to_string())).unwrap()
        };
        let good = serde_json::json!({"challenge": hex_encode(&c), "pubkey": hex_encode(&pubkey), "signature": hex_encode(&sig)});
        // No token header / not hex: 400, for real and made-up tokens alike.
        assert_eq!(call(&r.app, post(None, good.clone())).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&r.app, post(Some("zz".into()), good.clone())).await.0, StatusCode::BAD_REQUEST);
        // A challenge that was not minted here, or is too old: 422, whatever the token.
        let mut forged = good.clone();
        forged["challenge"] = hex_encode(&[7u8; ENROL_CHALLENGE_LEN]).into();
        assert_eq!(call(&r.app, post(Some(hex_encode(&token)), forged.clone())).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(call(&r.app, post(Some(hex_encode(&[1u8; 32])), forged)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        let old = enrol_challenge_mint(&r.issuer.challenge_secret, now_secs() - 3600, &[1; 16]);
        let mut stale = good.clone();
        stale["challenge"] = hex_encode(&old).into();
        assert_eq!(call(&r.app, post(Some(hex_encode(&token)), stale)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        // A signature made for another token (the thief signs with the right key but for another
        // tunnel) is refused like any other.
        let other_sig = agent.sign(&enrol_signing_bytes(&c, &token_hash(&[2u8; 32]), EnrolPurpose::Bind, &pubkey)).to_bytes();
        let mut wrong = good.clone();
        wrong["signature"] = hex_encode(&other_sig).into();
        assert_eq!(call(&r.app, post(Some(hex_encode(&token)), wrong)).await.0, StatusCode::FORBIDDEN);
        // And the good one still works: nothing above bound anything.
        assert_eq!(call(&r.app, post(Some(hex_encode(&token)), good)).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn guessing_against_one_token_is_rate_limited() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        let mut statuses = Vec::new();
        for i in 0..(PER_TOKEN_PER_MIN + 5) {
            statuses.push(bind_req(&r.app, &token, &key(10 + i as u8), None).await.0);
        }
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 5, "{statuses:?}");
        assert_eq!(statuses[0], StatusCode::OK, "the first key still won");
    }

    #[tokio::test]
    async fn the_edge_state_needs_the_admin_token() {
        let r = rig();
        let get = |tok: Option<&str>| {
            let mut b = Request::get("/internal/agent-key/state");
            if let Some(t) = tok {
                b = b.header("x-ct-admin-token", t);
            }
            b.body(Body::empty()).unwrap()
        };
        assert_eq!(call(&r.app, get(None)).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&r.app, get(Some(&hex_encode(&[1u8; 32])))).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&r.app, get(Some(&hex_encode(&ADMIN)))).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_owner_page_names_the_bound_key_and_is_the_owners_alone() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        let page = |who: &str| {
            Request::get(format!("/portal/tunnels/{id}/agent-key"))
                .header("cookie", format!("ct_portal_session={}", crate::portal::sign_session_for_test(SESSION, who)))
                .body(Body::empty())
                .unwrap()
        };
        let (_, empty) = call(&r.app, page("alice")).await;
        assert!(empty.contains("No agent key is bound"), "{empty}");
        bind_req(&r.app, &token, &key(1), None).await;
        let (s, html) = call(&r.app, page("alice")).await;
        assert_eq!(s, StatusCode::OK);
        assert!(html.contains(&fingerprint(&key(1).verifying_key().to_bytes())) && html.contains("Reset the agent key"));
        assert_eq!(call(&r.app, page("mallory")).await.0, StatusCode::NOT_FOUND);
    }

    #[test]
    fn the_issuer_key_comes_from_the_environment_and_a_bad_one_turns_issuing_off() {
        let with = |k: Option<&'static str>, prev: Option<&'static str>| {
            AgentKeyIssuer::from_env_with(move |name| match name {
                ISSUER_KEY_ENV => k.map(str::to_string),
                ISSUER_PREVIOUS_PUBKEY_ENV => prev.map(str::to_string),
                _ => None,
            })
        };
        assert!(with(None, None).is_none());
        assert!(with(Some("not-hex"), None).is_none());
        let seed: &'static str = Box::leak("11".repeat(32).into_boxed_str());
        let previous: &'static str = Box::leak("22".repeat(32).into_boxed_str());
        let i = with(Some(seed), Some(previous)).expect("valid");
        assert_eq!(i.accepted_public_keys().len(), 2);
        assert_eq!(with(Some(seed), Some("zz")).unwrap().accepted_public_keys().len(), 1, "a bad previous key is ignored");
        let lifetime = |v: &'static str| {
            AgentKeyIssuer::from_env_with(move |name| match name {
                ISSUER_KEY_ENV => Some(seed.to_string()),
                LIFETIME_ENV => Some(v.to_string()),
                _ => None,
            })
            .unwrap()
            .lifetime_secs
        };
        assert_eq!(lifetime("300"), 300);
        assert_eq!(lifetime("5"), BINDING_LIFETIME_SECS, "too short to be renewable: default");
        assert_eq!(lifetime("99999999999"), BINDING_LIFETIME_SECS);
        assert_eq!(lifetime("soon"), BINDING_LIFETIME_SECS);
    }
}
