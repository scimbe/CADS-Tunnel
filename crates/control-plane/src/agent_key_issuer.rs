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
//!   is a renewal. A different key is refused -- there is no "newer wins" -- unless it comes with a
//!   signature by the bound key (`old_signature`, purpose `rotate-from-old`), or the tunnel's
//!   owner reset the key in the portal (`POST /portal/tunnels/:id/agent-key/reset`, session + the
//!   portal's cross-site guard) and the request carries the one-time **reset code** the owner was
//!   shown. A reset acts at once: the key that was bound is burned for this tunnel (no renewal, no
//!   rotation by it, ever), the floor rises, and no key is bound until the owner's code arrives.
//!   The code is shown once, kept only as a hash bound to the tunnel, single use, valid 24 hours;
//!   a cancelled or expired code does not revive the old key (the owner issues a new one). The
//!   code is covered by the new key's signature (`BindWithCode`), not a loose field. Moving the
//!   tunnel to another account does the same.
//! * **Nothing leaks.** An unknown token, a revoked or deleted tunnel, a token bound to another
//!   key, a bad signature: one and the same `403 {"error":"refused"}`. Only the request's own
//!   shape (400), an expired challenge (422) and the rate limit (429) answer differently, and
//!   none of them depends on the token. Registry-only tokens (no owner who could reset) get
//!   nothing.
//! * **Rate limits**, always on (not the opt-in per-IP writer limit): per source address (the
//!   client's when the edge handed it over and the control plane verified it, else the
//!   connection's; IPv6 per /64; unknown counts in one shared bucket, never skipped), per `(token, key)` for every request whose signature is valid, and per token only
//!   for requests that do NOT authenticate as the tunnel's owner (a valid signature by a key
//!   other than the bound one, without a valid code or the old key's consent): whoever knows the
//!   token cannot use up the owner's renewals.
//! * **Stateless challenges** (`enrol_challenge_mint`): no row per call.
//! * **Lifetime**: a binding lives [`BINDING_LIFETIME_SECS`] (14 days). The edge verifies it
//!   locally at registration, so the control plane may be gone for as long as agents keep their
//!   bindings valid: agents renew from day 4 on (10 days left), so a control-plane outage of
//!   10 days takes no tunnel down, and a reconnect during it still works.
//! * **Reset and delete do not wait for expiry.** A reset or a key change raises the tunnel's
//!   *floor*; the edges post to `POST /internal/agent-key/state` and refuse any binding issued at
//!   or before it, also after they restart. Deleting the tunnel deletes the row and revokes the
//!   token.
//! * **Signed state.** What the control plane hands an edge -- per tunnel `(sha256(token), floor,
//!   seq)` and for the database `(random id, change counter)` -- is signed with the issuer key
//!   (own domain tags, the database id inside). The edge keeps and reports exactly those; the
//!   control plane believes only its own signatures and ignores and counts everything else, so
//!   an edge can PROVE a restore (it holds a note this database never issued) but not invent
//!   one, and a forged or wrong floor opens nothing. A newer `seq` replaces an older note
//!   whatever the floors say; that is how an operator lowers a floor that a clock jump pushed
//!   into the future (`ct-control-plane agent-key-lower-floor`). No floor beyond the clock skew is
//!   ever signed or accepted. The notes are signed with a key pair of their own that lives in the
//!   database (so they outlive a change of the issuer key and a restore brings the key back); every
//!   bind, the first included, makes one, and carries a random id of that change, which the database
//!   remembers: a note of a change it never made proves a restore, whatever the counters say.
//! * **A restored older database** (same id, lower counter, or a tunnel whose note is newer than
//!   the row) puts the tunnels it cannot vouch for under their owner's reset code (see the restore
//!   runbook). Until one edge has reported to this process, first binds wait (503, and a log line
//!   says what is waited for); renewals and registrations never do.
//!
//! Mail to the owner on a reset is not sent: the control plane has no mailer. The reset is
//! audited (`agent_key_reset`: old fingerprint, bound since) and the tunnel page shows the same.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ct_common::agent_binding::{
    db_note_bytes, floor_note_bytes, sign_note, verify_note, CLOCK_SKEW_SECS, enrol_challenge_check, enrol_challenge_mint, token_hash, verify_enrol, verify_enrol_with_code, AgentBinding, EnrolChallenge,
    EnrolPurpose, SignedAgentBinding, ENROL_CHALLENGE_LEN,
};
use ct_common::hex::{decode as hex_decode, decode_32 as hex_decode_32, encode as hex_encode};
use ct_common::ratelimit::KeyedRateLimiter;
use ct_common::sync::MutexExt;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit_log::SqliteAuditLog;
use crate::storage::{reset_code_hash, AgentKeyBind, AgentKeyRow, SqliteTunnelStore, AGENT_KEY_RESET_CODE_TTL_SECS};

/// Env var: the issuer's signing key, 64 hex characters (`openssl rand -hex 32`). Unset or
/// malformed disables issuing (the endpoints are not mounted, so agents see "not offered").
pub const ISSUER_KEY_ENV: &str = "CT_CP_AGENT_BINDING_ISSUER_KEY";
/// Env var: the PUBLIC half of the issuer key that is being replaced (64 hex), announced to the
/// edges next to the current one while bindings signed by it are still in circulation.
pub const ISSUER_PREVIOUS_PUBKEY_ENV: &str = "CT_CP_AGENT_BINDING_ISSUER_PUBKEY_PREVIOUS";

/// Env var: binding lifetime in seconds (60 to 30 days). Unset: [`BINDING_LIFETIME_SECS`]. Agents renew at
/// five sevenths of whatever it is, so a shorter value shortens the outage a tunnel survives accordingly.
pub const LIFETIME_ENV: &str = "CT_CP_AGENT_BINDING_LIFETIME_SECS";

/// Env var: `0`/`off` lets first binds happen before any edge has reported since this start.
/// Default: they wait (HTTP 503) until one has -- so a database restored from an older copy is
/// noticed before a first comer can take a tunnel the copy knows nothing of. A tunnel cannot register
/// without an edge anyway; renewals and registrations never wait.
pub const WAIT_FOR_EDGE_ENV: &str = "CT_CP_AGENT_BINDING_WAIT_FOR_EDGE";

/// How long a binding is valid.
pub const BINDING_LIFETIME_SECS: u64 = 14 * 24 * 3600;

/// Enrolment requests per source address per minute (challenge + bind, so half as many
/// enrolments), for a request that did not come with a client address from the edge: counted by
/// its connection's address, which behind the edge is the edge's -- the limit it always had.
const PER_IP_PER_MIN: u32 = 300;
/// The same limit for a client address the edge handed over (`CT_CP_CLIENT_ADDR`), per IPv4
/// address and IPv6 /64 (a /48 gets 16 times as much). Sized for one university network behind
/// one address: a few hundred agents that enrol in the same minute, two calls each, with retries
/// -- 500 x 2 x 1.5. A source has to be a lot below this to be noise and a lot above it to be a
/// flood; the per-token and per-key limits below are what protect a tunnel, this one bounds the
/// work one source can make the control plane do.
const PER_CLIENT_PER_MIN: u32 = 1500;
/// Distinct client addresses the framed budget tracks (memory bound).
const PER_CLIENT_KEYS: usize = 16384;
/// Requests per token hash per minute that do not authenticate as the owner (see the module doc).
const PER_TOKEN_PER_MIN: u32 = 20;
/// Requests per `(token, key)` per minute: far above any agent's renewals.
const PER_KEY_PER_MIN: u32 = 30;
/// Reset-code attempts per tunnel per minute that are wrong; a right code is never counted.
const WRONG_CODE_PER_MIN: u32 = 10;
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
    wait_for_edge: bool,
    /// An edge has reported since this start.
    reported: AtomicBool,
    /// Unix seconds of the last "first binds are waiting" log line (one a minute).
    last_wait_log: AtomicU64,
    /// Reports (database notes, floor notes) that were not ours, not valid or not credible.
    rejected: AtomicU64,
}

impl AgentKeyIssuer {
    /// From a 32-byte seed.
    pub fn from_seed(seed: [u8; 32], previous_public: Option<[u8; 32]>) -> Self {
        let challenge_secret = Sha256::digest([b"ct-agent-enrol-challenge-secret:v1".as_slice(), &seed].concat()).into();
        Self {
            signing: SigningKey::from_bytes(&seed),
            previous_public,
            challenge_secret,
            lifetime_secs: BINDING_LIFETIME_SECS,
            wait_for_edge: true,
            reported: AtomicBool::new(false),
            last_wait_log: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }

    pub fn with_wait_for_edge(mut self, wait: bool) -> Self {
        self.wait_for_edge = wait;
        self
    }

    /// May a tunnel without a key get its first one? Not before an edge has reported to this
    /// process (unless the operator turned the wait off).
    fn first_binds_open(&self) -> bool {
        !self.wait_for_edge || self.reported.load(Ordering::Relaxed)
    }

    /// How many reports were ignored since the start.
    pub fn rejected_reports(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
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
        if get(WAIT_FOR_EDGE_ENV).map(|v| v.trim().to_ascii_lowercase()).is_some_and(|v| matches!(v.as_str(), "0" | "off" | "false" | "no")) {
            issuer.wait_for_edge = false;
            eprintln!("ct-control-plane: {WAIT_FOR_EDGE_ENV} is off -- first agent keys do not wait for an edge to report (a restored older database is not noticed first)");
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
    per_client: Arc<Mutex<crate::client_addr::ClientBudget>>,
    per_token: Arc<Mutex<KeyedRateLimiter<[u8; 32]>>>,
    per_key: Arc<Mutex<KeyedRateLimiter<[u8; 32]>>>,
    wrong_code: Arc<Mutex<KeyedRateLimiter<[u8; 32]>>>,
    /// The clock the limiters' windows come from: the wall clock, fixed in tests.
    clock: ct_common::ratelimit::Clock,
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
    /// The owner's one-time reset code; with it `signature` is the `BindWithCode` signature.
    #[serde(default)]
    reset_code: Option<String>,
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

fn minute_window(st: &IssuerState) -> u64 {
    st.clock.window(60)
}

/// `GET /agent-key/challenge`, `POST /agent-key/bind`, `GET /agent-key/issuer`: the agent-facing
/// endpoints. Mount only with an issuer (without one they are simply absent: `404`, which
/// agents read as "not offered").
pub fn agent_key_router(issuer: Arc<AgentKeyIssuer>, tunnels: Arc<SqliteTunnelStore>, audit: Option<Arc<SqliteAuditLog>>) -> Router {
    agent_key_router_with_clock(issuer, tunnels, audit, ct_common::ratelimit::Clock::real())
}

/// [`agent_key_router`] with the clock its limiters' windows come from (one clock for all five;
/// tests fix it so a loop cannot cross a minute boundary).
pub fn agent_key_router_with_clock(
    issuer: Arc<AgentKeyIssuer>,
    tunnels: Arc<SqliteTunnelStore>,
    audit: Option<Arc<SqliteAuditLog>>,
    clock: ct_common::ratelimit::Clock,
) -> Router {
    Router::new()
        .route("/agent-key/challenge", get(challenge))
        .route("/agent-key/bind", post(bind))
        .route("/agent-key/issuer", get(issuer_pubkey))
        .with_state(IssuerState {
            issuer,
            tunnels,
            audit,
            per_ip: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(PER_IP_PER_MIN, LIMITER_KEYS))),
            per_client: Arc::new(Mutex::new(crate::client_addr::ClientBudget::new(PER_CLIENT_PER_MIN, PER_CLIENT_KEYS))),
            per_token: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(PER_TOKEN_PER_MIN, LIMITER_KEYS))),
            per_key: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(PER_KEY_PER_MIN, LIMITER_KEYS))),
            wrong_code: Arc::new(Mutex::new(KeyedRateLimiter::with_max_tracked_keys(WRONG_CODE_PER_MIN, LIMITER_KEYS))),
            clock,
        })
}

/// A client address the edge handed over (a frame the control plane verified,
/// `crate::client_addr`) is counted per client, IPv6 per /64, against [`PER_CLIENT_PER_MIN`]. Any
/// other request is counted by its connection's address against [`PER_IP_PER_MIN`], as it always
/// was: the edge in front of the control plane is a byte pipe, and a header would be the client's
/// to write. When no address is known at all the request is counted in one shared bucket --
/// never skipped.
fn ip_allowed(st: &IssuerState, peer: Option<ConnectInfo<SocketAddr>>) -> bool {
    match peer {
        Some(ConnectInfo(addr)) if crate::client_addr::came_in_a_frame(addr) => {
            st.per_client.lock_safe().allow(ct_common::client_addr::limiter_key(addr.ip()), minute_window(st))
        }
        Some(ConnectInfo(addr)) => st.per_ip.lock_safe().allow(&addr.ip(), minute_window(st)),
        None => st.per_ip.lock_safe().allow(&IpAddr::from([0u8; 4]), minute_window(&st)),
    }
}

fn key_bucket(th: &[u8; 32], pubkey: &[u8; 32]) -> [u8; 32] {
    Sha256::digest([b"ct-agent-enrol-key-bucket:v1".as_slice(), th, pubkey].concat()).into()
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
    // 2. Rate limit by source address (the same whatever the token is).
    let th = token_hash(&token);
    if !ip_allowed(&st, peer) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    // 3. The challenge: ours, and fresh. Says nothing about the token.
    let now = now_secs();
    let challenge: EnrolChallenge = challenge;
    if !enrol_challenge_check(&st.issuer.challenge_secret, &challenge, now) {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": "challenge" }))).into_response();
    }
    // 4. Possession of the key to bind (and, with a reset code, the code is covered by it). Needs
    //    no database, so a bad signature costs nothing.
    let code = req.reset_code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let signature_ok = match code {
        Some(c) => verify_enrol_with_code(&pubkey, &challenge, &th, c, &signature),
        None => verify_enrol(&pubkey, &challenge, &th, EnrolPurpose::Bind, &pubkey, &signature),
    };
    if !signature_ok {
        return refused();
    }
    // 5. The tunnel -- live, with an owner -- and what this key is to it.
    let token_hex = hex_encode(&token);
    let live = match st.tunnels.live_tunnel_by_token(&token_hex) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ct-cp: agent-key bind: tunnel lookup failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some((tunnel_id, _subject)) = live else {
        // Counted like any other key that is not the owner's: an unknown token is not told apart.
        return if st.per_token.lock_safe().allow(&th, minute_window(&st)) { refused() } else { StatusCode::TOO_MANY_REQUESTS.into_response() };
    };
    let row = match st.tunnels.agent_key_row(&tunnel_id) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ct-cp: agent-key bind: store failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let burned = st.tunnels.agent_key_is_burned(&tunnel_id, &pubkey).unwrap_or(true);
    let code_ok = code.is_some_and(|c| st.tunnels.agent_key_code_valid(&tunnel_id, c, now).unwrap_or(false));
    let consents = |old: &[u8; 32]| {
        old_signature.is_some_and(|sig| verify_enrol(old, &challenge, &th, EnrolPurpose::RotateFromOld, &pubkey, &sig))
    };
    let owner_like = !burned
        && match &row {
            None => true, // the first key: it will be the bound one
            Some(r) if r.needs_code => code_ok,
            Some(r) => r.pubkey == Some(pubkey) || r.pubkey.as_ref().is_some_and(&consents),
        };
    // Every request with a valid signature counts for its own (token, key); only one that does not
    // authenticate as the owner also counts against the token -- and a wrong code counts per tunnel.
    if !st.per_key.lock_safe().allow(&key_bucket(&th, &pubkey), minute_window(&st)) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !owner_like {
        if code.is_some() && !code_ok && !st.wrong_code.lock_safe().allow(&th, minute_window(&st)) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        if !st.per_token.lock_safe().allow(&th, minute_window(&st)) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        eprintln!("ct-cp: agent-key bind refused for tunnel {tunnel_id}: key {} is not the bound key", fingerprint(&pubkey));
        return refused();
    }
    // A first key waits until an edge has reported (or the wait is over): a database restored from
    // an older copy must be noticed before a first comer takes a tunnel the copy never heard of.
    if row.is_none() && !st.issuer.first_binds_open() {
        let last = st.issuer.last_wait_log.load(Ordering::Relaxed);
        if now >= last + 60 && st.issuer.last_wait_log.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            eprintln!(
                "ct-cp: agent-key: a first key for tunnel {tunnel_id} waits -- no edge has reported to this control plane since it started \
                 (an edge's report is how a database restored from an older copy is noticed; {WAIT_FOR_EDGE_ENV}=0 turns the wait off)"
            );
        }
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("retry-after", "30")],
            "first agent keys wait until an edge has reported to this control plane (so a restored older database is noticed first); try again shortly\n",
        )
            .into_response();
    }
    // 6. First key wins; the same key renews; another key needs the owner's code or its
    //    predecessor's signature -- decided again, atomically, with the write.
    let decision = match st.tunnels.agent_key_bind(&tunnel_id, &pubkey, now, &consents, code) {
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
            let how = if *by_owner_reset { "owner-reset-code" } else { "old-key" };
            let old = replaced.as_ref().map_or_else(|| "none".to_string(), fingerprint);
            record(&st, "agent_key_rotated", &tunnel_id, &format!("key={} replaced={old} by={how}", fingerprint(&pubkey)));
            "rotated"
        }
        AgentKeyBind::Refused => {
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
    audit: Option<Arc<SqliteAuditLog>>,
    admin_token: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct FloorEntry {
    /// `sha256(routing token)`, hex: the edge needs to match tunnels, not to be handed their tokens.
    token_hash: String,
    floor: u64,
    seq: u64,
    /// The id of the change of the tunnel's key state this note is of (hex, 16 bytes).
    change: String,
    sig: String,
}

#[derive(Serialize, Deserialize)]
struct DbNote {
    id: String,
    counter: u64,
    sig: String,
}

#[derive(Deserialize, Default)]
struct EdgeStateReq {
    #[serde(default)]
    db: Option<DbNote>,
    #[serde(default)]
    floors: Vec<FloorEntry>,
}

#[derive(Serialize)]
struct EdgeStateResp {
    issuers: Vec<String>,
    /// The public key the notes below are signed with (kept in the database, not derived from the issuer key).
    note_key: String,
    db: DbNote,
    floors: Vec<FloorEntry>,
}

/// `POST /internal/agent-key/state` + `x-ct-admin-token`: what an edge needs to verify bindings
/// -- the issuer keys -- and to refuse the ones an owner's reset replaced -- the signed floors.
/// The edge says what it holds (the signed notes it was given); one that holds a note this
/// database never issued shows it was restored from an older copy (see `agent_key_reconcile_edge`).
/// Everything not signed by us for this database, or with a floor beyond the clock skew, is
/// ignored and counted.
pub fn internal_agent_key_router(
    issuer: Arc<AgentKeyIssuer>,
    tunnels: Arc<SqliteTunnelStore>,
    audit: Option<Arc<SqliteAuditLog>>,
    admin_token: [u8; 32],
) -> Router {
    Router::new()
        .route("/internal/agent-key/state", post(edge_state))
        .with_state(EdgeState { issuer, tunnels, audit, admin_token })
}

async fn edge_state(State(st): State<EdgeState>, headers: HeaderMap, body: Option<Json<EdgeStateReq>>) -> Result<Json<EdgeStateResp>, StatusCode> {
    if !crate::service::admin_token_ok(&headers, &st.admin_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    st.issuer.reported.store(true, Ordering::Relaxed);
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let internal = |e: rusqlite::Error| {
        eprintln!("ct-cp: agent-key state: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let db_id = st.tunnels.agent_key_db_id().map_err(internal)?;
    let issuers = st.issuer.accepted_public_keys();
    let note_key = SigningKey::from_bytes(&st.tunnels.agent_key_note_seed().map_err(internal)?);
    let note_pub = [note_key.verifying_key().to_bytes()];
    let now = now_secs();
    let mut rejected = 0u64;
    let edge_counter = req.db.as_ref().and_then(|d| {
        // The signature covers OUR database id: a note of another installation (whatever id it
        // says) does not verify.
        let ok = hex_array::<64>(&d.sig).is_some_and(|sig| verify_note(&note_pub, &db_note_bytes(&db_id, d.counter), &sig));
        if !ok {
            rejected += 1;
        }
        ok.then_some(d.counter)
    });
    let mut edge_floors: Vec<([u8; 32], u64, u64, [u8; 16])> = Vec::new();
    for f in &req.floors {
        let ok = match (hex_decode_32(&f.token_hash), hex_array::<16>(&f.change), hex_array::<64>(&f.sig)) {
            (Some(h), Some(change), Some(sig)) if f.floor <= now.saturating_add(CLOCK_SKEW_SECS) => {
                verify_note(&note_pub, &floor_note_bytes(&db_id, &h, f.floor, f.seq, &change), &sig)
                    .then(|| edge_floors.push((h, f.floor, f.seq, change)))
                    .is_some()
            }
            _ => false,
        };
        if !ok {
            rejected += 1;
        }
    }
    if rejected > 0 {
        st.issuer.rejected.fetch_add(rejected, Ordering::Relaxed);
        eprintln!("ct-cp: WARNING -- agent-key: ignored {rejected} report(s) from an edge that were not signed by this database or not credible");
    }
    match st.tunnels.agent_key_reconcile_edge(edge_counter, &edge_floors, now) {
        Ok(Some(r)) => {
            let detail = format!(
                "database behind an edge: {} tunnel(s) changed after the restored copy, {} without a key row put under the owner's reset code",
                r.changed_after_copy, r.unbound_in_copy
            );
            eprintln!("ct-cp: WARNING -- agent-key: {detail}");
            if let Some(audit) = &st.audit {
                if let Err(e) = audit.record("edge", "agent_key_restore_detected", None, Some(&detail)) {
                    eprintln!("ct-cp: WARNING -- audit write for agent_key_restore_detected failed: {e}");
                }
            }
        }
        Ok(None) => {}
        Err(e) => return Err(internal(e)),
    }
    let floors = st.tunnels.agent_key_floors(now).map_err(internal)?;
    let counter = st.tunnels.agent_key_generation().map_err(internal)?;
    Ok(Json(EdgeStateResp {
        issuers: issuers.iter().map(|k| hex_encode(k)).collect(),
        note_key: hex_encode(&note_pub[0]),
        db: DbNote {
            id: hex_encode(&db_id),
            counter,
            sig: hex_encode(&sign_note(&note_key, &db_note_bytes(&db_id, counter))),
        },
        floors: floors
            .into_iter()
            .map(|(h, floor, seq, change)| FloorEntry {
                token_hash: hex_encode(&h),
                floor,
                seq,
                change: hex_encode(&change),
                sig: hex_encode(&sign_note(&note_key, &floor_note_bytes(&db_id, &h, floor, seq, &change))),
            })
            .collect(),
    }))
}

/// `ct-control-plane agent-key-lower-floor <tunnel-id> <unix-seconds>`: a host command (it needs the
/// database file; deliberately no endpoint). For a tunnel whose floor a clock jump pushed into the
/// future, so that no binding could be issued: sets the floor and signs it under a new change
/// number, which the edges take over the higher floor they hold. Audited. It refuses a value below
/// the current floor unless that one is in the future (`--force` says the operator means it).
pub fn lower_floor_on_host(db_path: &str, tunnel_id: &str, floor: u64, force: bool) -> Result<String, String> {
    let tunnels = SqliteTunnelStore::open(db_path).map_err(|e| format!("cannot open {db_path}: {e}"))?;
    let audit = SqliteAuditLog::open(db_path).map_err(|e| format!("cannot open the audit log: {e}"))?;
    let Some(old) = tunnels.agent_key_set_floor(tunnel_id, floor, now_secs(), force)? else {
        return Err(format!("tunnel {tunnel_id:?} has no agent-key row (nothing to set)"));
    };
    let detail = format!("floor {old} -> {floor} by the host operator{}", if force { " (--force)" } else { "" });
    audit.record("operator", "agent_key_floor_set", Some(tunnel_id), Some(&detail)).map_err(|e| format!("audit write failed: {e}"))?;
    Ok(format!("ct-cp: NOTICE agent-key floor of tunnel {tunnel_id}: {detail}; the edges take it over at their next poll"))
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
        .route("/portal/tunnels/:id/agent-key/cancel", post(portal_cancel))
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

/// A fresh reset code: 20 characters of a 32-symbol alphabet without look-alikes (100 bits), in
/// groups of four.
fn new_reset_code() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    raw.chunks(4)
        .map(|g| g.iter().map(|b| ALPHABET[(*b & 31) as usize] as char).collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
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
    let body = key_page_body(&id, row.as_ref(), None);
    Html(crate::portal_api::page("agent key", &body, claims.email.as_deref())).into_response()
}

fn key_page_body(id: &str, row: Option<&AgentKeyRow>, shown_code: Option<&str>) -> String {
    let now = now_secs();
    let id_e = crate::portal::escape(id);
    let code_box = match shown_code {
        Some(code) => format!(
            r#"<div class="warn"><p><b>Reset code (shown once):</b></p><p><code style="font-size:1.4em">{}</code></p>
<p>It works for 24 hours, once, for this tunnel only, and is not stored: copy it now. Put it in a file on the agent's machine and run <code>ct-agent agent-key init --force</code>, then <code>ct-agent agent-key enrol --reset-code-file &lt;file&gt;</code> (for a container: <code>CT_AGENT_KEY_RESET_CODE_FILE</code>). Anyone who has it and the tunnel's token can bind a key, so keep it to yourself.</p></div>"#,
            crate::portal::escape(code)
        ),
        None => String::new(),
    };
    let reset_form = format!(
        r#"<form method="post" action="/portal/tunnels/{id_e}/agent-key/reset">
 <button type="submit" class="btn">Reset the agent key and get a code</button>
</form>"#
    );
    let main = match row {
        None => format!(
            r#"<p>No agent key is bound to this tunnel yet. An agent that has a control-plane address and a state directory binds its own key the first time it connects; until then anyone who knows the tunnel's token can register for it. A reset closes that gap too: nothing binds without your code afterwards.</p>
{reset_form}"#
        ),
        Some(r) => {
            let bound = match r.pubkey {
                Some(k) if !r.needs_code => format!(
                    r#"<div class="row"><span class="k">Bound key:</span> <code>{}</code></div>
<div class="row"><span class="k">Bound since:</span> {}</div>
<div class="row"><span class="k">Last binding issued:</span> {}</div>"#,
                    crate::portal::escape(&fingerprint(&k)),
                    crate::portal::escape(&date(r.first_bound_at)),
                    crate::portal::escape(&date(r.last_issued_at)),
                ),
                _ => String::new(),
            };
            let state = if r.needs_code && r.code_expires > now {
                format!(
                    r#"<div class="warn">A reset code is outstanding until {}. The previously bound key is burned for this tunnel: it can neither renew nor register, and bindings issued before the reset are refused. No new key is bound without the code.</div>
<form method="post" action="/portal/tunnels/{id_e}/agent-key/cancel"><button type="submit" class="btn sec">Withdraw the code</button></form>"#,
                    crate::portal::escape(&date(r.code_expires))
                )
            } else if r.needs_code {
                String::from(
                    r#"<div class="warn">No reset code is outstanding. The previously bound key stays burned, and no new key can be bound until you issue a code.</div>"#,
                )
            } else {
                String::new()
            };
            format!(
                r#"{bound}
{state}
<p class="help">Only an agent that holds the bound key can register for the tunnel once the edge enforces keys. If the agent's machine is gone or its key may have leaked, reset it: the key is burned at once, bindings issued so far stop being accepted within a minute, and you get a one-time code that binds the next key. An agent that still has its old key must make a new one (<code>agent-key init --force</code>) and enrol with the code.</p>
{reset_form}"#
            )
        }
    };
    format!(
        r#"<h1>Agent key</h1>
{code_box}
{main}
<p><a class="btn sec" href="/portal/tunnels">Back to tunnels</a></p>"#
    )
}

async fn portal_reset(State(st): State<PortalState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let now = now_secs();
    let code = new_reset_code();
    match st.tunnels.agent_key_reset(&claims.subject, &id, now, reset_code_hash(&id, &code), AGENT_KEY_RESET_CODE_TTL_SECS) {
        Ok(Some(before)) => {
            let detail = match &before {
                Some(b) => format!(
                    "key={} bound_since={} burned; code valid until {}",
                    b.pubkey.as_ref().map_or_else(|| "none".to_string(), fingerprint),
                    date(b.first_bound_at),
                    date(now + AGENT_KEY_RESET_CODE_TTL_SECS)
                ),
                None => format!("no key was bound; code valid until {}", date(now + AGENT_KEY_RESET_CODE_TTL_SECS)),
            };
            let actor = claims.email.as_deref().unwrap_or(&claims.subject);
            match &st.audit {
                Some(audit) => {
                    if let Err(e) = audit.record(actor, "agent_key_reset", Some(&id), Some(&detail)) {
                        eprintln!("ct-cp: WARNING -- audit write for agent_key_reset (tunnel {id}) failed: {e}; the reset was applied");
                    }
                }
                None => eprintln!("ct-cp: agent_key_reset for tunnel {id}: {detail} (no audit log configured)"),
            }
            let row = st.tunnels.agent_key_row(&id).ok().flatten();
            let body = key_page_body(&id, row.as_ref(), Some(&code));
            let mut resp = Html(crate::portal_api::page("agent key", &body, claims.email.as_deref())).into_response();
            // The page carries a secret that is shown once: nothing may keep a copy of it.
            resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
            resp
        }
        // Unknown tunnel or someone else's: the same answer.
        Ok(None) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(e) => {
            eprintln!("ct-cp: agent-key reset: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn portal_cancel(State(st): State<PortalState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    match st.tunnels.agent_key_cancel_code(&claims.subject, &id) {
        Ok(true) => {
            let actor = claims.email.as_deref().unwrap_or(&claims.subject);
            if let Some(audit) = &st.audit {
                if let Err(e) = audit.record(actor, "agent_key_reset_cancelled", Some(&id), Some("code withdrawn; the reset-away key stays burned")) {
                    eprintln!("ct-cp: WARNING -- audit write for agent_key_reset_cancelled (tunnel {id}) failed: {e}");
                }
            }
            Redirect::to(&format!("/portal/tunnels/{id}/agent-key")).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Err(e) => {
            eprintln!("ct-cp: agent-key cancel: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use ct_common::agent_binding::{enrol_signing_bytes, sign_enrol_with_code, verify_binding, EnrolPurpose};
    use ed25519_dalek::Signer;
    use tower::ServiceExt;

    const SESSION: &[u8] = b"agent-key-test-session";
    const ADMIN: [u8; 32] = [9; 32];

    struct Rig {
        app: Router,
        tunnels: Arc<SqliteTunnelStore>,
        issuer: Arc<AgentKeyIssuer>,
        audit: Arc<SqliteAuditLog>,
        /// Fixed: the limiters' windows never roll over inside a test.
        clock: ct_common::ratelimit::Clock,
    }

    /// A minute boundary (divisible by 60), long after the epoch.
    const TEST_CLOCK_START: u64 = 1_000_020_000;

    fn rig() -> Rig {
        rig_on(Arc::new(SqliteTunnelStore::open_in_memory().unwrap()), 5, false)
    }

    /// A control plane on `tunnels` with issuer seed `seed`, whose first binds wait (`wait`) for an
    /// edge to report.
    fn rig_on(tunnels: Arc<SqliteTunnelStore>, seed: u8, wait: bool) -> Rig {
        let audit = Arc::new(SqliteAuditLog::open_in_memory().unwrap());
        let issuer = Arc::new(AgentKeyIssuer::from_seed([seed; 32], Some([6; 32])).with_wait_for_edge(wait));
        let clock = ct_common::ratelimit::Clock::fixed(TEST_CLOCK_START);
        let app = agent_key_router_with_clock(issuer.clone(), tunnels.clone(), Some(audit.clone()), clock.clone())
            .merge(agent_key_portal_router(SESSION, tunnels.clone(), Some(audit.clone())))
            .merge(internal_agent_key_router(issuer.clone(), tunnels.clone(), Some(audit.clone()), ADMIN));
        Rig { app, tunnels, issuer, audit, clock }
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

    /// A bind request with the owner's reset code, as `ct-agent agent-key enrol --reset-code-file` sends it.
    async fn bind_with_code(app: &Router, token: &[u8; 32], new: &SigningKey, code: &str) -> (StatusCode, String) {
        let c = challenge_of(app).await;
        let pubkey = new.verifying_key().to_bytes();
        let sig = sign_enrol_with_code(new, &c, &token_hash(token), &pubkey, code);
        let body = serde_json::json!({
            "challenge": hex_encode(&c), "pubkey": hex_encode(&pubkey), "signature": hex_encode(&sig), "reset_code": code,
        });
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

    fn portal_post(id: &str, who: &str, action: &str) -> Request<Body> {
        Request::post(format!("/portal/tunnels/{id}/agent-key/{action}"))
            .header("cookie", format!("ct_portal_session={}", crate::portal::sign_session_with_email_for_test(SESSION, who, &format!("{who}@example.org"))))
            .body(Body::empty())
            .unwrap()
    }

    /// The owner resets in the portal; the code is what the page shows (once).
    async fn owner_resets(r: &Rig, id: &str, who: &str) -> String {
        let (s, html) = call(&r.app, portal_post(id, who, "reset")).await;
        assert_eq!(s, StatusCode::OK, "{html}");
        let tail = html.split("font-size:1.4em\">").nth(1).expect("the page shows the code");
        tail.split("</code>").next().unwrap().to_string()
    }

    /// What an edge posts: `report` is `{"db": .., "floors": [..]}` (`{}` for an edge that holds
    /// nothing). The answer is what the control plane hands out.
    async fn edge_posts(r: &Rig, report: serde_json::Value) -> serde_json::Value {
        let (s, body) = call(
            &r.app,
            Request::post("/internal/agent-key/state")
                .header("x-ct-admin-token", hex_encode(&ADMIN))
                .header("content-type", "application/json")
                .body(Body::from(report.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// An honest edge: asks, and keeps exactly what it is given (that is what it reports next time).
    async fn edge_polls(r: &Rig) -> serde_json::Value {
        let a = edge_posts(r, serde_json::json!({})).await;
        serde_json::json!({"db": a["db"], "floors": a["floors"]})
    }

    /// A floor note as this control plane would sign it (for a test that plays a hostile or stale edge).
    fn floor_note(r: &Rig, db_id: &[u8; 16], token: &[u8; 32], floor: u64, seq: u64, change: &[u8; 16]) -> serde_json::Value {
        let th = token_hash(token);
        serde_json::json!({
            "token_hash": hex_encode(&th), "floor": floor, "seq": seq, "change": hex_encode(change),
            "sig": hex_encode(&sign_note(&note_signer(r), &floor_note_bytes(db_id, &th, floor, seq, change))),
        })
    }

    /// The key a control plane signs its notes with (kept in its database).
    fn note_signer(r: &Rig) -> SigningKey {
        SigningKey::from_bytes(&r.tunnels.agent_key_note_seed().unwrap())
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
        assert_eq!(r.tunnels.agent_key_floors(now_secs()).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_reset_burns_the_bound_key_at_once_and_the_code_binds_the_next_one() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        // Not the owner / not logged in: nothing happens.
        assert_eq!(call(&r.app, portal_post(&id, "mallory", "reset")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&r.app, Request::post(format!("/portal/tunnels/{id}/agent-key/reset")).body(Body::empty()).unwrap()).await.0, StatusCode::SEE_OTHER);
        assert_eq!(bind_req(&r.app, &token, &key(2), None).await.0, StatusCode::FORBIDDEN, "no reset yet: no way in");
        let code = owner_resets(&r, &id, "alice").await;
        let audit = r.audit.recent(10).unwrap();
        let entry = audit.iter().find(|e| e.action == "agent_key_reset").expect("audit entry");
        assert_eq!(entry.actor_email, "alice@example.org");
        let detail = entry.detail.as_deref().unwrap();
        assert!(detail.contains(&fingerprint(&key(1).verifying_key().to_bytes())), "names the key that was burned");
        assert!(!detail.contains(&code), "the code is not in the audit log");
        // The old key: no renewal, no rotation by its own consent, not even with the code.
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN, "renewal");
        assert_eq!(bind_req(&r.app, &token, &key(2), Some(&key(1))).await.0, StatusCode::FORBIDDEN, "rotation signed by the old key");
        assert_eq!(bind_with_code(&r.app, &token, &key(1), &code).await.0, StatusCode::FORBIDDEN, "the burned key with the owner's code");
        // The store itself refuses a burned key (the handler's own check is not the only one): with
        // the owner's valid code, and with the old key's own consent.
        let burned = key(1).verifying_key().to_bytes();
        assert!(r.tunnels.agent_key_is_burned(&id, &burned).unwrap());
        assert!(r.tunnels.agent_key_code_valid(&id, &code, now_secs()).unwrap());
        assert_eq!(r.tunnels.agent_key_bind(&id, &burned, now_secs(), &|_| true, Some(&code)).unwrap(), AgentKeyBind::Refused);
        assert_eq!(r.tunnels.agent_key_bind(&id, &burned, now_secs(), &|_| true, None).unwrap(), AgentKeyBind::Refused);
        // The owner's code binds a new key; a binding is issued above the floor.
        let floor = r.tunnels.agent_key_row(&id).unwrap().unwrap().floor;
        assert!(floor >= now_secs() - 5);
        let (s, body) = bind_with_code(&r.app, &token, &key(2), &code).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("rotated"));
        assert!(binding_of(&body).binding.issued_at > floor, "the edge refuses issued_at <= floor, so a binding is minted above it");
        // Single use, and the burned key stays burned for good.
        assert_eq!(bind_with_code(&r.app, &token, &key(3), &code).await.0, StatusCode::FORBIDDEN, "the code is spent");
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(bind_req(&r.app, &token, &key(2), Some(&key(1))).await.0, StatusCode::OK, "the new key renews");
        // What the edges are told: floors by hash, never the token.
        let v = edge_posts(&r, serde_json::json!({})).await;
        assert_eq!(v["floors"][0]["token_hash"], hex_encode(&token_hash(&token)));
        assert!(v["floors"][0].get("token").is_none() && !v.to_string().contains(&hex_encode(&token)), "the token is not sent to the edge");
        assert_eq!(v["issuers"].as_array().unwrap().len(), 2, "current and previous issuer");
        assert!(v["db"]["counter"].as_u64().unwrap() >= 3);
        // What it hands out is signed by the issuer, for this database and this tunnel.
        let notekey = [note_signer(&r).verifying_key().to_bytes()];
        let db_id = r.tunnels.agent_key_db_id().unwrap();
        let note = &v["floors"][0];
        let sig = hex_array::<64>(note["sig"].as_str().unwrap()).unwrap();
        let change = hex_array::<16>(note["change"].as_str().unwrap()).unwrap();
        assert!(verify_note(&notekey, &floor_note_bytes(&db_id, &token_hash(&token), note["floor"].as_u64().unwrap(), note["seq"].as_u64().unwrap(), &change), &sig));
        let dsig = hex_array::<64>(v["db"]["sig"].as_str().unwrap()).unwrap();
        assert!(verify_note(&notekey, &db_note_bytes(&db_id, v["db"]["counter"].as_u64().unwrap()), &dsig));
    }

    #[tokio::test]
    async fn a_thief_with_the_token_and_the_old_key_gets_nothing_after_the_reset_and_cannot_race_for_the_code() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        let stolen = key(1);
        bind_req(&r.app, &token, &stolen, None).await;
        let code = owner_resets(&r, &id, "alice").await;
        // Right after the reset the thief has token AND the old key: renewal, rotation to its own
        // new key signed by the old one, the same with a guessed code -- all the same 403.
        assert_eq!(bind_req(&r.app, &token, &stolen, None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(bind_req(&r.app, &token, &key(9), Some(&stolen)).await.0, StatusCode::FORBIDDEN);
        let unknown = bind_with_code(&r.app, &[0xee; 32], &key(9), "AAAA-AAAA-AAAA-AAAA-AAAA").await;
        let wrong = bind_with_code(&r.app, &token, &key(9), "AAAA-AAAA-AAAA-AAAA-AAAA").await;
        assert_eq!(wrong, unknown, "a wrong code looks like an unknown token");
        assert_eq!(wrong.0, StatusCode::FORBIDDEN);
        // Racing: the wrong codes are limited per tunnel...
        let mut statuses = Vec::new();
        for i in 0..(WRONG_CODE_PER_MIN + 5) {
            statuses.push(bind_with_code(&r.app, &token, &key(20 + i as u8), &format!("AAAA-AAAA-AAAA-AAAA-{i:04}")).await.0);
        }
        assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");
        // ...and the owner, whose code is right, still gets in.
        let (s, body) = bind_with_code(&r.app, &token, &key(2), &code).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_eq!(bind_req(&r.app, &token, &stolen, None).await.0, StatusCode::FORBIDDEN, "and the thief is out");
    }

    #[tokio::test]
    async fn the_code_is_covered_by_the_signature_and_never_works_after_cancel_or_expiry() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        let code = owner_resets(&r, &id, "alice").await;
        // A code next to an ordinary Bind signature (a relayed code, a swapped field): refused.
        let c = challenge_of(&r.app).await;
        let pubkey = key(2).verifying_key().to_bytes();
        let th = token_hash(&token);
        let plain = key(2).sign(&enrol_signing_bytes(&c, &th, EnrolPurpose::Bind, &pubkey)).to_bytes();
        let with_plain_sig = serde_json::json!({"challenge": hex_encode(&c), "pubkey": hex_encode(&pubkey), "signature": hex_encode(&plain), "reset_code": code});
        let (s, _) = call(&r.app, Request::post("/agent-key/bind").header("content-type", "application/json").header("x-ct-routing-token", hex_encode(&token)).body(Body::from(with_plain_sig.to_string())).unwrap()).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // The owner withdraws the code: it is dead, and so is the key that was reset away.
        assert_eq!(call(&r.app, portal_post(&id, "mallory", "cancel")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&r.app, portal_post(&id, "alice", "cancel")).await.0, StatusCode::SEE_OTHER);
        assert_eq!(bind_with_code(&r.app, &token, &key(2), &code).await.0, StatusCode::FORBIDDEN, "cancelled");
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN, "the old key is not revived");
        // A new code works again; a code that has expired does not, and does not revive anything either.
        let code2 = owner_resets(&r, &id, "alice").await;
        assert_ne!(code, code2);
        assert_eq!(bind_with_code(&r.app, &token, &key(2), &code).await.0, StatusCode::FORBIDDEN, "the first code stays dead");
        let h = reset_code_hash(&id, &code2);
        r.tunnels.agent_key_reset("alice", &id, now_secs() - AGENT_KEY_RESET_CODE_TTL_SECS - 60, h, AGENT_KEY_RESET_CODE_TTL_SECS).unwrap().expect("reset");
        assert_eq!(bind_with_code(&r.app, &token, &key(2), &code2).await.0, StatusCode::FORBIDDEN, "expired after 24 hours");
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN, "expiry does not revive the old key");
    }

    #[tokio::test]
    async fn a_transfer_burns_the_previous_owners_key_and_raises_the_floor() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        r.tunnels.transfer_tunnel(&id, "alice", "bob", || Ok(true)).unwrap();
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::FORBIDDEN, "the previous owner's key is out");
        assert_eq!(bind_req(&r.app, &token, &key(2), Some(&key(1))).await.0, StatusCode::FORBIDDEN);
        assert!(r.tunnels.agent_key_row(&id).unwrap().unwrap().floor >= now_secs() - 5);
        let code = owner_resets(&r, &id, "bob").await;
        assert_eq!(bind_with_code(&r.app, &token, &key(2), &code).await.0, StatusCode::OK, "the new owner binds with their own code");
        // A never-bound tunnel that is transferred is not left to the first comer either.
        let (id2, token2) = new_tunnel(&r, "alice");
        r.tunnels.transfer_tunnel(&id2, "alice", "bob", || Ok(true)).unwrap();
        assert_eq!(bind_req(&r.app, &token2, &key(5), None).await.0, StatusCode::FORBIDDEN);
    }

    fn temp_db(tag: &str) -> String {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("agentkey-{}-{}-{tag}.db", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    /// The control plane as the live one was at some earlier moment: a restored backup.
    fn restored_from(live: &Rig, tag: &str, wait: bool) -> Rig {
        let path = temp_db(tag);
        live.tunnels.snapshot_for_test(&path);
        rig_on(Arc::new(SqliteTunnelStore::open(&path).unwrap()), 5, wait)
    }

    #[tokio::test]
    async fn a_database_restored_from_an_older_copy_does_not_hand_tunnels_to_the_first_comer() {
        let live = rig();
        let (id_bound, token_bound) = new_tunnel(&live, "alice");
        let (id_open, token_open) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_bound, &key(1), None).await;
        // The backup is taken here ...
        let restored = restored_from(&live, "restore", false);
        // ... and afterwards: the owner resets the bound tunnel, and the other one is first-bound.
        let code = owner_resets(&live, &id_bound, "alice").await;
        bind_with_code(&live.app, &token_bound, &key(2), &code).await;
        let (_id_late, token_late) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_late, &key(3), None).await;
        // The edge has been told about all of that; the live database then dies.
        let edge = edge_polls(&live).await;
        // The restored one knows none of it: the old key even renews there -- until an edge reports.
        assert_eq!(bind_req(&restored.app, &token_bound, &key(1), None).await.0, StatusCode::OK);
        edge_posts(&restored, edge.clone()).await;
        // The tunnel that changed after the copy: its key is burned, the owner's code is needed.
        assert_eq!(bind_req(&restored.app, &token_bound, &key(1), None).await.0, StatusCode::FORBIDDEN);
        assert!(restored.tunnels.agent_key_row(&id_bound).unwrap().unwrap().floor > 0);
        // A tunnel without a key row may have been bound after the copy: not for the first comer.
        assert_eq!(bind_req(&restored.app, &token_open, &key(6), None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(bind_req(&restored.app, &token_late, &key(7), None).await.0, StatusCode::FORBIDDEN, "nor the one bound after the copy");
        let code = owner_resets(&restored, &id_open, "alice").await;
        assert_eq!(bind_with_code(&restored.app, &token_open, &key(6), &code).await.0, StatusCode::OK);
        // It is said once, audited, and a tunnel created afterwards is first-key-wins again.
        assert!(restored.audit.recent(20).unwrap().iter().any(|e| e.action == "agent_key_restore_detected"));
        let (_id3, token3) = new_tunnel(&restored, "alice");
        assert_eq!(bind_req(&restored.app, &token3, &key(8), None).await.0, StatusCode::OK);
        // The same report again changes nothing (the change number is past it), and the new
        // answer's notes are newer than the edge's.
        let before = restored.tunnels.agent_key_row(&id_bound).unwrap();
        edge_posts(&restored, edge).await;
        assert_eq!(restored.tunnels.agent_key_row(&id_bound).unwrap(), before);
    }

    #[tokio::test]
    async fn a_restore_is_noticed_when_the_edge_polls_late_and_by_the_floor_notes_alone() {
        let live = rig();
        let (id_a, token_a) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_a, &key(1), None).await;
        // Two backups of the same moment: one restored with the wait, one without.
        let restored = restored_from(&live, "late", true);
        let past_wait = restored_from(&live, "late2", false);
        // The live one goes on: the owner resets and rebinds. Its edge learns that.
        let code = owner_resets(&live, &id_a, "alice").await;
        bind_with_code(&live.app, &token_a, &key(2), &code).await;
        let edge = edge_polls(&live).await;
        // First binds wait for an edge to report; a renewal never does.
        let (_id_b, token_b) = new_tunnel(&restored, "alice");
        assert_eq!(bind_req(&restored.app, &token_b, &key(4), None).await.0, StatusCode::SERVICE_UNAVAILABLE, "no first bind before an edge has reported");
        assert_eq!(bind_req(&restored.app, &token_a, &key(1), None).await.0, StatusCode::OK, "a renewal does not wait");
        // The edge polls it late: the reset after the copy is found, and the gate opens.
        edge_posts(&restored, edge.clone()).await;
        assert_eq!(bind_req(&restored.app, &token_a, &key(1), None).await.0, StatusCode::FORBIDDEN, "the reset after the copy is found");
        assert_eq!(bind_req(&restored.app, &token_b, &key(4), None).await.0, StatusCode::FORBIDDEN, "a first key is not for the first comer after a restore");
        // Where nothing waited, binds in the meantime push the counter past what the edge holds:
        // the counter alone proves nothing then, the floor notes still do.
        for n in 0..6 {
            let (_i, t) = new_tunnel(&past_wait, "alice");
            bind_req(&past_wait.app, &t, &key(20 + n), None).await;
        }
        let edge_counter = edge["db"]["counter"].as_u64().unwrap();
        assert!(past_wait.tunnels.agent_key_generation().unwrap() > edge_counter, "the counters crossed");
        edge_posts(&past_wait, edge).await;
        assert_eq!(bind_req(&past_wait.app, &token_a, &key(1), None).await.0, StatusCode::FORBIDDEN, "found though the counters crossed");
    }

    #[tokio::test]
    async fn a_first_bind_after_the_copy_is_found_by_the_counter_alone() {
        let live = rig();
        let (id_a, token_a) = new_tunnel(&live, "alice");
        let (_id_b, token_b) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_a, &key(1), None).await;
        let restored = restored_from(&live, "counter", false);
        // After the copy: the other tunnel is first-bound. No floor anywhere changes.
        bind_req(&live.app, &token_b, &key(2), None).await;
        // (The edge's floor notes would show it too -- see the overtaken test; this is the counter alone.)
        let edge = serde_json::json!({"db": edge_polls(&live).await["db"], "floors": []});
        edge_posts(&restored, edge).await;
        assert_eq!(bind_req(&restored.app, &token_b, &key(3), None).await.0, StatusCode::FORBIDDEN, "not for the first comer");
        assert!(!restored.tunnels.agent_key_row(&id_a).unwrap().unwrap().needs_code, "a tunnel the copy knows keeps its key");
        assert_eq!(bind_req(&restored.app, &token_a, &key(1), None).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_report_that_is_not_ours_proves_nothing_and_is_counted() {
        let r = rig();
        let (id_bound, token_bound) = new_tunnel(&r, "alice");
        let (_id_open, token_open) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token_bound, &key(1), None).await;
        let db_id = r.tunnels.agent_key_db_id().unwrap();
        let before = r.tunnels.agent_key_row(&id_bound).unwrap();
        let counter = r.tunnels.agent_key_generation().unwrap();
        let far = now_secs() + 3 * 365 * 24 * 3600;
        let junk = hex_encode(&[0xa5u8; 64]);
        let th = hex_encode(&token_hash(&token_bound));
        // 1. Made-up values: a floor three years ahead and a counter of a million, unsigned.
        edge_posts(&r, serde_json::json!({
            "db": {"id": hex_encode(&db_id), "counter": 1_000_000, "sig": junk},
            "floors": [{"token_hash": th, "floor": far, "seq": 1_000_000, "change": hex_encode(&[0xeeu8; 16]), "sig": junk}],
        })).await;
        // 2. Signed by us for this database, but the floor is beyond the clock skew: never accepted.
        edge_posts(&r, serde_json::json!({"floors": [floor_note(&r, &db_id, &token_bound, far, counter + 5, &[0xee; 16])]})).await;
        // 3. Signed by another installation: another issuer key (a staging control plane) ...
        let staging = rig_on(Arc::new(SqliteTunnelStore::open_in_memory().unwrap()), 77, false);
        let (_sid, stoken) = new_tunnel(&staging, "alice");
        bind_req(&staging.app, &stoken, &key(1), None).await;
        let sdb = staging.tunnels.agent_key_db_id().unwrap();
        let theirs = serde_json::json!({
            "db": {"id": hex_encode(&sdb), "counter": 9_999, "sig": hex_encode(&sign_note(&note_signer(&staging), &db_note_bytes(&sdb, 9_999)))},
            "floors": [floor_note(&staging, &sdb, &token_bound, now_secs(), 9_999, &[0xee; 16])],
        });
        edge_posts(&r, theirs).await;
        // 4. ... and the same issuer key on another database (another id).
        let twin = rig_on(Arc::new(SqliteTunnelStore::open_in_memory().unwrap()), 5, false);
        let (_tid, ttoken) = new_tunnel(&twin, "alice");
        bind_req(&twin.app, &ttoken, &key(1), None).await;
        let tdb = twin.tunnels.agent_key_db_id().unwrap();
        edge_posts(&r, serde_json::json!({
            "db": {"id": hex_encode(&tdb), "counter": 9_999, "sig": hex_encode(&sign_note(&note_signer(&twin), &db_note_bytes(&tdb, 9_999)))},
            "floors": [floor_note(&twin, &tdb, &token_bound, now_secs(), 9_999, &[0xee; 16])],
        })).await;
        // Nothing moved: the bound tunnel keeps its key and floor, the other is first-key-wins.
        assert_eq!(r.tunnels.agent_key_row(&id_bound).unwrap(), before);
        assert_eq!(r.tunnels.agent_key_generation().unwrap(), counter);
        assert_eq!(bind_req(&r.app, &token_bound, &key(1), None).await.0, StatusCode::OK);
        assert_eq!(bind_req(&r.app, &token_open, &key(9), None).await.0, StatusCode::OK, "no tunnel was put under a code by those reports");
        assert!(r.issuer.rejected_reports() >= 6, "they are counted: {}", r.issuer.rejected_reports());
        assert!(!r.audit.recent(20).unwrap().iter().any(|e| e.action == "agent_key_restore_detected"));
    }

    #[tokio::test]
    async fn a_floor_pushed_into_the_future_is_not_handed_out_and_the_operator_replaces_it() {
        let r = rig();
        let (id, token) = new_tunnel(&r, "alice");
        bind_req(&r.app, &token, &key(1), None).await;
        let code_hash = reset_code_hash(&id, "X");
        let now = now_secs();
        // A reset in the second a jumped clock called "three years from now".
        r.tunnels.agent_key_reset("alice", &id, now + 3 * 365 * 24 * 3600, code_hash, 3600).unwrap();
        let old_notes = edge_posts(&r, serde_json::json!({})).await;
        assert!(old_notes["floors"].as_array().unwrap().is_empty(), "never signed: {old_notes}");
        // The operator sets it back (host command; refuses a floor beyond the skew).
        assert!(r.tunnels.agent_key_set_floor(&id, now + 3 * 365 * 24 * 3600, now, true).is_err());
        let before = r.tunnels.agent_key_row(&id).unwrap().unwrap();
        let (seq_before, change_before) = (before.floor_seq, before.change_id.unwrap());
        assert!(r.tunnels.agent_key_set_floor(&id, now, now, false).unwrap().is_some());
        let row = r.tunnels.agent_key_row(&id).unwrap().unwrap();
        assert_eq!((row.floor, row.floor_seq > seq_before), (now, true));
        let notes = edge_posts(&r, serde_json::json!({})).await;
        assert_eq!(notes["floors"][0]["floor"], now);
        assert!(notes["floors"][0]["seq"].as_u64().unwrap() > seq_before, "a newer number, so the edges take it over a higher floor");
        // An edge that still holds the high floor from before replays it: older number, ignored.
        let db_id = r.tunnels.agent_key_db_id().unwrap();
        let replay = floor_note(&r, &db_id, &token, now + 200, seq_before, &change_before);
        edge_posts(&r, serde_json::json!({"floors": [replay]})).await;
        assert_eq!(r.tunnels.agent_key_row(&id).unwrap().unwrap().floor, now, "the replay does not put the old floor back");
        // The host command does it all, audited.
        let path = temp_db("lower");
        r.tunnels.snapshot_for_test(&path);
        // Below a floor that is not in the future: refused (it would let through bindings a reset cut
        // off) -- unless the operator says --force; that is audited as such.
        let err = lower_floor_on_host(&path, &id, now - 3600, false).unwrap_err();
        assert!(err.contains("--force"), "{err}");
        let line = lower_floor_on_host(&path, &id, now - 3600, true).unwrap();
        assert!(line.contains(&id));
        assert!(lower_floor_on_host(&path, "no-such-tunnel", now, false).is_err());
        let audit = SqliteAuditLog::open(&path).unwrap();
        let entries = audit.recent(10).unwrap();
        assert!(entries.iter().any(|e| e.action == "agent_key_floor_set" && e.detail.as_deref().unwrap_or("").contains("--force")));
        // Raising is no risk; a floor that IS in the future may be lowered without --force.
        r.tunnels.agent_key_reset("alice", &id, now + 3 * 365 * 24 * 3600, code_hash, 3600).unwrap();
        assert!(r.tunnels.agent_key_set_floor(&id, now, now, false).unwrap().is_some());
    }

    #[tokio::test]
    async fn first_binds_wait_for_an_edge_and_never_the_renewals() {
        let r = rig_on(Arc::new(SqliteTunnelStore::open_in_memory().unwrap()), 5, true);
        let (id, token) = new_tunnel(&r, "alice");
        let (s, body) = bind_req(&r.app, &token, &key(1), None).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("until an edge has reported"), "the answer says what is waited for: {body}");
        // Time opens nothing (a late edge must still be able to show a restore).
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::SERVICE_UNAVAILABLE);
        // A key bound by an earlier run renews at once.
        r.tunnels.agent_key_bind(&id, &key(1).verifying_key().to_bytes(), now_secs(), &|_| false, None).unwrap();
        assert_eq!(bind_req(&r.app, &token, &key(1), None).await.0, StatusCode::OK);
        let (_id2, token2) = new_tunnel(&r, "alice");
        assert_eq!(bind_req(&r.app, &token2, &key(2), None).await.0, StatusCode::SERVICE_UNAVAILABLE);
        edge_posts(&r, serde_json::json!({})).await;
        assert_eq!(bind_req(&r.app, &token2, &key(2), None).await.0, StatusCode::OK, "an edge has reported");
        // The knob: off means off, and by default a start waits.
        let none = AgentKeyIssuer::from_env_with(|k| match k {
            ISSUER_KEY_ENV => Some("11".repeat(32)),
            WAIT_FOR_EDGE_ENV => Some("0".into()),
            _ => None,
        })
        .unwrap();
        assert!(none.first_binds_open());
        let default = AgentKeyIssuer::from_env_with(|k| (k == ISSUER_KEY_ENV).then(|| "11".repeat(32))).unwrap();
        assert!(!default.first_binds_open(), "by default a start waits");
    }

    #[tokio::test]
    async fn a_tunnel_bound_after_the_backup_is_found_though_the_counter_was_overtaken() {
        let live = rig();
        let (_ida, token_a) = new_tunnel(&live, "alice");
        let (id_b, token_b) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_a, &key(1), None).await;
        let restored = restored_from(&live, "overtaken", false);
        // After the backup: B is first-bound by its owner. The edge holds that note.
        bind_req(&live.app, &token_b, &key(2), None).await;
        let edge = edge_polls(&live).await;
        // The restored database makes more first binds than the live one ever did, and hands B to
        // whoever came first (the gate was off or long over).
        for n in 0..8 {
            let (_i, t) = new_tunnel(&restored, "alice");
            bind_req(&restored.app, &t, &key(30 + n), None).await;
        }
        assert_eq!(bind_req(&restored.app, &token_b, &key(9), None).await.0, StatusCode::OK, "the first comer");
        let own = restored.tunnels.agent_key_generation().unwrap();
        assert!(own > edge["db"]["counter"].as_u64().unwrap(), "the counter was overtaken");
        // The late report still shows a bind this database never made.
        edge_posts(&restored, edge).await;
        let row = restored.tunnels.agent_key_row(&id_b).unwrap().unwrap();
        assert!(row.needs_code, "B is under the owner's code");
        // Burned as of now, not as of the (older) floor the edge held: the first comer's binding was
        // issued after that floor and would otherwise stay valid at the edges for its whole life.
        assert!(row.floor + 5 >= now_secs(), "the floor is now ({}), not the edge's old one", row.floor);
        let at_edges = edge_posts(&restored, serde_json::json!({})).await;
        let h = hex_encode(&Sha256::digest(token_b));
        let note = at_edges["floors"].as_array().unwrap().iter().find(|f| f["token_hash"] == h.as_str()).expect("B's note");
        assert!(note["floor"].as_u64().unwrap() + 5 >= now_secs(), "and the edges are told so");
        assert_eq!(bind_req(&restored.app, &token_b, &key(9), None).await.0, StatusCode::FORBIDDEN, "the first comer's key is burned");
        assert!(restored.audit.recent(10).unwrap().iter().any(|e| e.action == "agent_key_restore_detected"));
        // The honest edge's next poll (the new notes are above what it held) changes nothing more.
        let again = edge_polls(&restored).await;
        let before = restored.tunnels.agent_key_row(&id_b).unwrap();
        edge_posts(&restored, again).await;
        assert_eq!(restored.tunnels.agent_key_row(&id_b).unwrap(), before);
    }

    #[tokio::test]
    async fn a_restore_under_a_new_issuer_key_is_still_found_because_the_notes_have_a_key_of_their_own() {
        let live = rig();
        let (id_a, token_a) = new_tunnel(&live, "alice");
        bind_req(&live.app, &token_a, &key(1), None).await;
        let path = temp_db("newissuer");
        live.tunnels.snapshot_for_test(&path);
        let code = owner_resets(&live, &id_a, "alice").await;
        bind_with_code(&live.app, &token_a, &key(2), &code).await;
        let edge = edge_polls(&live).await;
        // Restored -- and the operator has put another issuer key in place meanwhile.
        let restored = rig_on(Arc::new(SqliteTunnelStore::open(&path).unwrap()), 123, false);
        assert_ne!(restored.issuer.public_key(), live.issuer.public_key());
        assert_eq!(edge["db"]["sig"], edge_polls(&live).await["db"]["sig"]);
        assert_eq!(restored.tunnels.agent_key_note_seed().unwrap(), live.tunnels.agent_key_note_seed().unwrap(), "the key is in the database");
        edge_posts(&restored, edge).await;
        assert!(restored.tunnels.agent_key_row(&id_a).unwrap().unwrap().needs_code, "found, though the issuer key is not the one that signed anything");
        assert_eq!(bind_req(&restored.app, &token_a, &key(1), None).await.0, StatusCode::FORBIDDEN);
        // What it hands out is signed with the note key, whichever issuer key is in use.
        let v = edge_posts(&restored, serde_json::json!({})).await;
        assert_eq!(v["note_key"], hex_encode(&note_signer(&restored).verifying_key().to_bytes()));
        assert_ne!(v["note_key"].as_str().unwrap(), hex_encode(&restored.issuer.public_key()));
    }

    #[tokio::test]
    async fn whoever_knows_the_token_cannot_use_up_the_owners_renewals() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        let owner = key(1);
        bind_req(&r.app, &token, &owner, None).await;
        // A token holder with a key of its own (valid signatures, never the bound key) hammers.
        let mut limited = 0;
        for i in 0..(PER_TOKEN_PER_MIN + 10) {
            if bind_req(&r.app, &token, &key(30 + i as u8), None).await.0 == StatusCode::TOO_MANY_REQUESTS {
                limited += 1;
            }
        }
        assert!(limited >= 10, "the token's foreign-key bucket ran dry ({limited})");
        // The owner renews all the same: its requests are not charged to that bucket.
        let (s, body) = bind_req(&r.app, &token, &owner, None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("renewed"));
        // ... and the owner's own key has a bucket of its own, so a flood from it is limited too.
        let mut statuses = Vec::new();
        for _ in 0..(PER_KEY_PER_MIN + 5) {
            statuses.push(bind_req(&r.app, &token, &owner, None).await.0);
        }
        assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");
    }

    #[tokio::test]
    async fn requests_without_a_known_source_address_are_counted_not_skipped() {
        // In these tests there is no ConnectInfo at all: the shared bucket must still run dry.
        let r = rig();
        let mut limited = false;
        for _ in 0..(PER_IP_PER_MIN + 5) {
            let (s, _) = call(&r.app, Request::get("/agent-key/challenge").body(Body::empty()).unwrap()).await;
            limited |= s == StatusCode::TOO_MANY_REQUESTS;
        }
        assert!(limited);
    }

    async fn challenge_from(app: &Router, from: &str) -> StatusCode {
        let mut req = Request::get("/agent-key/challenge").body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
        call(app, req).await.0
    }

    #[tokio::test]
    async fn one_source_over_its_budget_does_not_lock_out_another() {
        // The source is the client the edge handed over, not the edge: with the real address as
        // the key, one address that floods is limited and its neighbour is not.
        let r = rig();
        let mut limited = false;
        for _ in 0..(PER_CLIENT_PER_MIN + 5) {
            limited |= challenge_from(&r.app, "203.0.113.5:0").await == StatusCode::TOO_MANY_REQUESTS;
        }
        assert!(limited, "the flooding address is refused past its budget");
        assert_eq!(challenge_from(&r.app, "203.0.113.5:0").await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(challenge_from(&r.app, "203.0.113.6:0").await, StatusCode::OK, "another address has its own");
        // IPv6 is counted per /64: every address of the flooding subscriber's block is that
        // subscriber; the next block is someone else.
        for _ in 0..(PER_CLIENT_PER_MIN + 5) {
            challenge_from(&r.app, "[2001:db8:1:2::1]:0").await;
        }
        assert_eq!(challenge_from(&r.app, "[2001:db8:1:2:ffff::7]:0").await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(challenge_from(&r.app, "[2001:db8:1:3::1]:0").await, StatusCode::OK);
        // An IPv4-mapped spelling is the same address.
        assert_eq!(challenge_from(&r.app, "[::ffff:203.0.113.5]:0").await, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_request_without_a_client_address_keeps_the_limit_it_always_had() {
        // Feature off, or a request that did not come with a frame: counted by the connection's
        // address against 300 a minute, whatever the size of the budget for client addresses.
        let r = rig();
        let mut first_limited = None;
        for i in 0..(PER_IP_PER_MIN + 5) {
            if challenge_from(&r.app, "203.0.113.5:44000").await == StatusCode::TOO_MANY_REQUESTS && first_limited.is_none() {
                first_limited = Some(i);
            }
        }
        assert_eq!(first_limited, Some(PER_IP_PER_MIN), "the 301st request is the first refused");
        // The edge's address is not a client's: a client behind it still has its own budget.
        assert_eq!(challenge_from(&r.app, "203.0.113.5:0").await, StatusCode::OK);
        // And IPv6 is not masked for it: another address in the same /64 has its own count.
        for _ in 0..(PER_IP_PER_MIN + 5) {
            challenge_from(&r.app, "[2001:db8:1:2::1]:44000").await;
        }
        assert_eq!(challenge_from(&r.app, "[2001:db8:1:2::2]:44000").await, StatusCode::OK, "counted as it always was");
    }

    #[tokio::test]
    async fn the_budget_fits_a_university_network_behind_one_address() {
        // 500 agents behind one address, each fetching a challenge and binding (two calls), in one
        // minute: 1000 requests from one source must not be refused.
        let r = rig();
        for i in 0..1000 {
            let s = challenge_from(&r.app, "198.51.100.20:0").await;
            assert_eq!(s, StatusCode::OK, "request {i} of a 500-agent burst from one address");
        }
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
        assert!(r.tunnels.agent_key_floors(now_secs()).unwrap().is_empty());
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
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 4, "{statuses:?}");
        assert_eq!(statuses[0], StatusCode::OK, "the first key still won");
    }

    /// The limits are fixed windows, and what that means at the edge of one is stated here, not
    /// hoped away: guesses against one token are counted per minute, so a guesser can spend a
    /// whole budget in the last second of a minute and another in the first second of the next
    /// -- two budgets within a few seconds, never a third inside one window.
    #[tokio::test]
    async fn across_a_minute_boundary_guesses_against_a_token_get_at_most_two_budgets() {
        let r = rig();
        let (_id, token) = new_tunnel(&r, "alice");
        r.clock.set(TEST_CLOCK_START + 59);
        // Attempts with distinct keys; counts the ones that were not turned away with a 429.
        async fn spend(r: &Rig, token: &[u8; 32], first_key: u8, n: u32) -> u32 {
            let mut counted = 0;
            for k in 0..n {
                if bind_req(&r.app, token, &key(first_key + k as u8), None).await.0 != StatusCode::TOO_MANY_REQUESTS {
                    counted += 1;
                }
            }
            counted
        }
        // The first key of a fresh tunnel is the owner's and is not counted against the token, so
        // the first window serves PER_TOKEN_PER_MIN + 1 attempts (as `guessing_against_one_token...`
        // counts) and every later one PER_TOKEN_PER_MIN.
        assert_eq!(spend(&r, &token, 1, PER_TOKEN_PER_MIN + 10).await, PER_TOKEN_PER_MIN + 1, "a whole budget in the last second");
        r.clock.advance(1);
        assert_eq!(spend(&r, &token, 40, PER_TOKEN_PER_MIN + 10).await, PER_TOKEN_PER_MIN, "and a whole budget again one second later");
        assert_eq!(spend(&r, &token, 100, 10).await, 0, "but no third one inside that window");
    }

    #[tokio::test]
    async fn the_edge_state_needs_the_admin_token() {
        let r = rig();
        let get = |tok: Option<&str>| {
            let mut b = Request::post("/internal/agent-key/state").header("content-type", "application/json");
            if let Some(t) = tok {
                b = b.header("x-ct-admin-token", t);
            }
            b.body(Body::from("{}")).unwrap()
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
