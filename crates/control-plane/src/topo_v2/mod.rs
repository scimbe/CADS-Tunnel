//! The control plane's part of the signed topology (format `ct-topology/2`, ADR-0029, AP-13).
//!
//! **The provider stores, admits and enrols; it never signs and it adds nothing.** Every
//! decision about a chain of revisions is the one [`ct_topology`] makes (`accept`,
//! `apply_checkpoint`, `verify_lease`); nothing of it is re-implemented here. What this module
//! adds is storage, one winner among concurrent writers, and the rows the edge reads.
//!
//! The module exists in every build, but without the cargo feature `ct-wrap` it is only
//! [`router`], which returns an empty router: no table, no route, no dependency. With the
//! feature it still does nothing until the operator sets `CT_CP_TOPOLOGY_V2=1` (default off).
//!
//! ## Routes (all under `/topology/v2`, plus the owner's `/me/topology/v2`)
//!
//! | route | proof |
//! |---|---|
//! | `POST /me/topology/v2` `{genesis}` | login **and** a hybrid signed request by the owner key the genesis names |
//! | `DELETE /me/topology/v2/:id` | login of the owning account; tombstones, never frees the id |
//! | `PUT /topology/v2/:id/revisions` | the revision and its delegation (`ct_topology::revision::accept`) **and** a hybrid signed request by the issuer key of that delegation |
//! | `PUT /topology/v2/:id/checkpoint` | hybrid signed request by the owner key, `apply_checkpoint` |
//! | `PUT /topology/v2/:id/lease` | the freshness proof itself (`verify_lease`) |
//! | `GET /topology/v2/:id/head` | knowing the id; answers keys, hashes and times only |
//! | `GET /topology/v2/:id/slices/:slot` | holder (see below), admitted for that place, fresh head |
//! | `POST /topology/v2/:id/claims` | none, bounded; `GET` needs owner or issuer |
//! | `POST /topology/v2/:id/enroll` | holder + grant + a line of the current admission list + Noise attestation |
//! | `POST/GET /topology/v2/:id/reports` | holder; owner or issuer |
//! | `POST /topology/v2/:id/withdraw` | holder |
//! | `PUT/GET /topology/v2/:id/draft` | owner or issuer |
//! | `GET /topology/v2/capabilities` | open |
//!
//! **Owner or issuer** means a hybrid signed request ([`ct_common::ctwrap::request`], header
//! `ct-wrap-auth`) by the owner key of the genesis or by the issuer key of the head's
//! delegation. The crate defines no observer or editor key, so these two are the keys that
//! exist; this is a choice, named in the report.
//!
//! **Holder** means the Ed25519 key an admission line names (the key the grant v1 is bound to
//! and the edge asks about). ADR-0029 D1 makes Grant v1 the admission, and a Grant v1 and the
//! edge's `/internal/channel/authorize` know a holder only as that 32-byte Ed25519 key
//! (`channel_members.holder`); the hybrid (Ed25519 + ML-DSA) identity of ADR-0029 is that of the
//! owner, the issuer, the keeper of the freshness proof and the `mesh-pq` payload, none of
//! which is the admission. So the 32 bytes of `AdmissionRecord::holder` ("fingerprint of the
//! holder key" in the crate) are taken to be the key itself, not a hash of it; a build that
//! admits by a hash of the key needs a mapping here and in the grant check of `enroll`. A holder signs each request: header `ct-topo-holder:
//! v1.<unix seconds>.<nonce 16 bytes hex>.<holder hex>.<signature hex>` over
//! [`holder_signing_bytes`]. A request is accepted once (nonce), inside a window of
//! [`MAX_SKEW_SECS`] either way, and only for a holder that has an unexpired admission line
//! in the topology (checked before a nonce costs a row).
//!
//! ## The rows the edge reads
//!
//! The edge asks `/internal/channel/authorize` and gets the answer from `channels.operator`,
//! `channel_members` (holder, Noise key, attestation) and `channel_removed_members`. A topology
//! of format 2 writes exactly those, in the same transaction that decides them:
//!
//! - a channel row owned by the synthetic owner `topo2:<id>`, so that no account's classic
//!   channel routes (`/me/channels`, allow-list, claim, invitation, transfer) can touch it;
//! - a member row only from [`store::TopoStore::enroll`], in a transaction that re-reads the
//!   head, the admission line and the freshness proof;
//! - the removal of every member that is not in the admission list of the revision just
//!   accepted, **in the transaction that moves the head**, with the grant's digest revoked.
//!
//! ## Sealed objects
//!
//! Slices, claims, reports and drafts arrive sealed (`ct_topology::seal`, AP-12). The provider
//! reads none of them. It **never orders, replaces or expires one by a number in its header**:
//! a slice is bound to the number of the *signed* revision it was uploaded with, a report ring
//! is ordered by arrival and bounded per holder, a draft is replaced only by its author's signed
//! request. What the header is used for is the admission test [`check_sealed`], and there only
//! after the signature has been verified (`seal::verified_header`) against a key that does not
//! come from the request that carries the object:
//!
//! | object | author key | what the header must say |
//! |---|---|---|
//! | slice | the issuer key of the delegation the chain just accepted | this topology, the place, the revision's epoch and number |
//! | report | the hybrid key the holder gave in its signed enrolment | this topology |
//! | draft | the owner key of the stored genesis or the issuer key of the stored delegation, whichever the request's signature proves it was made with (the key is never taken from the request) | this topology |
//! | claim | none exists before enrolment: only the shape (`unverified_header`) is checked | this topology |
//!
//! A claim is therefore the one object whose header nobody has verified; nothing reads more of
//! it than its kind and topology, it is ordered by arrival and bounded by count and rate.

pub(crate) mod purge;
#[cfg(feature = "ct-wrap")]
mod enroll;
#[cfg(feature = "ct-wrap")]
mod mailbox;
#[cfg(feature = "ct-wrap")]
mod routes;
#[cfg(feature = "ct-wrap")]
mod store;
#[cfg(all(test, feature = "ct-wrap"))]
mod tests;

use axum::Router;
use std::sync::Arc;

use crate::oidc::OidcVerifierHandle;
use crate::storage::SqliteChannelStore;

/// Without the feature: no route.
#[cfg(not(feature = "ct-wrap"))]
pub fn router(channels: &Arc<SqliteChannelStore>, _oidc: &OidcVerifierHandle, _session_key: &[u8], _db_path: &str) -> Router {
    let _ = channels.sweep_signed_topology_reports();
    Router::new()
}

/// The operator's switch for format 2: the routes, and the tables behind them, exist only while
/// this variable is the literal `1`. Unset (the default of every deployment, including one
/// whose image is built with `ct-wrap`) the module is absent: no route answers, no table is
/// created, nothing is read. Turning it off again leaves every stored row where it is.
#[cfg(feature = "ct-wrap")]
pub const SWITCH: &str = "CT_CP_TOPOLOGY_V2";

/// The routes of format 2, if the operator switched them on. A database that a newer build has
/// migrated past this build's reader (`schema_meta.min_reader`) mounts nothing: the topologies
/// stay as they are and an older image never writes to a schema it does not know.
#[cfg(feature = "ct-wrap")]
pub fn router(channels: &Arc<SqliteChannelStore>, oidc: &OidcVerifierHandle, session_key: &[u8], db_path: &str) -> Router {
    router_if(std::env::var(SWITCH).is_ok_and(|v| v == "1"), channels, oidc, session_key, db_path)
}

/// [`router`] with the switch given, so a test does not touch the process environment.
#[cfg(feature = "ct-wrap")]
pub(crate) fn router_if(on: bool, channels: &Arc<SqliteChannelStore>, oidc: &OidcVerifierHandle, session_key: &[u8], db_path: &str) -> Router {
    // Whatever an interrupted erasure left behind goes first, switch or not.
    let _ = channels.sweep_signed_topology_reports();
    if !on {
        return Router::new();
    }
    match common::Config::production(channels, oidc, session_key, db_path) {
        Ok(cfg) => routes::router(cfg),
        Err(_) => Router::new(),
    }
}

#[cfg(feature = "ct-wrap")]
pub(crate) use common::*;

#[cfg(feature = "ct-wrap")]
mod common {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::Json;
    use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
    use ct_common::ctwrap::request::{RequestAuth, RequestAuthError, AUTH_HEADER};
    use ct_common::preimage::Preimage;
    use ct_topology::genesis::TopologyId;
    use serde::Serialize;
    use sha2::{Digest, Sha256};

    use super::mailbox::Mailbox;
    use super::store::TopoStore;
    use crate::oidc::OidcVerifierHandle;
    use crate::storage::SqliteChannelStore;

    /// Clock difference allowed for a signed request, either way.
    pub const MAX_SKEW_SECS: u64 = 120;
    /// Name of the header a holder's request carries.
    pub const HOLDER_HEADER: &str = "ct-topo-holder";
    /// Version of the tables this build writes, and the oldest reader that may use them.
    pub const SCHEMA_VERSION: i64 = 1;

    /// Starting values of the plan (4.3); the sizes of sealed objects count the whole envelope
    /// (the smallest one is 21 KB with one recipient, `ct-seal/1`). They are a struct handed to the router, not
    /// environment variables: wiring an operator override needs the compose forwarding list and
    /// is a later step. `GET /topology/v2/capabilities` serves them.
    #[derive(Clone, Debug, Serialize)]
    pub struct Limits {
        pub topologies_per_account: u32,
        pub agents_per_topology: usize,
        pub channels_per_topology: usize,
        pub entries_per_enrol: usize,
        pub revision_body_bytes: usize,
        pub small_body_bytes: usize,
        pub slice_bytes: usize,
        pub claim_bytes: usize,
        pub report_bytes: usize,
        pub draft_bytes: usize,
        pub claims_pending: i64,
        pub log_rows: i64,
        pub log_bytes: i64,
        pub reports_per_holder: i64,
        pub reports_per_topology: i64,
        pub long_poll_secs: u64,
        pub long_pollers: usize,
        pub public_per_minute: u32,
        pub claims_per_topology_per_minute: u32,
        pub holder_per_minute: u32,
        pub revisions_per_topology_per_minute: u32,
        pub create_per_account_per_hour: u32,
    }

    impl Default for Limits {
        fn default() -> Self {
            Limits {
                topologies_per_account: 20,
                agents_per_topology: 200,
                channels_per_topology: 1000,
                entries_per_enrol: 64,
                revision_body_bytes: 16 * 1024 * 1024,
                small_body_bytes: 80 * 1024,
                slice_bytes: 128 * 1024,
                claim_bytes: 32 * 1024,
                report_bytes: 32 * 1024,
                draft_bytes: 320 * 1024,
                claims_pending: 256,
                log_rows: 2000,
                log_bytes: 64 * 1024 * 1024,
                reports_per_holder: 16,
                reports_per_topology: 4096,
                long_poll_secs: 25,
                long_pollers: 256,
                public_per_minute: 120,
                claims_per_topology_per_minute: 30,
                holder_per_minute: 120,
                revisions_per_topology_per_minute: 30,
                create_per_account_per_hour: 10,
            }
        }
    }

    /// What kind of sealed object is at the door.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SealedKind {
        Slice,
        Claim,
        Report,
        Draft,
    }

    /// What an object has to say, and by whom it has to be signed, to come in.
    pub struct Expect<'a> {
        pub kind: SealedKind,
        pub topology: &'a TopologyId,
        /// The key the envelope must be signed by. It comes from the verified chain, from a
        /// signed enrolment or from the key that signed the request, never from the object.
        /// `None` only for a claim, where no key is known yet: then the shape is checked and
        /// nothing in the header is trusted.
        pub author: Option<&'a HybridPublicKey>,
        pub object: Option<[u8; 32]>,
        pub epoch: Option<u64>,
        pub serial: Option<u64>,
    }

    /// The admission test of every sealed intake. The header is read with
    /// `seal::verified_header` when an author key is known (a forged serial, kind or topology
    /// cannot get past a signature that is not the author's) and only checked for shape
    /// otherwise.
    pub fn check_sealed(e: &Expect<'_>, bytes: &[u8]) -> Result<(), &'static str> {
        use ct_topology::seal::{unverified_header, verified_header, Kind};
        const BAD: &str = "the sealed object is malformed or not signed by the expected author";
        let ctx = match e.author {
            Some(key) => verified_header(bytes, key).map_err(|_| BAD)?.fields().context,
            None => unverified_header(bytes).map_err(|_| BAD)?.0.context,
        };
        let kind = match e.kind {
            SealedKind::Slice => Kind::Slice,
            SealedKind::Claim => Kind::Claim,
            SealedKind::Report => Kind::Report,
            SealedKind::Draft => Kind::Draft,
        };
        let fits = ctx.kind == kind
            && ctx.topology == e.topology.0
            && e.object.is_none_or(|o| o == ctx.object)
            && e.epoch.is_none_or(|v| v == ctx.epoch)
            && e.serial.is_none_or(|v| v == ctx.serial);
        if fits {
            Ok(())
        } else {
            Err("the sealed object belongs to another topology, kind, place, epoch or revision")
        }
    }

    /// An error that reaches the client as `{code, message, action?, object?}`.
    #[derive(Debug)]
    pub struct TopoError {
        pub status: StatusCode,
        pub code: &'static str,
        pub message: String,
        pub action: Option<&'static str>,
        pub object: Option<String>,
    }

    impl TopoError {
        pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
            TopoError { status, code, message: message.into(), action: None, object: None }
        }
        pub fn action(mut self, a: &'static str) -> Self {
            self.action = Some(a);
            self
        }
        pub fn object(mut self, o: String) -> Self {
            self.object = Some(o);
            self
        }
        pub fn bad(code: &'static str, message: impl Into<String>) -> Self {
            Self::new(StatusCode::BAD_REQUEST, code, message)
        }
        pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
            Self::new(StatusCode::UNAUTHORIZED, code, message)
        }
        pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
            Self::new(StatusCode::FORBIDDEN, code, message)
        }
        pub fn not_found() -> Self {
            Self::new(StatusCode::NOT_FOUND, "not_found", "no such topology")
        }
        pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
            Self::new(StatusCode::CONFLICT, code, message)
        }
        pub fn limit(code: &'static str, message: impl Into<String>) -> Self {
            Self::new(StatusCode::TOO_MANY_REQUESTS, code, message)
        }
        /// A storage error: the client learns that, and nothing about what failed.
        pub fn internal(_e: impl std::fmt::Display) -> Self {
            Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "storage error")
        }
    }

    impl From<rusqlite::Error> for TopoError {
        fn from(e: rusqlite::Error) -> Self {
            TopoError::internal(e)
        }
    }

    #[derive(Serialize)]
    struct ErrorBody<'a> {
        code: &'a str,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        action: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        object: Option<&'a str>,
    }

    impl IntoResponse for TopoError {
        fn into_response(self) -> Response {
            let body = ErrorBody { code: self.code, message: &self.message, action: self.action, object: self.object.as_deref() };
            (self.status, Json(body)).into_response()
        }
    }

    pub type TopoResult<T> = Result<T, TopoError>;

    pub fn unix_now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    /// A fixed-window counter per key, bounded: a table that is full of current keys refuses
    /// new keys instead of growing.
    pub struct Limiter {
        slots: Mutex<HashMap<String, (u64, u32)>>,
    }

    const LIMITER_KEYS: usize = 20_000;

    impl Limiter {
        pub fn new() -> Self {
            Limiter { slots: Mutex::new(HashMap::new()) }
        }

        /// One more hit of `key` in the window of `window_secs` containing `now`; `false` if
        /// that is above `limit`.
        pub fn allow(&self, key: String, limit: u32, window_secs: u64, now: u64) -> bool {
            let window = now / window_secs.max(1);
            let mut map = self.slots.lock().unwrap_or_else(|p| p.into_inner());
            if map.len() >= LIMITER_KEYS && !map.contains_key(&key) {
                map.retain(|_, (w, _)| *w == window);
                if map.len() >= LIMITER_KEYS {
                    return false;
                }
            }
            let slot = map.entry(key).or_insert((window, 0));
            if slot.0 != window {
                *slot = (window, 0);
            }
            slot.1 = slot.1.saturating_add(1);
            slot.1 <= limit
        }
    }

    /// Everything a handler needs.
    pub struct Config {
        pub limits: Limits,
        pub store: TopoStore,
        pub mailbox: Mailbox,
        pub limiter: Limiter,
        pub pollers: AtomicUsize,
        pub verifier: OidcVerifierHandle,
        pub session_key: Arc<[u8]>,
    }

    /// Counts a long-poller for as long as it lives.
    pub struct PollerSlot<'a>(&'a AtomicUsize);

    impl<'a> PollerSlot<'a> {
        pub fn take(cfg: &'a Config) -> Option<Self> {
            let n = cfg.pollers.fetch_add(1, Ordering::SeqCst);
            if n >= cfg.limits.long_pollers {
                cfg.pollers.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            Some(PollerSlot(&cfg.pollers))
        }
    }

    impl Drop for PollerSlot<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Config {
        pub fn production(channels: &Arc<SqliteChannelStore>, oidc: &OidcVerifierHandle, session_key: &[u8], db_path: &str) -> Result<Arc<Config>, String> {
            let mailbox_path = std::path::Path::new(db_path).with_file_name("mailbox.db");
            let mailbox = if db_path == ":memory:" || db_path.is_empty() {
                Mailbox::open_in_memory()
            } else {
                Mailbox::open(&mailbox_path.to_string_lossy())
            }
            .map_err(|e| e.to_string())?;
            Self::new(channels, oidc, session_key, mailbox, Limits::default())
        }

        pub fn new(
            channels: &Arc<SqliteChannelStore>,
            oidc: &OidcVerifierHandle,
            session_key: &[u8],
            mailbox: Mailbox,
            limits: Limits,
        ) -> Result<Arc<Config>, String> {
            let store = TopoStore::open(channels.clone())?;
            // Reports of topologies that were erased while this module was off.
            for id in store.deleted_ids().map_err(|e| e.to_string())? {
                mailbox.forget(&id).map_err(|e| e.to_string())?;
            }
            Ok(Arc::new(Config {
                limits,
                store,
                mailbox,
                limiter: Limiter::new(),
                pollers: AtomicUsize::new(0),
                verifier: oidc.clone(),
                session_key: Arc::from(session_key),
            }))
        }

        /// Hit of a rate bucket; `429` when over.
        pub fn rate(&self, bucket: &str, who: &str, limit: u32, window_secs: u64) -> TopoResult<()> {
            if self.limiter.allow(format!("{bucket}:{who}"), limit, window_secs, unix_now()) {
                Ok(())
            } else {
                Err(TopoError::limit("rate_limited", "too many requests; try again later").action("wait and retry"))
            }
        }
    }

    // ------------------------------------------------------------------ signed requests

    /// The request as the proofs see it.
    pub struct Req<'a> {
        pub method: &'a str,
        pub target: String,
        pub headers: &'a HeaderMap,
        pub body: &'a [u8],
    }

    pub fn auth_error(e: RequestAuthError) -> TopoError {
        match e {
            RequestAuthError::WrongKey => TopoError::forbidden("wrong_key", "the request is not signed with the key this route needs"),
            other => TopoError::unauthorized("bad_signature", other.to_string()),
        }
    }

    /// The `ct-wrap-auth` header of a request, parsed (not verified).
    pub fn hybrid_auth(req: &Req) -> TopoResult<RequestAuth> {
        let value = req
            .headers
            .get(AUTH_HEADER)
            .ok_or_else(|| TopoError::unauthorized("signature_required", format!("this route takes a hybrid signed request (header {AUTH_HEADER})")))?;
        let value = value.to_str().map_err(|_| TopoError::unauthorized("bad_signature", "malformed signature header"))?;
        RequestAuth::parse(value).map_err(auth_error)
    }

    const HOLDER_DOMAIN: &[u8] = b"ct-topology/2 holder request v1";

    /// What a holder signs: method, request target, hash of the body, time and nonce.
    pub fn holder_signing_bytes(method: &str, target: &str, body: &[u8], ts: u64, nonce: &[u8; 16]) -> Vec<u8> {
        Preimage::new(HOLDER_DOMAIN)
            .var_bytes(method.to_ascii_uppercase().as_bytes())
            .var_bytes(target.as_bytes())
            .fixed(&Sha256::digest(body))
            .u64(ts)
            .fixed(nonce)
            .finish()
    }

    /// A holder's signed request, verified: whose key, and the nonce to take.
    pub struct HolderProof {
        pub holder: [u8; 32],
        pub nonce: [u8; 16],
    }

    pub fn holder_auth(req: &Req, now: u64) -> TopoResult<HolderProof> {
        let bad = |m: &str| TopoError::unauthorized("bad_holder_signature", m.to_string());
        let value = req
            .headers
            .get(HOLDER_HEADER)
            .ok_or_else(|| TopoError::unauthorized("signature_required", format!("this route takes a holder signed request (header {HOLDER_HEADER})")))?
            .to_str()
            .map_err(|_| bad("malformed holder header"))?;
        if value.len() > 512 {
            return Err(bad("malformed holder header"));
        }
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() != 5 || parts[0] != "v1" {
            return Err(bad("malformed holder header"));
        }
        let ts: u64 = parts[1].parse().map_err(|_| bad("malformed holder header"))?;
        let nonce: [u8; 16] = ct_common::hex::decode_array(parts[2]).ok_or_else(|| bad("malformed holder header"))?;
        let holder: [u8; 32] = ct_common::hex::decode_array(parts[3]).ok_or_else(|| bad("malformed holder header"))?;
        let sig: [u8; 64] = ct_common::hex::decode_array(parts[4]).ok_or_else(|| bad("malformed holder header"))?;
        if ts.abs_diff(now) > MAX_SKEW_SECS {
            return Err(bad("the timestamp is outside the window; check the clock"));
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&holder).map_err(|_| bad("not a holder key"))?;
        let msg = holder_signing_bytes(req.method, &req.target, req.body, ts, &nonce);
        key.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| bad("the signature does not verify"))?;
        Ok(HolderProof { holder, nonce })
    }

    /// Fingerprint under which a holder's nonces are kept (domain separated from hybrid keys').
    pub fn holder_nonce_key(holder: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ct-topology/2 holder nonce key");
        h.update(holder);
        h.finalize().into()
    }

    pub fn client_key(peer: Option<std::net::SocketAddr>) -> String {
        peer.map(|a| a.ip().to_string()).unwrap_or_else(|| "unknown".to_string())
    }
}
