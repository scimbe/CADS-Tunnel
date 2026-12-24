//! The routes of format 2 (see the module documentation of `topo_v2` for what each proves).
//!
//! **The order of work in every route is the same, cheapest first, and nothing an anonymous
//! client can do costs more than it can be made to pay for:** the declared size against the
//! route's limit; the address budget (a coarse net); whether the topology exists; the shape of
//! the signature header; only then the body, from one budget of bytes for the whole module;
//! parsing and every signature on a bounded pool that refuses (503) instead of queueing; and
//! the per-topology and per-key budgets last, **after** the signature verified, so that only
//! the holder of a key can use up what is that key's.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_common::ctwrap::request::{Purpose, RequestAuth, AUTH_HEADER};
use ct_topology::genesis::{Genesis, KeyRole, SignedDelegation, TopologyId};
use ct_topology::lease::SignedLease;
use ct_topology::revision::{Bundle, CheckpointBundle};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::enroll::{blocking, enroll_route, heavy, id_of, report_post, slice_route, target_of, withdraw_route};
use super::store::{RevisionIn, TopoRow};
use super::{holder_auth, holder_nonce_key, HOLDER_HEADER};
use super::{auth_error, check_sealed, declared_size, hybrid_auth, read_body, read_body_from, unix_now, Config, Expect, Req, SealedKind, TopoError, TopoResult, SCHEMA_VERSION};

pub(super) fn router(cfg: Arc<Config>) -> Router {
    Router::new()
        .route("/me/topology/v2", post(create))
        .route("/me/topology/v2/:id", axum::routing::delete(delete_topology))
        .route("/me/topology/v2/:id/keep", post(keep_by_login))
        .route("/topology/v2/capabilities", get(capabilities))
        .route("/topology/v2/:id/head", get(head))
        .route("/topology/v2/:id/revisions", put(put_revision))
        .route("/topology/v2/:id/staged/:slot", put(put_staged))
        .route("/topology/v2/:id/staged", axum::routing::delete(clear_staged))
        .route("/topology/v2/:id/checkpoint", put(put_checkpoint))
        .route("/topology/v2/:id/lease", put(put_lease).get(get_lease))
        .route("/topology/v2/:id/chain", get(get_chain))
        .route("/topology/v2/:id/keep", post(keep_by_owner))
        .route("/topology/v2/:id/slices/:slot", get(slice_route))
        .route("/topology/v2/:id/claims", post(post_claim).get(get_claims).delete(ack_claims))
        .route("/topology/v2/:id/invites", post(post_invites))
        .route("/topology/v2/:id/enroll", post(enroll_route))
        .route("/topology/v2/:id/reports", post(report_post).get(get_reports))
        .route("/topology/v2/:id/withdraw", post(withdraw_route))
        .route("/topology/v2/:id/draft", put(put_draft).get(get_draft))
        .with_state(cfg)
}

/// Erase what has waited out its delay, now and then. Nothing here is a second code path: it
/// is the same erasure the owner's signed delete runs.
pub(super) fn spawn_due_deletes(cfg: &Arc<Config>) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
    let cfg = cfg.clone();
    handle.spawn(async move {
        loop {
            let c = cfg.clone();
            let _ = tokio::task::spawn_blocking(move || run_due(&c)).await;
            tokio::time::sleep(std::time::Duration::from_secs(900)).await;
        }
    });
}

pub(super) fn run_due(cfg: &Config) {
    // The module writes no log line (it is told so by a test): a failure is tried again with
    // the next round, a quarter of an hour later.
    let _ = cfg.store.prune_cache();
    if let Ok(ids) = cfg.store.run_due_deletes(unix_now()) {
        for id in ids {
            let _ = cfg.mailbox.forget(&id);
        }
    }
}

#[derive(Serialize)]
struct Caps<'a> {
    format: &'static str,
    schema: i64,
    limits: &'a super::Limits,
}

async fn capabilities(State(cfg): State<Arc<Config>>, peer: Option<ConnectInfo<SocketAddr>>) -> TopoResult<Json<serde_json::Value>> {
    cfg.client(peer.map(|c| c.0))?;
    let caps = Caps { format: "ct-topology/2", schema: SCHEMA_VERSION, limits: &cfg.limits };
    Ok(Json(serde_json::to_value(caps).map_err(TopoError::internal)?))
}

/// A signed request checked on the bounded pool for hybrid work: whose key, and the key itself.
/// Owns what it needs, so it can leave the async worker.
struct Signed {
    method: &'static str,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
}

impl Signed {
    fn new(method: &'static str, uri: &Uri, headers: &HeaderMap, body: axum::body::Bytes) -> Self {
        Signed { method, uri: uri.clone(), headers: headers.clone(), body }
    }
    fn req(&self) -> Req<'_> {
        Req { method: self.method, target: target_of(&self.uri), headers: &self.headers, body: &self.body }
    }
}

// ---------------------------------------------------------------------------- create, delete

#[derive(Deserialize)]
struct CreateIn {
    genesis: String,
}

#[derive(Serialize)]
struct Created {
    id: String,
}

async fn create(State(cfg): State<Arc<Config>>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<Json<Created>> {
    let limit = cfg.limits.small_body_bytes;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    // The login first: it is cheap, and it says which account the topology counts against.
    let subject = crate::service::subject_of_channel(&cfg.session_key, &cfg.verifier, &headers).map_err(|(s, m)| TopoError::new(s, "login_required", m))?;
    hybrid_auth(&Req { method: "POST", target: String::new(), headers: &headers, body: &[] })?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let now = unix_now();
    let signed = Signed::new("POST", &uri, &headers, held.bytes.clone());
    let max = cfg.limits.topologies_per_account;
    let per_hour = cfg.limits.create_per_account_per_hour;
    let id = heavy(&cfg, move |c| {
        let input: CreateIn = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not {genesis}"))?;
        let genesis_bytes = ct_common::hex::decode(&input.genesis).ok_or_else(|| TopoError::bad("bad_genesis", "genesis is not hex"))?;
        let genesis = Genesis::decode(&genesis_bytes).map_err(|e| TopoError::bad("bad_genesis", e.to_string()))?;
        let req = signed.req();
        let auth = hybrid_auth(&req)?;
        auth.verify(&genesis.owner, Purpose::Request, "POST", &req.target, &signed.body, now).map_err(auth_error)?;
        // The owner's signature and the login both hold: now the account's budget pays.
        c.rate("create", &subject, per_hour, 3600)?;
        c.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now)?;
        c.store.create(&subject, &genesis_bytes, max, now)
    })
    .await?;
    Ok(Json(Created { id: ct_common::hex::encode(&id.0) }))
}

#[derive(Serialize)]
struct DeleteOut {
    /// When the deletion happens if nobody calls it off; `0` when it has happened.
    delete_after: u64,
}

/// `DELETE /me/topology/v2/:id`. With the owner key's signature (and the login) the topology is
/// erased at once. With the login alone it is only *asked for*: it happens after
/// `delete_delay_secs`, shows in `head` as `delete_after`, and is called off by the owner key or
/// by the login (`keep`). A stolen portal session therefore cannot destroy a topology for good
/// before its owner has had the time to notice.
async fn delete_topology(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<(StatusCode, Json<DeleteOut>)> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    let subject = crate::service::subject_of_channel(&cfg.session_key, &cfg.verifier, &headers).map_err(|(s, m)| TopoError::new(s, "login_required", m))?;
    cfg.rate("delete", &subject, cfg.limits.create_per_account_per_hour, 3600)?;
    let now = unix_now();
    let row = blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    if row.owner != subject {
        return Err(TopoError::not_found());
    }
    if headers.contains_key(AUTH_HEADER) {
        let signed = Signed::new("DELETE", &uri, &headers, Default::default());
        heavy(&cfg, move |c| {
            let a = owner_key_only(&row, &signed.req(), now)?;
            c.store.take_nonce_checked(&a.key_fingerprint, &a.nonce, now)?;
            c.store.delete(&id, &subject, now)?;
            c.mailbox.forget(&id.0).map_err(TopoError::internal)
        })
        .await?;
        return Ok((StatusCode::OK, Json(DeleteOut { delete_after: 0 })));
    }
    let due = now + cfg.limits.delete_delay_secs;
    let at = blocking(&cfg, move |c| c.store.schedule_delete(&id, &subject, due)).await?;
    Ok((StatusCode::ACCEPTED, Json(DeleteOut { delete_after: at })))
}

/// Call a waiting deletion off with the login.
async fn keep_by_login(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    let subject = crate::service::subject_of_channel(&cfg.session_key, &cfg.verifier, &headers).map_err(|(s, m)| TopoError::new(s, "login_required", m))?;
    blocking(&cfg, move |c| c.store.cancel_delete(&id, Some(&subject), unix_now())).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Call a waiting deletion off with the owner key.
async fn keep_by_owner(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    let now = unix_now();
    // The request has no body: its signature is checked in full before the lane is taken.
    if let Some(permit) = owner_lane(&cfg, id, "POST", &uri, &headers, Sha256::digest([]).into()).await {
        let signed = Signed::new("POST", &uri, &headers, Default::default());
        let c2 = cfg.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let row = c2.store.live_row(&id)?;
            let auth = owner_key_only(&row, &signed.req(), now)?;
            c2.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now)?;
            c2.store.cancel_delete(&id, None, now)
        })
        .await
        .map_err(|_| TopoError::internal("join"))??;
        return Ok(StatusCode::NO_CONTENT);
    }
    cfg.client(peer.map(|c| c.0))?;
    let row = blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    hybrid_auth(&Req { method: "POST", target: String::new(), headers: &headers, body: &[] })?;
    let signed = Signed::new("POST", &uri, &headers, Default::default());
    heavy(&cfg, move |c| {
        let auth = owner_key_only(&row, &signed.req(), now)?;
        c.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now)?;
        c.store.cancel_delete(&id, None, now)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The owner key signed this request (not the issuer).
fn owner_key_only(row: &TopoRow, req: &Req, now: u64) -> TopoResult<RequestAuth> {
    let auth = hybrid_auth(req)?;
    let owner = Genesis::decode(&row.genesis).map_err(TopoError::internal)?.owner;
    if owner.fingerprint() != auth.key_fingerprint {
        return Err(TopoError::forbidden("wrong_key", "this route takes the owner's key"));
    }
    auth.verify(&owner, Purpose::Request, req.method, &req.target, req.body, now).map_err(auth_error)?;
    Ok(auth)
}

// ---------------------------------------------------------------------------- head

#[derive(Serialize)]
struct HeadResp {
    topology: String,
    state: &'static str,
    epoch: u64,
    number: u64,
    head: String,
    /// The genesis, which holds the owner's public key; it hashes to the id.
    genesis: String,
    /// Fingerprint of the key that signed the head, if there is one.
    issuer: Option<String>,
    /// Set while a deletion asked for with the login alone waits; the owner key or the login calls it off.
    #[serde(skip_serializing_if = "Option::is_none")]
    delete_after: Option<u64>,
}

async fn head(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>) -> TopoResult<Json<HeadResp>> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    let (row, pending) = blocking(&cfg, move |c| Ok((c.store.live_row(&id)?, c.store.pending_delete(&id)?))).await?;
    let issuer = SignedDelegation::decode(&row.issuer_deleg).ok().map(|d| ct_common::hex::encode(&d.body.key.fingerprint()));
    Ok(Json(HeadResp {
        topology: ct_common::hex::encode(&row.id),
        state: "active",
        epoch: row.epoch,
        number: row.head_rev,
        head: ct_common::hex::encode(&row.head_hash),
        genesis: ct_common::hex::encode(&row.genesis),
        issuer,
        delete_after: pending,
    }))
}

// ------------------------------------------------------------------- reads of members

/// What a reader may see of the chain and of the freshness proof: an enrolled holder (a key the
/// current admission list names), the owner, or the issuer of the head. For anybody else every
/// failure, from a missing header to a key nobody knows, is the answer for an unknown id, so
/// the route says nothing of who is enrolled. A removed holder is not enrolled: the ADR lets a
/// reader act only on a head with a proof, so it learns of its removal when its proof runs out,
/// and needs no read for that. The cheap checks come first, the budget of a key is charged
/// after its signature verified and the signature is checked off the async worker.
async fn member_read(cfg: &Arc<Config>, id: TopologyId, peer: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap, uri: &Uri) -> TopoResult<TopoRow> {
    cfg.client(peer.map(|c| c.0))?;
    let row = blocking(cfg, move |c| c.store.live_row(&id)).await?;
    let by_holder = headers.contains_key(HOLDER_HEADER);
    if !by_holder && !headers.contains_key(AUTH_HEADER) {
        return Err(TopoError::not_found());
    }
    let (headers, uri, row2) = (headers.clone(), uri.clone(), row.clone());
    heavy(cfg, move |c| {
        let now = unix_now();
        let req = Req { method: "GET", target: target_of(&uri), headers: &headers, body: &[] };
        // A refusal of the request is the answer for an unknown id; a failure of the service is not hidden.
        let gone = |e: TopoError| if e.status.is_server_error() { e } else { TopoError::not_found() };
        if by_holder {
            let proof = holder_auth(&req, now).map_err(gone)?;
            if !c.store.holder_admitted(&id, &proof.holder, now)? {
                return Err(TopoError::not_found());
            }
            c.rate("member-read", &hex(&proof.holder), c.limits.member_reads_per_minute, 60)?;
            c.store.take_nonce_checked(&holder_nonce_key(&proof.holder), &proof.nonce, now).map_err(gone)?;
        } else {
            let (auth, _key) = owner_side(&row2, &req, now).map_err(gone)?;
            c.rate("owner-read", &hex(&auth.key_fingerprint), c.limits.owner_reads_per_minute, 60)?;
            c.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now).map_err(gone)?;
        }
        Ok(())
    })
    .await?;
    Ok(row)
}

#[derive(Deserialize)]
struct ChainQuery {
    /// The number the reader holds (0: nothing but the genesis).
    after: Option<u64>,
    /// The epoch the reader holds; without it only the number decides whether the checkpoint comes.
    epoch: Option<u64>,
}

#[derive(Serialize)]
struct ChainItemOut {
    kind: &'static str,
    number: u64,
    bytes: String,
}

#[derive(Serialize)]
struct ChainOut {
    epoch: u64,
    number: u64,
    head: String,
    items: Vec<ChainItemOut>,
    /// The page ended before the head: ask again with the number of the last item and the epoch you now hold.
    more: bool,
}

/// `GET /topology/v2/:id/chain?after=N&epoch=E`: the stored bundles (and the owner's checkpoint,
/// when the reader is behind it or on an older epoch) a reader needs to verify its way from its
/// pinned state to the head. The provider's answer proves nothing: the reader checks every item.
async fn get_chain(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<ChainQuery>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<ChainOut>> {
    let id = id_of(&id)?;
    member_read(&cfg, id, peer, &headers, &uri).await?;
    let (items, bytes) = (cfg.limits.chain_page_items.max(1), cfg.limits.chain_page_bytes);
    // The encoding of a page runs with the read, off the async worker.
    blocking(&cfg, move |c| {
        let page = c.store.chain_page(&id, q.after.unwrap_or(0), q.epoch, items, bytes)?;
        Ok(Json(ChainOut {
            epoch: page.epoch,
            number: page.number,
            head: ct_common::hex::encode(&page.head),
            items: page.items.into_iter().map(|i| ChainItemOut { kind: i.kind, number: i.number, bytes: ct_common::hex::encode(&i.bytes) }).collect(),
            more: page.more,
        }))
    })
    .await
}

#[derive(Serialize)]
struct LeaseOut2 {
    epoch: u64,
    number: u64,
    head: String,
    /// Where the proof ends, as it was when it was stored: a hint. The reader works it out
    /// from the signed proof (`verify_lease`) and its own state.
    #[serde(rename = "hint_until")]
    until: u64,
    lease: String,
    delegation: String,
    issuer_renewal: Option<String>,
}

/// `GET /topology/v2/:id/lease`: the signed freshness proof for exactly the current head, with
/// the delegation of its signer and the issuer's renewal if one came with it.
async fn get_lease(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<LeaseOut2>> {
    let id = id_of(&id)?;
    member_read(&cfg, id, peer, &headers, &uri).await?;
    let l = blocking(&cfg, move |c| c.store.lease_for_head(&id)).await?;
    let l = l.ok_or_else(|| TopoError::conflict("no_proof", "no freshness proof is stored for the current head").action("the keeper has to sign one"))?;
    Ok(Json(LeaseOut2 {
        epoch: l.epoch,
        number: l.number,
        head: ct_common::hex::encode(&l.head),
        until: l.until,
        lease: ct_common::hex::encode(&l.lease),
        delegation: ct_common::hex::encode(&l.delegation),
        issuer_renewal: l.renewal.map(|r| ct_common::hex::encode(&r)),
    }))
}

// ---------------------------------------------------------------------------- revisions

#[derive(Deserialize)]
struct ProofIn {
    channel: String,
    key: String,
}

#[derive(Deserialize)]
struct RevisionBodyIn {
    bundle: String,
    grant_key: String,
    #[serde(default)]
    channel_proofs: Vec<ProofIn>,
}

#[derive(Serialize)]
struct Accepted {
    number: u64,
    head: String,
    removed: usize,
}

/// The common start of a route that takes a signed body: size header, address budget, the
/// topology exists, the signature header has its shape. Nothing else has been read yet.
async fn admit(cfg: &Arc<Config>, id: TopologyId, peer: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap, limit: usize) -> TopoResult<TopoRow> {
    declared_size(headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    let row = blocking(cfg, move |c| c.store.live_row(&id)).await?;
    hybrid_auth(&Req { method: "PUT", target: String::new(), headers, body: &[] })?;
    Ok(row)
}

async fn put_revision(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<Json<Accepted>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.revision_body_bytes;
    admit(&cfg, id, peer, &headers, limit).await?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let signed = Signed::new("PUT", &uri, &headers, held.bytes.clone());
    let limits = cfg.limits.clone();
    let acc = heavy(&cfg, move |c| {
        let input: RevisionBodyIn = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not a revision document"))?;
        let bad = |m: &str| TopoError::bad("bad_revision", m.to_string());
        let bundle = Bundle::decode(&ct_common::hex::decode(&input.bundle).ok_or_else(|| bad("bundle is not hex"))?).map_err(|e| TopoError::bad("bad_revision", e.to_string()))?;
        let grant_key = ct_common::hex::decode_32(&input.grant_key).ok_or_else(|| bad("grant_key is not 32 bytes of hex"))?;
        let mut proofs = std::collections::BTreeMap::new();
        for p in &input.channel_proofs {
            let ch = ct_common::hex::decode_32(&p.channel).ok_or_else(|| bad("proof channel is not 32 bytes of hex"))?;
            let k = ct_common::hex::decode_32(&p.key).ok_or_else(|| bad("proof key is not 32 bytes of hex"))?;
            proofs.insert(ch, k);
        }
        let req = signed.req();
        let auth = hybrid_auth(&req)?;
        let inn = RevisionIn { bundle, grant_key, proofs };
        let key = hex(&id.0);
        let per_min = limits.revisions_per_topology_per_minute;
        c.store.put_revision(&id, &inn, &auth, "PUT", &req.target, &signed.body, unix_now(), &limits, &|| c.rate("revision", &key, per_min, 60))
    })
    .await?;
    Ok(Json(Accepted { number: acc.number, head: ct_common::hex::encode(&acc.head), removed: acc.removed }))
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

#[derive(Deserialize)]
struct StageIn {
    /// The issuer's delegation (signed by the owner): it says whose request this is.
    delegation: String,
    slice: String,
}

/// Stage one sealed slice for the next revision. Before the first revision the provider knows
/// no issuer, so the request carries the delegation; the owner's signature on it is checked
/// against the stored genesis, and the request is then verified against the key it names.
async fn put_staged(State(cfg): State<Arc<Config>>, Path((id, slot)): Path<(String, String)>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    let slot = ct_common::hex::decode_32(&slot).ok_or_else(|| TopoError::bad("bad_slot", "malformed place name"))?;
    let limit = cfg.limits.slice_bytes * 2 + 16 * 1024;
    let row = admit(&cfg, id, peer, &headers, limit).await?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let signed = Signed::new("PUT", &uri, &headers, held.bytes.clone());
    let limits = cfg.limits.clone();
    heavy(&cfg, move |c| {
        let now = unix_now();
        let input: StageIn = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not {delegation, slice}"))?;
        let bad = |m: &str| TopoError::bad("bad_slice", m.to_string());
        let sealed = ct_common::hex::decode(&input.slice).ok_or_else(|| bad("the slice is not hex"))?;
        if sealed.is_empty() || sealed.len() > limits.slice_bytes {
            return Err(TopoError::bad("slice_too_large", "a slice is above the size limit"));
        }
        let delegation = SignedDelegation::decode(&ct_common::hex::decode(&input.delegation).ok_or_else(|| bad("the delegation is not hex"))?).map_err(|e| TopoError::bad("bad_slice", e.to_string()))?;
        let genesis = Genesis::decode(&row.genesis).map_err(TopoError::internal)?;
        delegation.verify(&genesis, KeyRole::Issuer, now).map_err(|e| TopoError::forbidden("delegation_refused", e.to_string()))?;
        // Only a key of the line in force: after the owner's checkpoint the old epoch stages nothing.
        if delegation.body.epoch < row.epoch {
            return Err(TopoError::forbidden("delegation_refused", "this delegation is of an epoch before the owner's last checkpoint"));
        }
        let req = signed.req();
        let auth = hybrid_auth(&req)?;
        auth.verify(&delegation.body.key, Purpose::Request, "PUT", &req.target, &signed.body, now).map_err(auth_error)?;
        // Only the issuer the chain has accepted last may stage (before a first revision, or
        // after an owner checkpoint, no issuer holds the head and any delegated key of the
        // line in force may). A slice also belongs to the key that staged it, so another key
        // the owner once delegated cannot spoil this key's revision either way.
        let head_issuer = *c.store.chain_state(&row)?.issuer();
        if head_issuer != [0u8; 32] && head_issuer != delegation.body.key.fingerprint() {
            return Err(TopoError::forbidden("not_current_issuer", "only the issuer of the current head stages slices; a new issuer starts after an owner checkpoint"));
        }
        // The issuer is verified: now the topology's budget for staging pays.
        c.rate("stage", &hex(&id.0), limits.stage_per_topology_per_minute, 60)?;
        let e = Expect { kind: SealedKind::Slice, topology: &id, author: Some(&delegation.body.key), object: Some(slot), epoch: None, serial: None };
        check_sealed(&e, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
        c.store.stage(&id, &slot, &delegation.body.key.fingerprint(), &sealed, &auth.key_fingerprint, &auth.nonce, &limits, now)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The owner (or the current issuer) takes everything staged away.
async fn clear_staged(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    owner_side_checked(&cfg, id, Signed::new("DELETE", &uri, &headers, Default::default())).await?;
    blocking(&cfg, move |c| c.store.clear_staged(&id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CheckpointIn {
    checkpoint: String,
}

/// The digest a request announces for its body, if it does (64 lower-case hex digits).
fn body_digest(headers: &HeaderMap) -> Option<[u8; 32]> {
    ct_common::hex::decode_32(headers.get("x-ct-body-sha256")?.to_str().ok()?)
}

/// A place in the owner's lane, if the request is verifiably the owner's: the signature header
/// (which covers method, target, nonce and the body's digest) is checked against the owner key
/// of the topology before any lane place is taken. The check has two places of its own and
/// holds no body; a failed take or check is `None`, and the caller goes the ordinary way.
async fn owner_lane(cfg: &Arc<Config>, id: TopologyId, method: &'static str, uri: &Uri, headers: &HeaderMap, digest: [u8; 32]) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let target = target_of(uri);
    let auth = hybrid_auth(&Req { method, target: String::new(), headers, body: &[] }).ok()?;
    let verify = cfg.lane_verify.clone().try_acquire_owned().ok()?;
    let c2 = cfg.clone();
    let ok = tokio::task::spawn_blocking(move || {
        let _verify = verify;
        let row = c2.store.live_row(&id).ok()?;
        let owner = Genesis::decode(&row.genesis).ok()?.owner;
        auth.verify_with_digest(&owner, Purpose::Request, method, &target, &digest, unix_now()).ok()
    })
    .await
    .ok()
    .flatten()
    .is_some();
    if !ok {
        return None;
    }
    cfg.lane.clone().try_acquire_owned().ok()
}

async fn put_checkpoint(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<Json<Accepted>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.revision_body_bytes;
    // The owner's way out of a stolen issuer key must not wait for the shared pools, which any
    // anonymous client can fill. A request that carries the SHA-256 of its body in
    // `x-ct-body-sha256` and whose signature, checked on that digest, is the owner's takes one
    // of two reserved places before its body is read (own jobs, own bytes, no address budget);
    // nobody without the owner's key can hold one, and the body must then match the signed
    // digest. Any other request, or one that finds the lane busy, goes the ordinary way.
    declared_size(&headers, limit)?;
    let digest = body_digest(&headers);
    let lane = match digest {
        Some(d) => owner_lane(&cfg, id, "PUT", &uri, &headers, d).await,
        None => None,
    };
    let (held, acc) = if let Some(permit) = lane {
        let held = read_body_from(&cfg.lane_bytes, 3, &headers, body, limit).await?;
        if Some(Sha256::digest(&held.bytes).into()) != digest {
            return Err(TopoError::bad("body_digest", "the body is not the one the signature covers"));
        }
        let signed = Signed::new("PUT", &uri, &headers, held.bytes.clone());
        let per_min = cfg.limits.checkpoints_per_topology_per_minute;
        let c2 = cfg.clone();
        let acc = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            checkpoint_work(&c2, id, &signed, per_min)
        })
        .await
        .map_err(|_| TopoError::internal("join"))??;
        (held, acc)
    } else {
        admit(&cfg, id, peer, &headers, limit).await?;
        let held = read_body(&cfg, &headers, body, limit).await?;
        let signed = Signed::new("PUT", &uri, &headers, held.bytes.clone());
        let per_min = cfg.limits.checkpoints_per_topology_per_minute;
        let acc = heavy(&cfg, move |c| checkpoint_work(c, id, &signed, per_min)).await?;
        (held, acc)
    };
    drop(held);
    Ok(Json(Accepted { number: acc.number, head: ct_common::hex::encode(&acc.head), removed: acc.removed }))
}

fn checkpoint_work(c: &Config, id: TopologyId, signed: &Signed, per_min: u32) -> TopoResult<super::store::Accepted> {
    {
        let input: CheckpointIn = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not {checkpoint}"))?;
        let cp = CheckpointBundle::decode(&ct_common::hex::decode(&input.checkpoint).ok_or_else(|| TopoError::bad("bad_checkpoint", "the checkpoint is not hex"))?)
            .map_err(|e| TopoError::bad("bad_checkpoint", e.to_string()))?;
        let req = signed.req();
        let auth = hybrid_auth(&req)?;
        // Its own budget, charged only once the owner's signature holds: neither an anonymous
        // client nor the issuer (who has the revisions' budget) can use it up.
        let key = hex(&id.0);
        c.store.put_checkpoint(&id, &cp, &auth, "PUT", &req.target, &signed.body, unix_now(), &|| c.rate("checkpoint", &key, per_min, 60))
    }
}

#[derive(Deserialize)]
struct LeaseIn {
    lease: String,
    delegation: String,
    issuer_renewal: Option<String>,
}

#[derive(Serialize)]
struct LeaseOut {
    until: u64,
}

async fn put_lease(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, body: Body) -> TopoResult<Json<LeaseOut>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.small_body_bytes;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let bytes = held.bytes.clone();
    let per_min = cfg.limits.revisions_per_topology_per_minute;
    let until = heavy(&cfg, move |c| {
        let input: LeaseIn = serde_json::from_slice(&bytes).map_err(|_| TopoError::bad("bad_body", "the body is not a lease document"))?;
        let bad = |m: &str| TopoError::bad("bad_lease", m.to_string());
        let lease = SignedLease::decode(&ct_common::hex::decode(&input.lease).ok_or_else(|| bad("lease is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?;
        let delegation = SignedDelegation::decode(&ct_common::hex::decode(&input.delegation).ok_or_else(|| bad("delegation is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?;
        let renewal = match &input.issuer_renewal {
            Some(r) => Some(SignedDelegation::decode(&ct_common::hex::decode(r).ok_or_else(|| bad("issuer_renewal is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?),
            None => None,
        };
        // The proof is verified inside `put_lease`; the budget is charged after that.
        let key = hex(&id.0);
        c.store.put_lease(&id, &lease, &delegation, renewal.as_ref(), unix_now(), &|| c.rate("lease", &key, per_min, 60))
    })
    .await?;
    Ok(Json(LeaseOut { until }))
}

// ---------------------------------------------------------------------------- owner side

/// The owner key, or the issuer key of the head's delegation while that delegation is in
/// force, signed this request. The nonce is taken by the caller once the work is known to be allowed.
fn owner_side(row: &TopoRow, req: &Req, now: u64) -> TopoResult<(RequestAuth, HybridPublicKey)> {
    let auth = hybrid_auth(req)?;
    let owner = Genesis::decode(&row.genesis).map_err(TopoError::internal)?.owner;
    if owner.fingerprint() == auth.key_fingerprint {
        auth.verify(&owner, Purpose::Request, req.method, &req.target, req.body, now).map_err(auth_error)?;
        return Ok((auth, owner));
    }
    if let Ok(d) = SignedDelegation::decode(&row.issuer_deleg) {
        if d.body.key.fingerprint() == auth.key_fingerprint && now <= d.body.not_after {
            auth.verify(&d.body.key, Purpose::Request, req.method, &req.target, req.body, now).map_err(auth_error)?;
            return Ok((auth, d.body.key));
        }
    }
    Err(TopoError::forbidden("wrong_key", "this route takes the owner's key or the current issuer's"))
}

/// An owner-side request, verified off the async worker, with its nonce taken. Returns the
/// topology's row, the request's key and that the owner (not the issuer) signed.
async fn owner_side_checked(cfg: &Arc<Config>, id: TopologyId, signed: Signed) -> TopoResult<(TopoRow, HybridPublicKey, bool, Signed)> {
    let row = blocking(cfg, move |c| c.store.live_row(&id)).await?;
    hybrid_auth(&signed.req())?;
    heavy(cfg, move |c| {
        let now = unix_now();
        let (auth, key) = owner_side(&row, &signed.req(), now)?;
        // The key is verified: now its own budget for reading pays (each read also costs a nonce row).
        c.rate("owner-read", &hex(&auth.key_fingerprint), c.limits.owner_reads_per_minute, 60)?;
        let by_owner = Genesis::decode(&row.genesis).map(|g| g.owner.fingerprint() == auth.key_fingerprint).unwrap_or(false);
        c.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now)?;
        Ok((row, key, by_owner, signed))
    })
    .await
}

#[derive(Deserialize)]
struct ClaimIn {
    claim: String,
    /// What the invited agent was handed with its invitation; the provider holds only its hash.
    ticket: String,
}

#[derive(Serialize)]
struct ClaimNo {
    id: i64,
}

const TICKET_DOMAIN: &[u8] = b"ct-topology/2 claim ticket";

/// What the provider stores of a ticket, bound to the topology.
///
/// The provider learns the ticket when a claim arrives. The ticket must therefore be 32 bytes
/// of randomness of its own, or be derived from a one-time code of at least 128 bits by a
/// one-way function under another domain than the key that MACs the claim: a short code could be
/// guessed offline from the ticket, and the MAC key with it. The code never reaches the provider.
pub(super) fn ticket_tag(id: &TopologyId, ticket: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    // Domain, then each part with its length in front: the tag cannot be read two ways.
    let mut h = Sha256::new();
    for part in [TICKET_DOMAIN, &id.0[..], &ticket[..]] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// The door for an invited agent: it must hold a ticket the issuer registered (`invites`), each
/// ticket works once, and a claim is kept for hours, not days. Anyone else is refused before
/// anything is written and before the topology's budget is touched.
async fn post_claim(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, body: Body) -> TopoResult<Json<ClaimNo>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.claim_bytes * 2 + 4096;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let input: ClaimIn = serde_json::from_slice(&held).map_err(|_| TopoError::bad("bad_body", "the body is not {claim, ticket}"))?;
    let sealed = ct_common::hex::decode(&input.claim).ok_or_else(|| TopoError::bad("bad_claim", "the claim is not hex"))?;
    if sealed.is_empty() || sealed.len() > cfg.limits.claim_bytes {
        return Err(TopoError::bad("claim_size", format!("a claim is between 1 and {} bytes", cfg.limits.claim_bytes)));
    }
    let ticket = ct_common::hex::decode_32(&input.ticket).ok_or_else(|| TopoError::bad("bad_ticket", "the ticket is 32 bytes of hex"))?;
    let tag = ticket_tag(&id, &ticket);
    let limits = cfg.limits.clone();
    let claim_max = limits.claims_per_topology_per_minute;
    // The shape of the sealed object, before any database is asked.
    check_sealed(&Expect { kind: SealedKind::Claim, topology: &id, author: None, object: None, epoch: None, serial: None }, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
    let n = blocking(&cfg, move |c| {
        let now = unix_now();
        if !c.store.invite_exists(&id, &tag, now)? {
            return Err(TopoError::forbidden("ticket_required", "a claim needs a ticket the issuer handed out, and each ticket works once"));
        }
        // A ticket is something only an invited agent has: only now does the budget pay.
        c.rate("claim", &hex(&id.0), claim_max, 60)?;
        c.store.add_claim(&id, &tag, &sealed, &limits, now)
    })
    .await?;
    Ok(Json(ClaimNo { id: n }))
}

#[derive(Deserialize)]
struct InvitesIn {
    /// `sha256`-style tags, as `ticket_tag` makes them from the tickets (32 bytes of hex each).
    tags: Vec<String>,
    /// Seconds from now the tickets stay valid (capped at the provider's claim window).
    #[serde(default)]
    valid_secs: u64,
}

#[derive(Serialize)]
struct InvitesOut {
    added: usize,
}

async fn post_invites(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<Json<InvitesOut>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.small_body_bytes;
    admit(&cfg, id, peer, &headers, limit).await?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let signed = Signed::new("POST", &uri, &headers, held.bytes.clone());
    let (_, _, _, signed) = owner_side_checked(&cfg, id, signed).await?;
    let input: InvitesIn = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not {tags, valid_secs}"))?;
    let mut tags = Vec::new();
    for t in &input.tags {
        tags.push(ct_common::hex::decode_32(t).ok_or_else(|| TopoError::bad("bad_ticket", "a tag is 32 bytes of hex"))?);
    }
    if tags.is_empty() || tags.len() > 64 {
        return Err(TopoError::bad("bad_tickets", "between 1 and 64 tags at a time"));
    }
    let now = unix_now();
    let valid = if input.valid_secs == 0 { cfg.limits.claim_retain_secs } else { input.valid_secs.min(7 * 24 * 3600) };
    let limits = cfg.limits.clone();
    let added = blocking(&cfg, move |c| c.store.put_invites(&id, &tags, now + valid, &limits, now)).await?;
    Ok(Json(InvitesOut { added }))
}

#[derive(Deserialize)]
struct Cursor {
    after: Option<i64>,
    since: Option<i64>,
    upto: Option<i64>,
}

#[derive(Serialize)]
struct ClaimsOut {
    claims: Vec<ClaimOut>,
}

#[derive(Serialize)]
struct ClaimOut {
    id: i64,
    claim: String,
}

async fn get_claims(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<Cursor>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<ClaimsOut>> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    owner_side_checked(&cfg, id, Signed::new("GET", &uri, &headers, Default::default())).await?;
    let after = q.after.unwrap_or(0);
    let rows = blocking(&cfg, move |c| c.store.claims_after(&id, after, 64)).await?;
    Ok(Json(ClaimsOut { claims: rows.into_iter().map(|(id, b)| ClaimOut { id, claim: ct_common::hex::encode(&b) }).collect() }))
}

/// The keeper has read the claims up to `upto`: they are deleted, nothing stays that nobody needs.
async fn ack_claims(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<Cursor>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    owner_side_checked(&cfg, id, Signed::new("DELETE", &uri, &headers, Default::default())).await?;
    let upto = q.upto.ok_or_else(|| TopoError::bad("bad_cursor", "upto is the number of the last claim read"))?;
    blocking(&cfg, move |c| c.store.ack_claims(&id, upto)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct ReportsOut {
    reports: Vec<ReportOut>,
}

#[derive(Serialize)]
struct ReportOut {
    seq: i64,
    holder: String,
    at: i64,
    report: String,
}

async fn get_reports(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<Cursor>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<ReportsOut>> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    owner_side_checked(&cfg, id, Signed::new("GET", &uri, &headers, Default::default())).await?;
    let since = q.since.unwrap_or(0);
    let rows = blocking(&cfg, move |c| c.mailbox.since(&id.0, since, 64).map_err(TopoError::internal)).await?;
    Ok(Json(ReportsOut {
        reports: rows.into_iter().map(|s| ReportOut { seq: s.seq, holder: ct_common::hex::encode(&s.holder), at: s.at, report: ct_common::hex::encode(&s.sealed) }).collect(),
    }))
}

#[derive(Serialize, Deserialize)]
struct DraftDoc {
    draft: String,
}

#[derive(Serialize)]
struct DraftOut {
    etag: String,
    draft: String,
}

async fn get_draft(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<DraftOut>> {
    let id = id_of(&id)?;
    cfg.client(peer.map(|c| c.0))?;
    owner_side_checked(&cfg, id, Signed::new("GET", &uri, &headers, Default::default())).await?;
    let d = blocking(&cfg, move |c| c.store.get_draft(&id)).await?;
    match d {
        Some((etag, sealed)) => Ok(Json(DraftOut { etag, draft: ct_common::hex::encode(&sealed) })),
        None => Err(TopoError::new(StatusCode::NOT_FOUND, "no_draft", "no draft")),
    }
}

async fn put_draft(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Body) -> TopoResult<Json<serde_json::Value>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.draft_bytes * 2 + 4096;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    hybrid_auth(&Req { method: "PUT", target: String::new(), headers: &headers, body: &[] })?;
    let held = read_body(&cfg, &headers, body, limit).await?;
    let signed = Signed::new("PUT", &uri, &headers, held.bytes.clone());
    let if_match = headers.get("if-match").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());
    let limits = cfg.limits.clone();
    let etag = heavy(&cfg, move |c| {
        let now = unix_now();
        let row = c.store.live_row(&id)?;
        let req = signed.req();
        let (auth, key) = owner_side(&row, &req, now)?;
        let by_owner = Genesis::decode(&row.genesis).map(|g| g.owner.fingerprint() == auth.key_fingerprint).unwrap_or(false);
        let input: DraftDoc = serde_json::from_slice(&signed.body).map_err(|_| TopoError::bad("bad_body", "the body is not {draft}"))?;
        let sealed = ct_common::hex::decode(&input.draft).ok_or_else(|| TopoError::bad("bad_draft", "the draft is not hex"))?;
        if sealed.is_empty() || sealed.len() > limits.draft_bytes {
            return Err(TopoError::bad("draft_size", format!("a draft is between 1 and {} bytes", limits.draft_bytes)));
        }
        // Signed by the owner or issuer key that signed this request, and made for this topology.
        check_sealed(&Expect { kind: SealedKind::Draft, topology: &id, author: Some(&key), object: None, epoch: None, serial: None }, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
        c.store.put_draft(&id, if_match.as_deref(), &sealed, by_owner, &auth.key_fingerprint, &auth.nonce, &limits, now)
    })
    .await?;
    Ok(Json(serde_json::json!({ "etag": etag })))
}
