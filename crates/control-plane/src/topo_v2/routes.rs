//! The routes of format 2 (see the module documentation of `topo_v2` for what each proves).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_common::ctwrap::request::{Purpose, RequestAuth};
use ct_topology::genesis::{Genesis, SignedDelegation, TopologyId};
use ct_topology::lease::SignedLease;
use ct_topology::revision::{Bundle, CheckpointBundle};
use serde::{Deserialize, Serialize};

use super::enroll::{blocking, enroll_route, id_of, report_post, slice_route, target_of, withdraw_route};
use super::store::{RevisionIn, TopoRow};
use super::{auth_error, check_sealed, client_key, hybrid_auth, unix_now, Config, Expect, Req, SealedKind, TopoError, TopoResult, SCHEMA_VERSION};

pub(super) fn router(cfg: Arc<Config>) -> Router {
    let small = DefaultBodyLimit::max(cfg.limits.small_body_bytes);
    let revision = DefaultBodyLimit::max(cfg.limits.revision_body_bytes);
    let draft = DefaultBodyLimit::max(cfg.limits.draft_bytes * 2 + 4096);
    Router::new()
        .route("/me/topology/v2", post(create).layer(small))
        .route("/me/topology/v2/:id", axum::routing::delete(delete_topology))
        .route("/topology/v2/capabilities", get(capabilities))
        .route("/topology/v2/:id/head", get(head))
        .route("/topology/v2/:id/revisions", put(put_revision).layer(revision))
        .route("/topology/v2/:id/checkpoint", put(put_checkpoint).layer(DefaultBodyLimit::max(cfg.limits.revision_body_bytes)))
        .route("/topology/v2/:id/lease", put(put_lease).layer(small))
        .route("/topology/v2/:id/slices/:slot", get(slice_route))
        .route("/topology/v2/:id/claims", post(post_claim).layer(small).get(get_claims))
        .route("/topology/v2/:id/enroll", post(enroll_route).layer(small))
        .route("/topology/v2/:id/reports", post(report_post).layer(small).get(get_reports))
        .route("/topology/v2/:id/withdraw", post(withdraw_route).layer(small))
        .route("/topology/v2/:id/draft", put(put_draft).layer(draft).get(get_draft))
        .with_state(cfg)
}

#[derive(Serialize)]
struct Caps<'a> {
    format: &'static str,
    schema: i64,
    limits: &'a super::Limits,
}

async fn capabilities(State(cfg): State<Arc<Config>>, peer: Option<ConnectInfo<SocketAddr>>) -> TopoResult<Json<serde_json::Value>> {
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    let caps = Caps { format: "ct-topology/2", schema: SCHEMA_VERSION, limits: &cfg.limits };
    Ok(Json(serde_json::to_value(caps).map_err(TopoError::internal)?))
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

async fn create(State(cfg): State<Arc<Config>>, peer: Option<ConnectInfo<SocketAddr>>, headers: HeaderMap, uri: Uri, body: Bytes) -> TopoResult<Json<Created>> {
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    let input: CreateIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not {genesis}"))?;
    let genesis_bytes = ct_common::hex::decode(&input.genesis).ok_or_else(|| TopoError::bad("bad_genesis", "genesis is not hex"))?;
    let genesis = Genesis::decode(&genesis_bytes).map_err(|e| TopoError::bad("bad_genesis", e.to_string()))?;
    let now = unix_now();
    let req = Req { method: "POST", target: target_of(&uri), headers: &headers, body: &body };
    let auth = hybrid_auth(&req)?;
    auth.verify(&genesis.owner, Purpose::Request, "POST", &req.target, &body, now).map_err(auth_error)?;
    // The login says which account the topology counts against; it is not enough by itself.
    let subject = crate::service::subject_of_channel(&cfg.session_key, &cfg.verifier, &headers).map_err(|(s, m)| TopoError::new(s, "login_required", m))?;
    cfg.rate("create", &subject, cfg.limits.create_per_account_per_hour, 3600)?;
    let max = cfg.limits.topologies_per_account;
    let id = blocking(&cfg, move |c| {
        c.store.take_nonce_checked(&auth.key_fingerprint, &auth.nonce, now)?;
        c.store.create(&subject, &genesis_bytes, max, now)
    })
    .await?;
    Ok(Json(Created { id: ct_common::hex::encode(&id.0) }))
}

async fn delete_topology(State(cfg): State<Arc<Config>>, Path(id): Path<String>, headers: HeaderMap) -> TopoResult<StatusCode> {
    let id = id_of(&id)?;
    let subject = crate::service::subject_of_channel(&cfg.session_key, &cfg.verifier, &headers).map_err(|(s, m)| TopoError::new(s, "login_required", m))?;
    cfg.rate("delete", &subject, cfg.limits.create_per_account_per_hour, 3600)?;
    blocking(&cfg, move |c| {
        c.store.delete(&id, &subject, unix_now())?;
        c.mailbox.forget(&id.0).map_err(TopoError::internal)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
    fresh: bool,
    lease_until: u64,
}

async fn head(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>) -> TopoResult<Json<HeadResp>> {
    let id = id_of(&id)?;
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    let now = unix_now();
    let row = blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let issuer = SignedDelegation::decode(&row.issuer_deleg).ok().map(|d| ct_common::hex::encode(&d.body.key.fingerprint()));
    let fresh = row.lease_ok(now);
    Ok(Json(HeadResp {
        topology: ct_common::hex::encode(&row.id),
        state: "active",
        epoch: row.epoch,
        number: row.head_rev,
        head: ct_common::hex::encode(&row.head_hash),
        genesis: ct_common::hex::encode(&row.genesis),
        issuer,
        fresh,
        lease_until: if fresh { row.lease_until } else { 0 },
    }))
}

// ---------------------------------------------------------------------------- revisions

#[derive(Deserialize)]
struct SliceIn {
    slot: String,
    sealed: String,
}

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
    slices: Vec<SliceIn>,
    #[serde(default)]
    channel_proofs: Vec<ProofIn>,
}

#[derive(Serialize)]
struct Accepted {
    number: u64,
    head: String,
    removed: usize,
}

async fn put_revision(
    State(cfg): State<Arc<Config>>,
    Path(id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> TopoResult<Json<Accepted>> {
    let id = id_of(&id)?;
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    cfg.rate("revision", &ct_common::hex::encode(&id.0), cfg.limits.revisions_per_topology_per_minute, 60)?;
    let input: RevisionBodyIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not a revision document"))?;
    let bad = |m: &str| TopoError::bad("bad_revision", m.to_string());
    let bundle = Bundle::decode(&ct_common::hex::decode(&input.bundle).ok_or_else(|| bad("bundle is not hex"))?).map_err(|e| TopoError::bad("bad_revision", e.to_string()))?;
    let grant_key = ct_common::hex::decode_32(&input.grant_key).ok_or_else(|| bad("grant_key is not 32 bytes of hex"))?;
    let mut slices = Vec::new();
    for s in &input.slices {
        let slot = ct_common::hex::decode_32(&s.slot).ok_or_else(|| bad("slot is not 32 bytes of hex"))?;
        let sealed = ct_common::hex::decode(&s.sealed).ok_or_else(|| bad("sealed is not hex"))?;
        slices.push((slot, sealed));
    }
    let mut proofs = std::collections::BTreeMap::new();
    for p in &input.channel_proofs {
        let c = ct_common::hex::decode_32(&p.channel).ok_or_else(|| bad("proof channel is not 32 bytes of hex"))?;
        let k = ct_common::hex::decode_32(&p.key).ok_or_else(|| bad("proof key is not 32 bytes of hex"))?;
        proofs.insert(c, k);
    }
    let req = Req { method: "PUT", target: target_of(&uri), headers: &headers, body: &body };
    let auth = hybrid_auth(&req)?;
    let target = req.target.clone();
    let limits = cfg.limits.clone();
    let inn = RevisionIn { bundle, grant_key, slices, proofs };
    let acc = blocking(&cfg, move |c| c.store.put_revision(&id, &inn, &auth, "PUT", &target, &body, unix_now(), &limits)).await?;
    Ok(Json(Accepted { number: acc.number, head: ct_common::hex::encode(&acc.head), removed: acc.removed }))
}

#[derive(Deserialize)]
struct CheckpointIn {
    checkpoint: String,
}

async fn put_checkpoint(
    State(cfg): State<Arc<Config>>,
    Path(id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> TopoResult<Json<Accepted>> {
    let id = id_of(&id)?;
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    cfg.rate("revision", &ct_common::hex::encode(&id.0), cfg.limits.revisions_per_topology_per_minute, 60)?;
    let input: CheckpointIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not {checkpoint}"))?;
    let cp = CheckpointBundle::decode(&ct_common::hex::decode(&input.checkpoint).ok_or_else(|| TopoError::bad("bad_checkpoint", "the checkpoint is not hex"))?)
        .map_err(|e| TopoError::bad("bad_checkpoint", e.to_string()))?;
    let req = Req { method: "PUT", target: target_of(&uri), headers: &headers, body: &body };
    let auth = hybrid_auth(&req)?;
    let target = req.target.clone();
    let acc = blocking(&cfg, move |c| c.store.put_checkpoint(&id, &cp, &auth, "PUT", &target, &body, unix_now())).await?;
    Ok(Json(Accepted { number: acc.number, head: ct_common::hex::encode(&acc.head), removed: acc.removed }))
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

async fn put_lease(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, body: Bytes) -> TopoResult<Json<LeaseOut>> {
    let id = id_of(&id)?;
    cfg.rate("public-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    cfg.rate("revision", &ct_common::hex::encode(&id.0), cfg.limits.revisions_per_topology_per_minute, 60)?;
    let input: LeaseIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not a lease document"))?;
    let bad = |m: &str| TopoError::bad("bad_lease", m.to_string());
    let lease = SignedLease::decode(&ct_common::hex::decode(&input.lease).ok_or_else(|| bad("lease is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?;
    let delegation = SignedDelegation::decode(&ct_common::hex::decode(&input.delegation).ok_or_else(|| bad("delegation is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?;
    let renewal = match &input.issuer_renewal {
        Some(r) => Some(SignedDelegation::decode(&ct_common::hex::decode(r).ok_or_else(|| bad("issuer_renewal is not hex"))?).map_err(|e| TopoError::bad("bad_lease", e.to_string()))?),
        None => None,
    };
    let until = blocking(&cfg, move |c| c.store.put_lease(&id, &lease, &delegation, renewal.as_ref(), unix_now())).await?;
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

async fn owner_side_checked(cfg: &Arc<Config>, id: TopologyId, req: &Req<'_>) -> TopoResult<RequestAuth> {
    let now = unix_now();
    let row = blocking(cfg, move |c| c.store.live_row(&id)).await?;
    let (auth, _) = owner_side(&row, req, now)?;
    let (fp, nonce) = (auth.key_fingerprint, auth.nonce);
    blocking(cfg, move |c| c.store.take_nonce_checked(&fp, &nonce, now)).await?;
    Ok(auth)
}

#[derive(Deserialize)]
struct ClaimIn {
    claim: String,
}

#[derive(Serialize)]
struct ClaimNo {
    id: i64,
}

/// The open door: no proof, bounded by size, by count and by rate.
async fn post_claim(State(cfg): State<Arc<Config>>, Path(id): Path<String>, peer: Option<ConnectInfo<SocketAddr>>, body: Bytes) -> TopoResult<Json<ClaimNo>> {
    let id = id_of(&id)?;
    cfg.rate("claim-ip", &client_key(peer.map(|c| c.0)), cfg.limits.public_per_minute, 60)?;
    cfg.rate("claim", &ct_common::hex::encode(&id.0), cfg.limits.claims_per_topology_per_minute, 60)?;
    let input: ClaimIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not {claim}"))?;
    let sealed = ct_common::hex::decode(&input.claim).ok_or_else(|| TopoError::bad("bad_claim", "the claim is not hex"))?;
    if sealed.is_empty() || sealed.len() > cfg.limits.claim_bytes {
        return Err(TopoError::bad("claim_size", format!("a claim is between 1 and {} bytes", cfg.limits.claim_bytes)));
    }
    check_sealed(&Expect { kind: SealedKind::Claim, topology: &id, author: None, object: None, epoch: None, serial: None }, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
    let max = cfg.limits.claims_pending;
    let n = blocking(&cfg, move |c| c.store.add_claim(&id, &sealed, max, unix_now())).await?;
    Ok(Json(ClaimNo { id: n }))
}

#[derive(Deserialize)]
struct Cursor {
    after: Option<i64>,
    since: Option<i64>,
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

async fn get_claims(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<Cursor>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<ClaimsOut>> {
    let id = id_of(&id)?;
    let req = Req { method: "GET", target: target_of(&uri), headers: &headers, body: &[] };
    owner_side_checked(&cfg, id, &req).await?;
    let after = q.after.unwrap_or(0);
    let rows = blocking(&cfg, move |c| c.store.claims_after(&id, after, 64)).await?;
    Ok(Json(ClaimsOut { claims: rows.into_iter().map(|(id, b)| ClaimOut { id, claim: ct_common::hex::encode(&b) }).collect() }))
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

async fn get_reports(State(cfg): State<Arc<Config>>, Path(id): Path<String>, Query(q): Query<Cursor>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<ReportsOut>> {
    let id = id_of(&id)?;
    let req = Req { method: "GET", target: target_of(&uri), headers: &headers, body: &[] };
    owner_side_checked(&cfg, id, &req).await?;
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

async fn get_draft(State(cfg): State<Arc<Config>>, Path(id): Path<String>, headers: HeaderMap, uri: Uri) -> TopoResult<Json<DraftOut>> {
    let id = id_of(&id)?;
    let req = Req { method: "GET", target: target_of(&uri), headers: &headers, body: &[] };
    owner_side_checked(&cfg, id, &req).await?;
    let d = blocking(&cfg, move |c| c.store.get_draft(&id)).await?;
    match d {
        Some((etag, sealed)) => Ok(Json(DraftOut { etag, draft: ct_common::hex::encode(&sealed) })),
        None => Err(TopoError::new(StatusCode::NOT_FOUND, "no_draft", "no draft")),
    }
}

async fn put_draft(State(cfg): State<Arc<Config>>, Path(id): Path<String>, headers: HeaderMap, uri: Uri, body: Bytes) -> TopoResult<Json<serde_json::Value>> {
    let id = id_of(&id)?;
    let input: DraftDoc = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not {draft}"))?;
    let sealed = ct_common::hex::decode(&input.draft).ok_or_else(|| TopoError::bad("bad_draft", "the draft is not hex"))?;
    if sealed.is_empty() || sealed.len() > cfg.limits.draft_bytes {
        return Err(TopoError::bad("draft_size", format!("a draft is between 1 and {} bytes", cfg.limits.draft_bytes)));
    }
    let req = Req { method: "PUT", target: target_of(&uri), headers: &headers, body: &body };
    let now = unix_now();
    let row = blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let (auth, key) = owner_side(&row, &req, now)?;
    // Signed by the owner or issuer key that signed this request, and made for this topology.
    check_sealed(&Expect { kind: SealedKind::Draft, topology: &id, author: Some(&key), object: None, epoch: None, serial: None }, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
    let if_match = headers.get("if-match").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());
    let (fp, nonce) = (auth.key_fingerprint, auth.nonce);
    let etag = blocking(&cfg, move |c| c.store.put_draft(&id, if_match.as_deref(), &sealed, &fp, &nonce, now)).await?;
    Ok(Json(serde_json::json!({ "etag": etag })))
}
