//! Enrolment, withdrawal, slices and reports: everything an agent does with its holder key.
//!
//! **Enrolment writes the member row the edge reads.** It does that only in one transaction
//! that re-reads, at the moment of writing: the topology is live, the head has a freshness proof
//! for exactly this head that has not run out, the holder's key is not revoked, and the
//! channel has an unexpired line of the *current* admission list for this holder. A member
//! the last revision took out has no line, so neither a replay of its old request (the nonce)
//! nor a fresh signature of the same key (the line) enrols it again; and an enrolment that was
//! checked before a removing revision cannot be committed after it, because the check and
//! the insert are one transaction on the single writer.
//!
//! The holder is the Ed25519 key of the grant v1 (see the module documentation for why that is not
//! the hybrid key). The grant is a classic grant v1 signed by the topology's grant key (the key the head
//! revision's request named). It has to be for this holder and this channel, in the direction
//! the admission line gives (never both), unexpired, and not outlive its line. The Noise key
//! comes with the holder's own attestation, which the peer checks again.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Uri};
use axum::Json;
use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_common::channel::{verify_member_noise_attestation, verify_stateless, ChannelId, Direction, SignedChannelGrant};
use ct_topology::genesis::TopologyId;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

use super::store::{event, read_row, remove_member_rows, sweep_tx, TopoRow, TopoStore};
use super::{
    check_sealed, declared_size, read_body, holder_auth, holder_nonce_key, unix_now, Config, Expect, HolderProof, Req, SealedKind, TopoError, TopoResult,
};

fn i(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

pub struct EnrolEntry {
    pub channel: [u8; 32],
    pub grant: SignedChannelGrant,
    pub noise: [u8; 32],
    pub attestation: [u8; 64],
}

pub struct SliceOut {
    pub number: u64,
    pub head: [u8; 32],
    pub lease_until: u64,
    pub slice: Option<Vec<u8>>,
}

impl TopoStore {
    /// Has this holder an unexpired line in the current admission list? (Checked before a
    /// nonce costs a row: anyone can sign with a key of their own.)
    pub fn holder_admitted(&self, id: &TopologyId, holder: &[u8; 32], now: u64) -> TopoResult<bool> {
        let conn = self.ch.wrap_reader();
        let live = read_row(&conn, &id.0)?.is_some_and(|r| r.active);
        if !live {
            return Ok(false);
        }
        Ok(conn
            .query_row("SELECT 1 FROM topo2_admissions WHERE topology = ?1 AND holder = ?2 AND expires > ?3 LIMIT 1", params![&id.0[..], &holder[..], i(now)], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Is this holder admitted for this place?
    pub fn slot_admitted(&self, id: &TopologyId, slot: &[u8; 32], holder: &[u8; 32], now: u64) -> TopoResult<bool> {
        let conn = self.ch.wrap_reader();
        let live = read_row(&conn, &id.0)?.is_some_and(|r| r.active);
        if !live {
            return Ok(false);
        }
        Ok(conn
            .query_row(
                "SELECT 1 FROM topo2_admissions WHERE topology = ?1 AND member = ?2 AND holder = ?3 AND expires > ?4 LIMIT 1",
                params![&id.0[..], &slot[..], &holder[..], i(now)],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The sealed part of a place, if the head has a fresh proof and the holder is admitted for the place.
    pub fn slice(&self, id: &TopologyId, slot: &[u8; 32], holder: &[u8; 32], now: u64) -> TopoResult<SliceOut> {
        let conn = self.ch.wrap_reader();
        let row = read_row(&conn, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let admitted = conn
            .query_row(
                "SELECT 1 FROM topo2_admissions WHERE topology = ?1 AND member = ?2 AND holder = ?3 AND expires > ?4 LIMIT 1",
                params![&id.0[..], &slot[..], &holder[..], i(now)],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !admitted {
            return Err(not_admitted());
        }
        if !row.lease_ok(now) {
            return Err(no_proof());
        }
        let slice: Option<Vec<u8>> = conn
            .query_row("SELECT sealed FROM topo2_slices WHERE topology = ?1 AND slot = ?2 AND number = ?3", params![&id.0[..], &slot[..], i(row.head_rev)], |r| r.get(0))
            .optional()?;
        Ok(SliceOut { number: row.head_rev, head: row.head_hash, lease_until: row.lease_until, slice })
    }

    /// Enrol `holder` on the channels of `entries`, all or none.
    pub fn enroll(&self, id: &TopologyId, holder: &[u8; 32], author: &HybridPublicKey, nonce: &[u8; 16], entries: &[EnrolEntry], now: u64) -> TopoResult<usize> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row: TopoRow = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let any = tx
            .query_row("SELECT 1 FROM topo2_admissions WHERE topology = ?1 AND holder = ?2 AND expires > ?3 LIMIT 1", params![&id.0[..], &holder[..], i(now)], |_| Ok(()))
            .optional()?
            .is_some();
        if !any {
            return Err(not_admitted());
        }
        if !super::store::take_nonce_tx(&tx, &holder_nonce_key(holder), nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        if !row.lease_ok(now) {
            return Err(no_proof());
        }
        if tx.query_row("SELECT 1 FROM topo2_revoked WHERE topology = ?1 AND key = ?2", params![&id.0[..], &holder[..]], |_| Ok(())).optional()?.is_some() {
            return Err(TopoError::forbidden("holder_revoked", "this key was revoked in the topology"));
        }
        let grant_key = row.grant_key.ok_or_else(|| TopoError::internal("no grant key"))?;
        sweep_tx(&tx, &id.0, now)?;
        let mut seen = BTreeSet::new();
        for e in entries {
            if !seen.insert(e.channel) {
                return Err(TopoError::bad("duplicate_channel", "one channel twice in a request"));
            }
            let line: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT role, expires FROM topo2_admissions WHERE topology = ?1 AND channel = ?2 AND holder = ?3 AND expires > ?4 ORDER BY role LIMIT 1",
                    params![&id.0[..], &e.channel[..], &holder[..], i(now)],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((role, expires)) = line else {
                return Err(not_admitted().object(ct_common::hex::encode(&e.channel)));
            };
            let want = if role == 1 { Direction::Initiate } else { Direction::Accept };
            let g = &e.grant.grant;
            if g.holder != *holder || g.channel.0 != e.channel || g.direction != want || g.delegable {
                return Err(TopoError::forbidden("grant_mismatch", "the grant is not for this holder, this channel and the direction of its admission line").object(ct_common::hex::encode(&e.channel)));
            }
            if verify_stateless(&grant_key, &e.grant, now).is_err() {
                return Err(TopoError::forbidden("grant_invalid", "the grant is not signed by the topology's grant key, or has run out").object(ct_common::hex::encode(&e.channel)));
            }
            if g.expires_at > expires as u64 {
                return Err(TopoError::forbidden("grant_outlives_admission", "the grant runs longer than its admission line").object(ct_common::hex::encode(&e.channel)));
            }
            if tx
                .query_row("SELECT 1 FROM channel_grant_revocations WHERE channel = ?1 AND grant_digest = ?2", params![&e.channel[..], &e.grant.digest()[..]], |_| Ok(()))
                .optional()?
                .is_some()
            {
                return Err(TopoError::forbidden("grant_revoked", "this grant was revoked"));
            }
            if !verify_member_noise_attestation(&ChannelId(e.channel), holder, &e.noise, &e.attestation) {
                return Err(TopoError::forbidden("bad_attestation", "the Noise key is not attested by the holder key").object(ct_common::hex::encode(&e.channel)));
            }
        }
        for e in entries {
            tx.execute(
                "INSERT OR REPLACE INTO channel_members (channel, holder, noise_pubkey, noise_attestation) VALUES (?1, ?2, ?3, ?4)",
                params![&e.channel[..], &holder[..], &e.noise[..], &e.attestation[..]],
            )?;
            tx.execute("DELETE FROM channel_removed_members WHERE channel = ?1 AND holder = ?2", params![&e.channel[..], &holder[..]])?;
            tx.execute(
                "INSERT OR REPLACE INTO topo2_slots (topology, channel, holder, grant_digest, grant_expires, enrolled_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&id.0[..], &e.channel[..], &holder[..], &e.grant.digest()[..], i(e.grant.grant.expires_at), i(now)],
            )?;
        }
        tx.execute("INSERT OR REPLACE INTO topo2_authors (topology, holder, key) VALUES (?1, ?2, ?3)", params![&id.0[..], &holder[..], author.encode()])?;
        event(&tx, &id.0, "enrolled", row.head_rev, now)?;
        tx.commit()?;
        Ok(entries.len())
    }

    /// The holder leaves: its members rows go, its grants are revoked, nothing can bring it back
    /// but its own new signed enrolment while a line of the list still names it.
    pub fn withdraw(&self, id: &TopologyId, holder: &[u8; 32], nonce: &[u8; 16], now: u64) -> TopoResult<usize> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let any = tx
            .query_row("SELECT 1 FROM topo2_admissions WHERE topology = ?1 AND holder = ?2 LIMIT 1", params![&id.0[..], &holder[..]], |_| Ok(()))
            .optional()?
            .is_some();
        if !any {
            return Err(not_admitted());
        }
        if !super::store::take_nonce_tx(&tx, &holder_nonce_key(holder), nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        let mut q = tx.prepare("SELECT channel FROM topo2_channels WHERE topology = ?1")?;
        let channels: Vec<Vec<u8>> = q.query_map(params![&id.0[..]], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        drop(q);
        let mut n = 0;
        for c in channels {
            let Ok(c) = <[u8; 32]>::try_from(c.as_slice()) else { continue };
            let is_member = tx.query_row("SELECT 1 FROM channel_members WHERE channel = ?1 AND holder = ?2", params![&c[..], &holder[..]], |_| Ok(())).optional()?.is_some();
            if is_member {
                remove_member_rows(&tx, &c, holder, i(now))?;
                n += 1;
            }
            tx.execute("DELETE FROM topo2_slots WHERE topology = ?1 AND channel = ?2 AND holder = ?3", params![&id.0[..], &c[..], &holder[..]])?;
        }
        tx.execute("DELETE FROM topo2_authors WHERE topology = ?1 AND holder = ?2", params![&id.0[..], &holder[..]])?;
        event(&tx, &id.0, "withdrawn", row.head_rev, now)?;
        tx.commit()?;
        Ok(n)
    }
}

fn not_admitted() -> TopoError {
    TopoError::forbidden("not_admitted", "no line of the current admission list names this holder here")
}

fn no_proof() -> TopoError {
    TopoError::conflict("no_fresh_proof", "the head has no freshness proof that has not run out").action("the keeper has to sign a freshness proof for the current head")
}

// ------------------------------------------------------------------------------ handlers

pub(super) fn id_of(hex: &str) -> TopoResult<TopologyId> {
    ct_common::hex::decode_32(hex).map(TopologyId).ok_or_else(|| TopoError::bad("bad_id", "malformed topology id"))
}

pub(super) fn target_of(uri: &Uri) -> String {
    uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| uri.path().to_string())
}

/// Run a store call off the async workers, on a bounded pool: over the bound the request is
/// refused at once (503), nothing queues behind it.
pub(super) async fn blocking<T: Send + 'static>(cfg: &Arc<Config>, f: impl FnOnce(&Config) -> TopoResult<T> + Send + 'static) -> TopoResult<T> {
    let permit = cfg.work.clone().try_acquire_owned().map_err(|_| TopoError::busy())?;
    let cfg = cfg.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(&cfg)
    })
    .await
    .map_err(|_| TopoError::internal("join"))?
}

/// The same for work that verifies hybrid signatures or replays a chain: a smaller pool, since
/// each job costs milliseconds of CPU, and a failed take is a 503 as well.
pub(super) async fn heavy<T: Send + 'static>(cfg: &Arc<Config>, f: impl FnOnce(&Config) -> TopoResult<T> + Send + 'static) -> TopoResult<T> {
    let permit = cfg.heavy.clone().try_acquire_owned().map_err(|_| TopoError::busy())?;
    blocking(cfg, move |c| {
        let _permit = permit;
        f(c)
    })
    .await
}

/// Verify the holder's signed request: parse, window, signature. The nonce is the caller's, after admission.
fn holder_of_request(headers: &HeaderMap, method: &str, uri: &Uri, body: &[u8]) -> TopoResult<HolderProof> {
    let req = Req { method, target: target_of(uri), headers, body };
    holder_auth(&req, unix_now())
}

#[derive(Deserialize)]
struct EntryIn {
    channel: String,
    grant: String,
    noise_pubkey: String,
    noise_attestation: String,
}

#[derive(Deserialize)]
struct EnrollIn {
    /// The hybrid public key (hex) the holder signs its sealed reports with. It is inside the
    /// body the holder's request signature covers, so the holder vouches for it.
    author_key: String,
    entries: Vec<EntryIn>,
}

#[derive(Serialize)]
pub(super) struct Count {
    n: usize,
}

pub(super) async fn enroll_route(
    State(cfg): State<Arc<Config>>,
    Path(id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Body,
) -> TopoResult<Json<Count>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.small_body_bytes;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let body = read_body(&cfg, &headers, body, limit).await?;
    let proof = holder_of_request(&headers, "POST", &uri, &body)?;
    cfg.rate("holder", &ct_common::hex::encode(&proof.holder), cfg.limits.holder_per_minute, 60)?;
    let input: EnrollIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not the enrolment document"))?;
    if input.entries.is_empty() || input.entries.len() > cfg.limits.entries_per_enrol {
        return Err(TopoError::bad("bad_entries", format!("between 1 and {} entries", cfg.limits.entries_per_enrol)));
    }
    let author = ct_common::hex::decode(&input.author_key).and_then(|b| HybridPublicKey::decode(&b).ok()).ok_or_else(|| TopoError::bad("bad_author_key", "author_key is not a hybrid public key"))?;
    let mut entries = Vec::new();
    for e in &input.entries {
        let bad = |m: &str| TopoError::bad("bad_entry", m.to_string());
        let grant = ct_common::hex::decode(&e.grant).ok_or_else(|| bad("grant is not hex"))?;
        entries.push(EnrolEntry {
            channel: ct_common::hex::decode_32(&e.channel).ok_or_else(|| bad("channel is not 32 bytes of hex"))?,
            grant: SignedChannelGrant::decode(&grant).map_err(|_| bad("grant is not a grant"))?,
            noise: ct_common::hex::decode_32(&e.noise_pubkey).ok_or_else(|| bad("noise_pubkey is not 32 bytes of hex"))?,
            attestation: ct_common::hex::decode_array(&e.noise_attestation).ok_or_else(|| bad("noise_attestation is not 64 bytes of hex"))?,
        });
    }
    let n = blocking(&cfg, move |c| c.store.enroll(&id, &proof.holder, &author, &proof.nonce, &entries, unix_now())).await?;
    Ok(Json(Count { n }))
}

pub(super) async fn withdraw_route(
    State(cfg): State<Arc<Config>>,
    Path(id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Body,
) -> TopoResult<Json<Count>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.small_body_bytes;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let body = read_body(&cfg, &headers, body, limit).await?;
    let proof = holder_of_request(&headers, "POST", &uri, &body)?;
    cfg.rate("holder", &ct_common::hex::encode(&proof.holder), cfg.limits.holder_per_minute, 60)?;
    let n = blocking(&cfg, move |c| c.store.withdraw(&id, &proof.holder, &proof.nonce, unix_now())).await?;
    Ok(Json(Count { n }))
}

#[derive(Deserialize)]
pub(super) struct AfterQuery {
    after: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct SliceResp {
    number: u64,
    head: String,
    lease_until: u64,
    slice: Option<String>,
}

pub(super) async fn slice_route(
    State(cfg): State<Arc<Config>>,
    Path((id, slot)): Path<(String, String)>,
    Query(q): Query<AfterQuery>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
) -> TopoResult<Json<SliceResp>> {
    let id = id_of(&id)?;
    let slot = ct_common::hex::decode_32(&slot).ok_or_else(|| TopoError::bad("bad_slot", "malformed place name"))?;
    cfg.client(peer.map(|c| c.0))?;
    let proof = holder_of_request(&headers, "GET", &uri, &[])?;
    cfg.rate("holder", &ct_common::hex::encode(&proof.holder), cfg.limits.holder_per_minute, 60)?;
    let holder = proof.holder;
    // Admission first: only a holder of the place costs a nonce row.
    let admitted = blocking(&cfg, move |c| c.store.slot_admitted(&id, &slot, &holder, unix_now())).await?;
    if !admitted {
        return Err(not_admitted());
    }
    let nonce = proof.nonce;
    blocking(&cfg, move |c| c.store.take_nonce_checked(&holder_nonce_key(&holder), &nonce, unix_now())).await?;
    let started = std::time::Instant::now();
    let _slot_guard = if q.after.is_some() { super::PollerSlot::take(&cfg) } else { None };
    loop {
        let row = blocking(&cfg, move |c| c.store.live_row(&id)).await?;
        let moved = q.after.is_none_or(|a| row.head_rev > a);
        let waiting = _slot_guard.is_some() && started.elapsed().as_secs() < cfg.limits.long_poll_secs;
        if moved || !waiting {
            let out = blocking(&cfg, move |c| c.store.slice(&id, &slot, &holder, unix_now())).await?;
            return Ok(Json(SliceResp { number: out.number, head: ct_common::hex::encode(&out.head), lease_until: out.lease_until, slice: out.slice.map(|s| ct_common::hex::encode(&s)) }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[derive(Deserialize)]
struct ReportIn {
    report: String,
}

#[derive(Serialize)]
pub(super) struct Seq {
    seq: i64,
}

pub(super) async fn report_post(
    State(cfg): State<Arc<Config>>,
    Path(id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Body,
) -> TopoResult<Json<Seq>> {
    let id = id_of(&id)?;
    let limit = cfg.limits.report_bytes * 2 + 4096;
    declared_size(&headers, limit)?;
    cfg.client(peer.map(|c| c.0))?;
    blocking(&cfg, move |c| c.store.live_row(&id)).await?;
    let body = read_body(&cfg, &headers, body, limit).await?;
    let proof = holder_of_request(&headers, "POST", &uri, &body)?;
    cfg.rate("holder", &ct_common::hex::encode(&proof.holder), cfg.limits.holder_per_minute, 60)?;
    let holder = proof.holder;
    if !blocking(&cfg, move |c| c.store.holder_admitted(&id, &holder, unix_now())).await? {
        return Err(not_admitted());
    }
    let input: ReportIn = serde_json::from_slice(&body).map_err(|_| TopoError::bad("bad_body", "the body is not a report"))?;
    let sealed = ct_common::hex::decode(&input.report).ok_or_else(|| TopoError::bad("bad_report", "the report is not hex"))?;
    if sealed.is_empty() || sealed.len() > cfg.limits.report_bytes {
        return Err(TopoError::bad("report_size", format!("a report is between 1 and {} bytes", cfg.limits.report_bytes)));
    }
    // The author is the hybrid key the holder gave in its signed enrolment.
    let key = blocking(&cfg, move |c| c.store.author_key(&id, &holder)).await?.ok_or_else(|| TopoError::forbidden("no_author_key", "this holder gave no key for sealed reports"))?;
    check_sealed(&Expect { kind: SealedKind::Report, topology: &id, author: Some(&key), object: None, epoch: None, serial: None }, &sealed).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
    let nonce = proof.nonce;
    blocking(&cfg, move |c| c.store.take_nonce_checked(&holder_nonce_key(&holder), &nonce, unix_now())).await?;
    let limits = cfg.limits.clone();
    let seq = blocking(&cfg, move |c| {
        c.mailbox.put(&id.0, &holder, &sealed, i(unix_now()), limits.reports_per_holder, limits.reports_per_topology).map_err(TopoError::internal)
    })
    .await?;
    Ok(Json(Seq { seq }))
}
