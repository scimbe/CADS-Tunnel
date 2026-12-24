//! Storage of signed topologies: the tables, the replay of a chain, and the one transaction
//! in which the head moves.
//!
//! **Tables only come in** (`CREATE TABLE IF NOT EXISTS`, no column added to an existing
//! table, no existing row rewritten). An older image ignores them; its channel rows keep
//! working, and what this module wrote into `channels` and `channel_members` is read by it as
//! it reads any other row. `schema_meta` says which reader a database needs: a build that
//! finds `min_reader` above its own version mounts no route.
//!
//! **One winner.** A writer decides on a state it rebuilt (or took from the cache) and then
//! compares-and-sets inside an immediate transaction: the head it built on must still be the
//! head in the row, and `topo2_log` has a unique index on `(topology, number)` for revisions
//! as a second wall. Whoever loses gets `409 stale_head` and nothing was written.
//!
//! **State is never stored, only the chain.** `ChainState` has no decoder; it is rebuilt from
//! the genesis, the latest owner checkpoint and the revisions after it, with the crate's own
//! `accept`. A checkpoint ends the replay at its place and lets the rows before it go.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use ct_common::ctwrap::request::RequestAuth;
use ct_topology::compile::Role;
use ct_topology::genesis::{Genesis, SignedDelegation, TopologyId};
use ct_topology::lease::{verify_lease, SignedLease};
use ct_topology::revision::{accept, apply_checkpoint_with, ref_of, AdmissionRecord, Bundle, ChainError, ChainState, CheckpointBundle};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::{check_sealed, Expect, Limits, SealedKind, TopoError, TopoResult, SCHEMA_VERSION};
use crate::storage::SqliteChannelStore;

/// A time far ahead of every signed time, for replays: the stored chain was accepted once
/// already, and `accept` only uses its `now` for "dated in the future".
const REPLAY_NOW: u64 = u64::MAX / 4;
/// Nonces are kept this long (a timestamp may be `MAX_SKEW_SECS` ahead, so twice the window).
const NONCE_RETAIN_SECS: u64 = 600;
/// Channel states a head's cache holds before it is cleared.
const CACHE_MAX: usize = 512;
const EVENTS_KEPT: i64 = 500;

pub(super) use super::purge::CHANNEL_DEPENDENT_TABLES;

pub type Wanted = BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>;

/// One item of a page of the chain: a revision bundle or the owner's checkpoint, as stored.
pub struct ChainItem {
    pub kind: &'static str,
    pub number: u64,
    pub bytes: Vec<u8>,
}

pub struct ChainPage {
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
    pub items: Vec<ChainItem>,
    pub more: bool,
}

/// The signed freshness proof for the head, as it was verified when it was stored.
pub struct StoredLease {
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
    pub until: u64,
    pub lease: Vec<u8>,
    pub delegation: Vec<u8>,
    pub renewal: Option<Vec<u8>>,
}

/// One topology as stored.
#[derive(Clone, Debug)]
pub struct TopoRow {
    pub id: [u8; 32],
    pub owner: String,
    pub genesis: Vec<u8>,
    pub epoch: u64,
    pub head_rev: u64,
    pub head_hash: [u8; 32],
    pub active: bool,
    pub grant_key: Option<[u8; 32]>,
    /// The encoded delegation of the key that signed the head (empty at number 0 and after a checkpoint).
    pub issuer_deleg: Vec<u8>,
    pub lease_head: Option<[u8; 32]>,
    pub lease_until: u64,
}

impl TopoRow {
    /// A freshness proof for exactly the current head, not yet run out. Without it nothing is
    /// enrolled and no slice is delivered; removals never wait for it.
    pub fn lease_ok(&self, now: u64) -> bool {
        self.active && self.head_rev > 0 && self.lease_head == Some(self.head_hash) && self.lease_until > now
    }
}

pub struct TopoStore {
    pub(super) ch: Arc<SqliteChannelStore>,
    cache: Mutex<HashMap<[u8; 32], ChainState>>,
}

/// What a revision did.
#[derive(Debug)]
pub struct Accepted {
    pub number: u64,
    pub head: [u8; 32],
    pub removed: usize,
}

/// Everything the revision route hands over once the request has been parsed.
pub struct RevisionIn {
    pub bundle: Bundle,
    pub grant_key: [u8; 32],
    /// `channel -> name key`: the proof that the issuer's side made the channel's id.
    pub proofs: BTreeMap<[u8; 32], [u8; 32]>,
}

pub use super::purge::owner_tag;

fn i(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

fn u(v: i64) -> u64 {
    v.max(0) as u64
}

fn arr32(v: Vec<u8>) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(v.as_slice()).ok()
}

fn col32_arg(tx: &Connection, sql: &str, v: i64) -> rusqlite::Result<Vec<[u8; 32]>> {
    let mut q = tx.prepare(sql)?;
    let rows = q.query_map(params![v], |r| r.get::<_, Vec<u8>>(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().filter_map(arr32).collect())
}

pub(super) fn staged_generation(conn: &Connection, id: &[u8; 32], author: &[u8; 32]) -> rusqlite::Result<i64> {
    Ok(conn.query_row("SELECT gen FROM topo2_staged_gen WHERE topology = ?1 AND author = ?2", params![&id[..], &author[..]], |r| r.get(0)).optional()?.unwrap_or(0))
}

/// What the account's topologies hold in the database: the chain, the slices (head and staged),
/// the draft and the unread claims, in bytes. A coarse sum that stops one account from filling
/// the disk of a shared service.
pub(super) fn account_bytes(conn: &Connection, owner: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT \
           COALESCE((SELECT SUM(LENGTH(l.bytes)) FROM topo2_log l JOIN topo2 t ON t.id = l.topology WHERE t.owner = ?1), 0) + \
           COALESCE((SELECT SUM(LENGTH(l.sealed)) FROM topo2_slices l JOIN topo2 t ON t.id = l.topology WHERE t.owner = ?1), 0) + \
           COALESCE((SELECT SUM(LENGTH(l.sealed)) FROM topo2_staged l JOIN topo2 t ON t.id = l.topology WHERE t.owner = ?1), 0) + \
           COALESCE((SELECT SUM(LENGTH(l.sealed)) FROM topo2_drafts l JOIN topo2 t ON t.id = l.topology WHERE t.owner = ?1), 0) + \
           COALESCE((SELECT SUM(LENGTH(l.sealed)) FROM topo2_claims l JOIN topo2 t ON t.id = l.topology WHERE t.owner = ?1), 0)",
        params![owner],
        |r| r.get(0),
    )
}

pub(super) fn account_full() -> TopoError {
    TopoError::new(StatusCode::TOO_MANY_REQUESTS, "account_storage_full", "this account's topologies hold as much as an account may at this provider").action("delete a topology or drafts you no longer need")
}

fn col32(tx: &Connection, sql: &str, key: &[u8; 32]) -> rusqlite::Result<Vec<[u8; 32]>> {
    let mut q = tx.prepare(sql)?;
    let rows = q.query_map(params![&key[..]], |r| r.get::<_, Vec<u8>>(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().filter_map(arr32).collect())
}

/// Why the chain refused, as an HTTP answer. A client that built on an old head gets `409`
/// (it should fetch the head and build again); everything else is `422` with the crate's reason.
pub fn chain_refusal(e: &ChainError) -> TopoError {
    let stale = matches!(e, ChainError::NumberNotNext { .. } | ChainError::PrevMismatch | ChainError::EpochRegressed { .. });
    if stale {
        TopoError::conflict("stale_head", e.to_string()).action("fetch the head and build on it")
    } else {
        TopoError::new(StatusCode::UNPROCESSABLE_ENTITY, "chain_refused", e.to_string())
    }
}

impl TopoStore {
    pub fn open(ch: Arc<SqliteChannelStore>) -> Result<Self, String> {
        {
            let conn = ch.wrap_writer();
            ensure_schema(&conn)?;
        }
        Ok(TopoStore { ch, cache: Mutex::new(HashMap::new()) })
    }

    #[cfg(test)]
    pub fn clear_cache(&self) {
        self.cache().clear();
    }

    #[cfg(test)]
    pub fn cached(&self) -> usize {
        self.cache().len()
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], ChainState>> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---------------------------------------------------------------- reads

    pub fn row(&self, id: &TopologyId) -> TopoResult<Option<TopoRow>> {
        let conn = self.ch.wrap_reader_strict()?;
        read_row(&conn, &id.0).map_err(TopoError::from)
    }

    /// The topology, or `404`: a topology that was deleted is gone for every route.
    pub fn live_row(&self, id: &TopologyId) -> TopoResult<TopoRow> {
        match self.row(id)? {
            Some(r) if r.active => Ok(r),
            _ => {
                // Erased (by its owner, by a waiting deletion, or by the erasure of the account):
                // nothing of its chain stays in memory either.
                self.cache().remove(&id.0);
                Err(TopoError::not_found())
            }
        }
    }

    /// The state of the chain at the head in `row`: from the cache if it is that head, else replayed.
    pub fn chain_state(&self, row: &TopoRow) -> TopoResult<ChainState> {
        if let Some(st) = self.cache().get(&row.id) {
            if st.number() == row.head_rev && *st.head() == row.head_hash {
                return Ok(st.clone());
            }
        }
        // Read the stored chain, give the reader back, and only then spend the CPU on checking it
        // (a cold replay of a long chain takes about a second): a reader of the shared pool is
        // held for the read, never for the replay.
        let log = {
            let conn = self.ch.wrap_reader_strict()?;
            read_log(&conn, &row.id)?
        };
        let st = replay(&log, row)?;
        let mut cache = self.cache();
        if cache.len() >= CACHE_MAX {
            cache.clear();
        }
        cache.insert(row.id, st.clone());
        Ok(st)
    }

    // ---------------------------------------------------------------- nonces

    /// Remember that a signed request with this `(key, nonce)` was accepted. `false`: a replay.
    pub fn take_nonce(&self, key: &[u8; 32], nonce: &[u8], now: u64) -> TopoResult<bool> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let fresh = take_nonce_tx(&tx, key, nonce, now)?;
        tx.commit()?;
        Ok(fresh)
    }

    // ---------------------------------------------------------------- create and delete

    pub fn create(&self, owner: &str, genesis_bytes: &[u8], max_per_account: u32, now: u64) -> TopoResult<TopologyId> {
        let genesis = Genesis::decode(genesis_bytes).map_err(|e| TopoError::bad("bad_genesis", e.to_string()))?;
        let id = genesis.id();
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        if read_row(&tx, &id.0)?.is_some() {
            // A tombstone counts: an id that existed is never handed out again.
            return Err(TopoError::conflict("topology_exists", "a topology with this id exists or existed"));
        }
        let owned: i64 = tx.query_row("SELECT COUNT(*) FROM topo2 WHERE owner = ?1 AND state = 'active'", params![owner], |r| r.get(0))?;
        if owned >= i64::from(max_per_account) {
            return Err(TopoError::limit("too_many_topologies", format!("an account may hold {max_per_account} topologies of format 2")));
        }
        tx.execute(
            "INSERT INTO topo2 (id, owner, genesis, epoch, head_rev, head_hash, state, created_at, lease_until) \
             VALUES (?1, ?2, ?3, 0, 0, ?4, 'active', ?5, 0)",
            params![&id.0[..], owner, genesis_bytes, &[0u8; 32][..], i(now)],
        )?;
        event(&tx, &id.0, "created", 0, now)?;
        tx.commit()?;
        Ok(id)
    }

    /// The hybrid key an enrolled holder gave for its sealed reports.
    pub fn author_key(&self, id: &TopologyId, holder: &[u8; 32]) -> TopoResult<Option<ct_common::ctwrap::hybrid_sig::HybridPublicKey>> {
        let conn = self.ch.wrap_reader_strict()?;
        let raw: Option<Vec<u8>> = conn.query_row("SELECT key FROM topo2_authors WHERE topology = ?1 AND holder = ?2", params![&id.0[..], &holder[..]], |r| r.get(0)).optional()?;
        Ok(raw.and_then(|b| ct_common::ctwrap::hybrid_sig::HybridPublicKey::decode(&b).ok()))
    }

    /// The ids of the tombstones.
    pub fn deleted_ids(&self) -> rusqlite::Result<Vec<[u8; 32]>> {
        let conn = self.ch.wrap_reader_strict()?;
        let mut q = conn.prepare("SELECT id FROM topo2 WHERE state = 'deleted'")?;
        let rows = q.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().filter_map(arr32).collect())
    }

    /// Erase: members, channels, chain and everything else go (see `purge`); the id stays as a
    /// tombstone and is never free again. The owner key's signature has been checked by the caller.
    pub fn delete(&self, id: &TopologyId, owner: &str, now: u64) -> TopoResult<()> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        read_row(&tx, &id.0)?.filter(|r| r.active && r.owner == owner).ok_or_else(TopoError::not_found)?;
        super::purge::purge_topology(&tx, &id.0)?;
        // What happened, not what it was: the one row an erasure leaves besides the tombstone.
        event(&tx, &id.0, "deleted", 0, now)?;
        tx.commit()?;
        self.cache().remove(&id.0);
        Ok(())
    }

    /// Ask for a deletion with the login alone: it happens at `due`, unless it is called off.
    /// Returns when it will happen (the earlier date if one was already asked for).
    pub fn schedule_delete(&self, id: &TopologyId, owner: &str, due: u64) -> TopoResult<u64> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        read_row(&tx, &id.0)?.filter(|r| r.active && r.owner == owner).ok_or_else(TopoError::not_found)?;
        tx.execute("INSERT OR IGNORE INTO topo2_pending_delete (topology, due) VALUES (?1, ?2)", params![&id.0[..], i(due)])?;
        let at: i64 = tx.query_row("SELECT due FROM topo2_pending_delete WHERE topology = ?1", params![&id.0[..]], |r| r.get(0))?;
        event(&tx, &id.0, "delete_requested", 0, due)?;
        tx.commit()?;
        Ok(u(at))
    }

    /// Call a waiting deletion off. `owner` is the login's subject, or `None` when the owner key signed.
    pub fn cancel_delete(&self, id: &TopologyId, owner: Option<&str>, now: u64) -> TopoResult<bool> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row = read_row(&tx, &id.0)?.filter(|r| r.active && owner.is_none_or(|o| r.owner == o)).ok_or_else(TopoError::not_found)?;
        let n = tx.execute("DELETE FROM topo2_pending_delete WHERE topology = ?1", params![&id.0[..]])?;
        if n > 0 {
            event(&tx, &id.0, "delete_cancelled", row.head_rev, now)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Drop the cached chain of every topology that is no longer live (an erased account's
    /// topologies are erased by SQL from another path that cannot reach this cache).
    pub fn prune_cache(&self) -> TopoResult<usize> {
        let ids: Vec<[u8; 32]> = self.cache().keys().copied().collect();
        let mut gone = 0;
        for id in ids {
            if !matches!(self.row(&TopologyId(id))?, Some(r) if r.active) {
                self.cache().remove(&id);
                gone += 1;
            }
        }
        Ok(gone)
    }

    pub fn pending_delete(&self, id: &TopologyId) -> TopoResult<Option<u64>> {
        let conn = self.ch.wrap_reader_strict()?;
        Ok(conn.query_row("SELECT due FROM topo2_pending_delete WHERE topology = ?1", params![&id.0[..]], |r| r.get::<_, i64>(0)).optional()?.map(u))
    }

    /// Erase the topologies whose waiting time is over. Returns their ids.
    pub fn run_due_deletes(&self, now: u64) -> TopoResult<Vec<[u8; 32]>> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let ids = col32_arg(&tx, "SELECT topology FROM topo2_pending_delete WHERE due <= ?1", i(now))?;
        for id in &ids {
            super::purge::purge_topology(&tx, id)?;
            event(&tx, id, "deleted", 0, now)?;
        }
        tx.commit()?;
        for id in &ids {
            self.cache().remove(id);
        }
        Ok(ids)
    }

    // ---------------------------------------------------------------- revisions

    /// Take the next revision, or say why not. `auth` is the issuer's signed request and has
    /// been parsed, not verified: this verifies it against the key of the delegation the crate
    /// has just accepted, so an old bundle that a member holds cannot be put in again.
    #[allow(clippy::too_many_arguments)]
    pub fn put_revision(&self, id: &TopologyId, inn: &RevisionIn, auth: &RequestAuth, method: &str, target: &str, body: &[u8], now: u64, limits: &Limits, charge: &dyn Fn() -> TopoResult<()>) -> TopoResult<Accepted> {
        use ct_common::ctwrap::request::Purpose;
        let row = self.live_row(id)?;
        let rev = &inn.bundle.revision.body;
        if rev.number > i64::MAX as u64 || rev.epoch > i64::MAX as u64 || rev.issued_at > i64::MAX as u64 {
            return Err(TopoError::bad("number_too_large", "a number in the revision does not fit"));
        }
        // What costs nothing comes before what costs a signature: a revision for another
        // topology, or not the next number, is answered before any key is touched.
        if rev.topology != *id {
            return Err(chain_refusal(&ChainError::WrongTopology));
        }
        if rev.number != row.head_rev + 1 {
            return Err(chain_refusal(&ChainError::NumberNotNext { expected: row.head_rev + 1, got: rev.number }));
        }
        let st = self.chain_state(&row)?;
        let new = accept(&st, &inn.bundle, now).map_err(|e| chain_refusal(&e))?;
        auth.verify(&inn.bundle.delegation.body.key, Purpose::Request, method, target, body, now).map_err(super::auth_error)?;
        // The issuer is verified now: only now does the topology's budget for revisions pay.
        charge()?;

        let mut wanted = Wanted::new();
        let mut holders = BTreeSet::new();
        let mut members = BTreeSet::new();
        let mut lines: Vec<&AdmissionRecord> = Vec::new();
        for r in &inn.bundle.admissions {
            holders.insert(r.holder);
            members.insert(r.member);
            lines.push(r);
            if r.expires > now {
                wanted.entry(r.channel).or_default().insert(r.holder);
            }
        }
        if holders.len() > limits.agents_per_topology || wanted.len().max(lines.iter().map(|r| r.channel).collect::<BTreeSet<_>>().len()) > limits.channels_per_topology {
            return Err(TopoError::limit("too_large", "the admission list is above the limits of this provider").action("see /topology/v2/capabilities"));
        }
        if ed25519_dalek::VerifyingKey::from_bytes(&inn.grant_key).is_err() {
            return Err(TopoError::bad("bad_grant_key", "grant_key is not an Ed25519 public key"));
        }
        // The slices of this revision are the ones staged ahead of it (`stage`): all of them,
        // read once, checked here against the root the issuer signed and against each slice's
        // header and author, then moved in the same transaction that moves the head. The
        // transaction re-reads the staging generation, so a slice staged in between sends the
        // issuer back (409) instead of being missed.
        let author = inn.bundle.delegation.body.key.fingerprint();
        let (staged, generation) = self.staged_all(id, &author)?;
        let mut seen = BTreeSet::new();
        for (slot, _) in &staged {
            if !members.contains(slot) || !seen.insert(*slot) {
                return Err(TopoError::bad("bad_slice", "a staged slice names a place that is not in the admission list"));
            }
        }
        // The revision commits to the sealed parts it comes with: `ct_topology::revision::slices_root`
        // is the one definition.
        let root = ct_topology::revision::slices_root(&staged).map_err(|_| TopoError::bad("duplicate_slot", "a place has more than one slice"))?;
        if rev.slices_root != root {
            return Err(TopoError::new(StatusCode::UNPROCESSABLE_ENTITY, "slices_root_mismatch", "the slices staged are not the ones the revision's slices_root commits to").action("stage the slices the revision commits to, then send it again"));
        }
        // A slice is signed by the issuer key of the delegation the chain has just accepted (not
        // by anything the object says about itself) and names this place, epoch and number.
        for (slot, bytes) in &staged {
            let e = Expect { kind: SealedKind::Slice, topology: id, author: Some(&inn.bundle.delegation.body.key), object: Some(*slot), epoch: Some(rev.epoch), serial: Some(rev.number) };
            check_sealed(&e, bytes).map_err(|m| TopoError::forbidden("sealed_refused", m))?;
        }

        let bundle_bytes = inn.bundle.encode();
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let cur = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        if cur.head_rev != st.number() || cur.head_hash != *st.head() {
            return Err(TopoError::conflict("stale_head", "another revision was accepted first").action("fetch the head and build on it"));
        }
        if staged_generation(&tx, &id.0, &author)? != generation {
            return Err(TopoError::conflict("staging_changed", "a slice was staged while the revision was checked").action("send the revision again"));
        }
        let (rows, bytes): (i64, i64) = tx.query_row("SELECT COUNT(*), COALESCE(SUM(LENGTH(bytes)), 0) FROM topo2_log WHERE topology = ?1", params![&id.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if account_bytes(&tx, &row.owner)? + bundle_bytes.len() as i64 > limits.bytes_per_account {
            return Err(account_full());
        }
        if rows >= limits.log_rows || bytes + bundle_bytes.len() as i64 > limits.log_bytes {
            return Err(TopoError::conflict("history_full", "the stored chain is at its limit; an owner checkpoint ends it").action("send an owner checkpoint"));
        }
        if !take_nonce_tx(&tx, &auth.key_fingerprint, &auth.nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        let removed = reconcile(&tx, &id.0, &wanted, Some((&inn.grant_key, &inn.proofs)), i(now))?;

        tx.execute("DELETE FROM topo2_admissions WHERE topology = ?1", params![&id.0[..]])?;
        for r in &lines {
            let role = match r.role {
                Role::Initiate => 1,
                Role::Accept => 2,
            };
            tx.execute(
                "INSERT INTO topo2_admissions (topology, channel, member, role, holder, expires) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&id.0[..], &r.channel[..], &r.member[..], role, &r.holder[..], i(r.expires)],
            )?;
        }
        for k in new.revoked() {
            tx.execute("INSERT OR IGNORE INTO topo2_revoked (topology, key) VALUES (?1, ?2)", params![&id.0[..], &k[..]])?;
        }
        // A holder the list no longer names keeps no key for sealed reports.
        tx.execute("DELETE FROM topo2_authors WHERE topology = ?1 AND holder NOT IN (SELECT holder FROM topo2_admissions WHERE topology = ?1)", params![&id.0[..]])?;
        tx.execute("DELETE FROM topo2_slices WHERE topology = ?1", params![&id.0[..]])?;
        tx.execute("INSERT INTO topo2_slices (topology, slot, number, sealed) SELECT topology, slot, ?2, sealed FROM topo2_staged WHERE topology = ?1 AND author = ?3", params![&id.0[..], i(new.number()), &author[..]])?;
        tx.execute("DELETE FROM topo2_staged WHERE topology = ?1", params![&id.0[..]])?;
        tx.execute("DELETE FROM topo2_lease WHERE topology = ?1", params![&id.0[..]])?;
        let seq: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM topo2_log WHERE topology = ?1", params![&id.0[..]], |r| r.get(0))?;
        tx.execute("INSERT INTO topo2_log (topology, seq, kind, number, bytes) VALUES (?1, ?2, 'r', ?3, ?4)", params![&id.0[..], seq, i(new.number()), bundle_bytes])?;
        let moved = tx.execute(
            "UPDATE topo2 SET epoch = ?2, head_rev = ?3, head_hash = ?4, grant_key = ?5, issuer_deleg = ?6, lease_head = NULL, lease_until = 0 \
             WHERE id = ?1 AND head_rev = ?7 AND head_hash = ?8 AND state = 'active'",
            params![&id.0[..], i(new.epoch()), i(new.number()), &new.head()[..], &inn.grant_key[..], inn.bundle.delegation.encode(), i(cur.head_rev), &cur.head_hash[..]],
        )?;
        if moved != 1 {
            return Err(TopoError::conflict("stale_head", "another revision was accepted first").action("fetch the head and build on it"));
        }
        event(&tx, &id.0, "revision", new.number(), now)?;
        tx.commit()?;
        drop(conn);
        self.cache().insert(id.0, new.clone());
        Ok(Accepted { number: new.number(), head: *new.head(), removed })
    }

    /// The owner's checkpoint: the line from here on. Admissions of the abandoned branch end
    /// with it (everyone is removed until a revision of the new line admits them), and the
    /// rows before it are dropped, which is what lets a long chain end.
    #[allow(clippy::too_many_arguments)] // the signed request's parts travel together with the checkpoint
    pub fn put_checkpoint(&self, id: &TopologyId, cp: &CheckpointBundle, auth: &RequestAuth, method: &str, target: &str, body: &[u8], now: u64, charge: &dyn Fn() -> TopoResult<()>) -> TopoResult<Accepted> {
        use ct_common::ctwrap::request::Purpose;
        let row = self.live_row(id)?;
        let st = self.chain_state(&row)?;
        let b = &cp.checkpoint.body;
        if b.number > i64::MAX as u64 || b.epoch > i64::MAX as u64 || b.issued_at > i64::MAX as u64 {
            return Err(TopoError::bad("number_too_large", "a number in the checkpoint does not fit"));
        }
        let new = ct_topology::revision::apply_checkpoint(&st, cp, now).map_err(|e| chain_refusal(&e))?;
        let owner = Genesis::decode(&row.genesis).map_err(TopoError::internal)?.owner;
        auth.verify(&owner, Purpose::Request, method, target, body, now).map_err(super::auth_error)?;
        // Both the checkpoint's signatures and the request's are the owner's: only now does the
        // topology's budget for checkpoints pay, so nobody else can use it up.
        charge()?;
        let bytes = cp.encode();
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let cur = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        if cur.head_rev != st.number() || cur.head_hash != *st.head() {
            return Err(TopoError::conflict("stale_head", "another revision was accepted first").action("fetch the head and build on it"));
        }
        if !take_nonce_tx(&tx, &auth.key_fingerprint, &auth.nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        let removed = reconcile(&tx, &id.0, &Wanted::new(), None, i(now))?;
        for t in ["topo2_admissions", "topo2_slices", "topo2_slots", "topo2_authors", "topo2_staged", "topo2_lease"] {
            tx.execute(&format!("DELETE FROM {t} WHERE topology = ?1"), params![&id.0[..]])?;
        }
        // What was staged under the old line is gone; a staging in flight must not be taken for current.
        tx.execute("UPDATE topo2_staged_gen SET gen = gen + 1 WHERE topology = ?1", params![&id.0[..]])?;
        for k in new.revoked() {
            tx.execute("INSERT OR IGNORE INTO topo2_revoked (topology, key) VALUES (?1, ?2)", params![&id.0[..], &k[..]])?;
        }
        let seq: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM topo2_log WHERE topology = ?1", params![&id.0[..]], |r| r.get(0))?;
        tx.execute("DELETE FROM topo2_log WHERE topology = ?1", params![&id.0[..]])?;
        tx.execute("INSERT INTO topo2_log (topology, seq, kind, number, bytes) VALUES (?1, ?2, 'c', ?3, ?4)", params![&id.0[..], seq, i(new.number()), bytes])?;
        let moved = tx.execute(
            "UPDATE topo2 SET epoch = ?2, head_rev = ?3, head_hash = ?4, issuer_deleg = x'', lease_head = NULL, lease_until = 0 \
             WHERE id = ?1 AND head_rev = ?5 AND head_hash = ?6 AND state = 'active'",
            params![&id.0[..], i(new.epoch()), i(new.number()), &new.head()[..], i(cur.head_rev), &cur.head_hash[..]],
        )?;
        if moved != 1 {
            return Err(TopoError::conflict("stale_head", "another revision was accepted first").action("fetch the head and build on it"));
        }
        event(&tx, &id.0, "checkpoint", new.number(), now)?;
        tx.commit()?;
        drop(conn);
        self.cache().insert(id.0, new.clone());
        Ok(Accepted { number: new.number(), head: *new.head(), removed })
    }

    // ---------------------------------------------------------------- freshness proof

    /// Store a freshness proof the crate accepts for the current head. Self-authenticating: a
    /// replayed old proof is refused by the crate or changes nothing (the stored end only moves forward).
    pub fn put_lease(&self, id: &TopologyId, lease: &SignedLease, delegation: &SignedDelegation, renewal: Option<&SignedDelegation>, now: u64, charge: &dyn Fn() -> TopoResult<()>) -> TopoResult<u64> {
        let row = self.live_row(id)?;
        let st = self.chain_state(&row)?;
        let ok = verify_lease(&st, lease, delegation, renewal, now).map_err(|e| TopoError::new(StatusCode::UNPROCESSABLE_ENTITY, "lease_refused", e.to_string()))?;
        // A proof that is genuine but moves nothing (a copy of one already stored) costs the
        // topology's budget nothing: whoever captured one cannot use it to crowd out the next.
        if row.lease_head == Some(row.head_hash) && row.lease_until >= ok.until {
            return Ok(row.lease_until);
        }
        charge()?;
        if ok.until > i64::MAX as u64 {
            return Err(TopoError::bad("number_too_large", "the proof's end does not fit"));
        }
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let cur = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        if cur.head_rev != st.number() || cur.head_hash != *st.head() {
            return Err(TopoError::conflict("stale_head", "the head moved while the proof was checked").action("fetch the head and sign a proof for it"));
        }
        let until = if cur.lease_head == Some(cur.head_hash) { cur.lease_until.max(ok.until) } else { ok.until };
        tx.execute("UPDATE topo2 SET lease_head = ?2, lease_until = ?3 WHERE id = ?1", params![&id.0[..], &cur.head_hash[..], i(until)])?;
        // Keep the proof itself, the one that reaches furthest, so a reader can fetch and check it.
        let old = tx
            .query_row("SELECT head, until, renewal FROM topo2_lease WHERE topology = ?1", params![&id.0[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<Vec<u8>>>(2)?)))
            .optional()?;
        let same_head = old.as_ref().filter(|(h, ..)| *h == cur.head_hash);
        // A later proof without a renewal keeps the renewal already stored for this head.
        let renewal_bytes = renewal.map(|r| r.encode()).or_else(|| same_head.and_then(|(_, _, r)| r.clone()));
        if same_head.is_none_or(|(_, u, _)| *u < i(ok.until)) {
            tx.execute(
                "INSERT OR REPLACE INTO topo2_lease (topology, head, until, lease, delegation, renewal) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&id.0[..], &cur.head_hash[..], i(ok.until), lease.encode(), delegation.encode(), renewal_bytes],
            )?;
        }
        sweep_tx(&tx, &id.0, now)?;
        event(&tx, &id.0, "lease", cur.head_rev, now)?;
        tx.commit()?;
        Ok(until)
    }

    // ---------------------------------------------------------------- claims and drafts

    /// File a claim against a one-time ticket: the ticket is spent in the same transaction, so
    /// the places for claims are as many as the issuer handed out tickets, not as many as
    /// anonymous requests.
    #[allow(clippy::too_many_arguments)]
    pub fn add_claim(&self, id: &TopologyId, tag: &[u8; 32], sealed: &[u8], limits: &Limits, now: u64) -> TopoResult<i64> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        tx.execute("DELETE FROM topo2_claims WHERE topology = ?1 AND created_at < ?2", params![&id.0[..], i(now.saturating_sub(limits.claim_retain_secs))])?;
        tx.execute("DELETE FROM topo2_invites WHERE topology = ?1 AND expires <= ?2", params![&id.0[..], i(now)])?;
        let pending: i64 = tx.query_row("SELECT COUNT(*) FROM topo2_claims WHERE topology = ?1", params![&id.0[..]], |r| r.get(0))?;
        if pending >= limits.claims_pending {
            return Err(TopoError::limit("claims_full", "this topology holds as many unread claims as it may").action("the issuer collects them; try later"));
        }
        if account_bytes(&tx, &row.owner)? + sealed.len() as i64 > limits.bytes_per_account {
            return Err(account_full());
        }
        if tx.execute("DELETE FROM topo2_invites WHERE topology = ?1 AND tag = ?2", params![&id.0[..], &tag[..]])? != 1 {
            return Err(TopoError::forbidden("ticket_required", "a claim needs a ticket the issuer handed out, and each ticket works once"));
        }
        tx.execute("INSERT INTO topo2_claims (topology, sealed, created_at) VALUES (?1, ?2, ?3)", params![&id.0[..], sealed, i(now)])?;
        let n = tx.last_insert_rowid();
        tx.commit()?;
        Ok(n)
    }

    /// Is there an unspent, unexpired ticket with this tag? (A cheap read before any budget is charged.)
    pub fn invite_exists(&self, id: &TopologyId, tag: &[u8; 32], now: u64) -> TopoResult<bool> {
        let conn = self.ch.wrap_reader_strict()?;
        Ok(conn.query_row("SELECT 1 FROM topo2_invites WHERE topology = ?1 AND tag = ?2 AND expires > ?3", params![&id.0[..], &tag[..], i(now)], |_| Ok(())).optional()?.is_some())
    }

    /// The issuer hands out tickets: the hashes of what the invited agents will present.
    pub fn put_invites(&self, id: &TopologyId, tags: &[[u8; 32]], expires: u64, limits: &Limits, now: u64) -> TopoResult<usize> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        tx.execute("DELETE FROM topo2_invites WHERE topology = ?1 AND expires <= ?2", params![&id.0[..], i(now)])?;
        let have: i64 = tx.query_row("SELECT COUNT(*) FROM topo2_invites WHERE topology = ?1", params![&id.0[..]], |r| r.get(0))?;
        if have + tags.len() as i64 > limits.invites_pending {
            return Err(TopoError::limit("invites_full", "this topology has as many open tickets as it may").action("wait for tickets to be used or to run out"));
        }
        let mut n = 0;
        for t in tags {
            n += tx.execute("INSERT OR IGNORE INTO topo2_invites (topology, tag, expires) VALUES (?1, ?2, ?3)", params![&id.0[..], &t[..], i(expires)])?;
        }
        tx.commit()?;
        Ok(n)
    }

    /// Claims the issuer has read are gone: nothing stays at the provider that nobody needs.
    pub fn ack_claims(&self, id: &TopologyId, upto: i64) -> TopoResult<usize> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let n = tx.execute("DELETE FROM topo2_claims WHERE topology = ?1 AND id <= ?2", params![&id.0[..], upto])?;
        tx.commit()?;
        Ok(n)
    }

    // ---------------------------------------------------------------- staged slices

    /// Everything staged for the topology, with the generation it was read at.
    /// Take everything staged away (an issuer's slice that no admission line names would stop
    /// every later revision). The generation moves, so a revision being checked is sent back.
    pub fn clear_staged(&self, id: &TopologyId) -> TopoResult<usize> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let n = tx.execute("DELETE FROM topo2_staged WHERE topology = ?1", params![&id.0[..]])?;
        tx.execute("UPDATE topo2_staged_gen SET gen = gen + 1 WHERE topology = ?1", params![&id.0[..]])?;
        tx.commit()?;
        Ok(n)
    }

    /// What one issuer key has staged (a slice belongs to the key that staged it: another
    /// delegated key's staging neither enters nor spoils this key's revision).
    pub fn staged_all(&self, id: &TopologyId, author: &[u8; 32]) -> TopoResult<(Vec<([u8; 32], Vec<u8>)>, i64)> {
        let conn = self.ch.wrap_reader_strict()?;
        let generation = staged_generation(&conn, &id.0, author)?;
        let mut q = conn.prepare("SELECT slot, sealed FROM topo2_staged WHERE topology = ?1 AND author = ?2")?;
        let rows = q.query_map(params![&id.0[..], &author[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            let (slot, sealed) = r?;
            if let Some(slot) = arr32(slot) {
                out.push((slot, sealed));
            }
        }
        Ok((out, generation))
    }

    /// Stage one sealed slice for the next revision (replacing the one staged for that place).
    /// The caller has verified the request's signature; `charge` is the budget it pays.
    #[allow(clippy::too_many_arguments)]
    pub fn stage(&self, id: &TopologyId, slot: &[u8; 32], author: &[u8; 32], sealed: &[u8], nonce_key: &[u8; 32], nonce: &[u8], limits: &Limits, now: u64) -> TopoResult<()> {
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        if !take_nonce_tx(&tx, nonce_key, nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        let (n, bytes, mine): (i64, i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(sealed)), 0), COALESCE(SUM(CASE WHEN slot = ?2 THEN LENGTH(sealed) ELSE 0 END), 0) FROM topo2_staged WHERE topology = ?1 AND author = ?3",
            params![&id.0[..], &slot[..], &author[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let replacing = mine > 0 || tx.query_row("SELECT 1 FROM topo2_staged WHERE topology = ?1 AND slot = ?2 AND author = ?3", params![&id.0[..], &slot[..], &author[..]], |_| Ok(())).optional()?.is_some();
        if (!replacing && n >= limits.staged_per_topology) || bytes - mine + sealed.len() as i64 > limits.staged_bytes_per_topology {
            return Err(TopoError::limit("staging_full", "this topology has as many staged slices as it may").action("send the revision, or stage fewer"));
        }
        if account_bytes(&tx, &row.owner)? - mine + sealed.len() as i64 > limits.bytes_per_account {
            return Err(account_full());
        }
        tx.execute("INSERT OR REPLACE INTO topo2_staged (topology, slot, author, sealed, at) VALUES (?1, ?2, ?3, ?4, ?5)", params![&id.0[..], &slot[..], &author[..], sealed, i(now)])?;
        tx.execute("INSERT INTO topo2_staged_gen (topology, author, gen) VALUES (?1, ?2, 1) ON CONFLICT(topology, author) DO UPDATE SET gen = gen + 1", params![&id.0[..], &author[..]])?;
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- reads of members

    /// What a reader at (`number`, `epoch`) needs to reach the head: the owner's checkpoint if it
    /// is ahead of the reader (a higher number, or a higher epoch whatever the number), then the
    /// stored revisions after that point, in order. At most `max_items` and about `max_bytes`
    /// (always one item when there is one). `more` says the page ended before the head.
    pub fn chain_page(&self, id: &TopologyId, after: u64, epoch: Option<u64>, max_items: usize, max_bytes: usize) -> TopoResult<ChainPage> {
        let conn = self.ch.wrap_reader_strict()?;
        let row = read_row(&conn, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let cp: Option<(i64, Vec<u8>)> = conn
            .query_row("SELECT number, bytes FROM topo2_log WHERE topology = ?1 AND kind = 'c'", params![&id.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let mut items: Vec<ChainItem> = Vec::new();
        let mut total = 0usize;
        let mut from = after;
        if let Some((number, bytes)) = cp {
            let c = CheckpointBundle::decode(&bytes).map_err(TopoError::internal)?;
            if number as u64 > after || epoch.is_some_and(|e| c.checkpoint.body.epoch > e) {
                total += bytes.len();
                items.push(ChainItem { kind: "checkpoint", number: number as u64, bytes });
                from = number as u64;
            }
        }
        let mut q = conn.prepare("SELECT seq, number, LENGTH(bytes) FROM topo2_log WHERE topology = ?1 AND kind = 'r' AND number > ?2 ORDER BY number LIMIT ?3")?;
        let metas: Vec<(i64, i64, i64)> = q.query_map(params![&id.0[..], i(from), max_items as i64 + 1], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        drop(q);
        let mut more = false;
        for (seq, number, len) in metas {
            if items.len() >= max_items || (!items.is_empty() && total + len as usize > max_bytes) {
                more = true;
                break;
            }
            let bytes: Vec<u8> = conn.query_row("SELECT bytes FROM topo2_log WHERE topology = ?1 AND seq = ?2", params![&id.0[..], seq], |r| r.get(0))?;
            total += bytes.len();
            items.push(ChainItem { kind: "revision", number: number as u64, bytes });
        }
        Ok(ChainPage { epoch: row.epoch, number: row.head_rev, head: row.head_hash, items, more })
    }

    /// The stored freshness proof, only if it is for exactly the current head.
    pub fn lease_for_head(&self, id: &TopologyId) -> TopoResult<Option<StoredLease>> {
        let conn = self.ch.wrap_reader_strict()?;
        let row = read_row(&conn, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let got = conn
            .query_row("SELECT head, until, lease, delegation, renewal FROM topo2_lease WHERE topology = ?1", params![&id.0[..]], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Option<Vec<u8>>>(4)?))
            })
            .optional()?;
        Ok(got.filter(|(h, ..)| *h == row.head_hash).map(|(_, until, lease, delegation, renewal)| StoredLease { epoch: row.epoch, number: row.head_rev, head: row.head_hash, until: u(until), lease, delegation, renewal }))
    }

    pub fn claims_after(&self, id: &TopologyId, after: i64, limit: i64) -> TopoResult<Vec<(i64, Vec<u8>)>> {
        let conn = self.ch.wrap_reader_strict()?;
        let mut q = conn.prepare("SELECT id, sealed FROM topo2_claims WHERE topology = ?1 AND id > ?2 ORDER BY id LIMIT ?3")?;
        let rows = q.query_map(params![&id.0[..], after, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_draft(&self, id: &TopologyId) -> TopoResult<Option<(String, Vec<u8>)>> {
        let conn = self.ch.wrap_reader_strict()?;
        Ok(conn.query_row("SELECT etag, sealed FROM topo2_drafts WHERE topology = ?1", params![&id.0[..]], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
    }

    /// Replace the draft. `if_match` is the etag the writer saw (`None` for a first draft); a
    /// mismatch is `412`. The etag is the hash of the bytes the provider holds, nothing from inside them.
    #[allow(clippy::too_many_arguments)]
    pub fn put_draft(&self, id: &TopologyId, if_match: Option<&str>, sealed: &[u8], by_owner: bool, nonce_key: &[u8; 32], nonce: &[u8], limits: &Limits, now: u64) -> TopoResult<String> {
        use sha2::{Digest, Sha256};
        let etag = ct_common::hex::encode(&Sha256::digest(sealed)[..16]);
        let mut conn = self.ch.wrap_writer();
        let tx = crate::storage::write_tx(&mut conn)?;
        let row = read_row(&tx, &id.0)?.filter(|r| r.active).ok_or_else(TopoError::not_found)?;
        let owner_made: Option<i64> = tx.query_row("SELECT by_owner FROM topo2_drafts WHERE topology = ?1", params![&id.0[..]], |r| r.get(0)).optional()?;
        if owner_made == Some(1) && !by_owner {
            return Err(TopoError::forbidden("owner_draft", "the draft was written by the owner; only the owner replaces it"));
        }
        let have: Option<String> = tx.query_row("SELECT etag FROM topo2_drafts WHERE topology = ?1", params![&id.0[..]], |r| r.get(0)).optional()?;
        let ok = match (&have, if_match) {
            (None, None) => true,
            (Some(h), Some(m)) => h == m,
            _ => false,
        };
        if !ok {
            return Err(TopoError::new(StatusCode::PRECONDITION_FAILED, "etag_mismatch", "the draft changed since it was read").action("read the draft again"));
        }
        if !take_nonce_tx(&tx, nonce_key, nonce, now)? {
            return Err(TopoError::unauthorized("replay", "this signed request was already accepted once"));
        }
        let mine: i64 = tx.query_row("SELECT COALESCE(LENGTH(sealed), 0) FROM topo2_drafts WHERE topology = ?1", params![&id.0[..]], |r| r.get(0)).optional()?.unwrap_or(0);
        if account_bytes(&tx, &row.owner)? - mine + sealed.len() as i64 > limits.bytes_per_account {
            return Err(account_full());
        }
        tx.execute("INSERT OR REPLACE INTO topo2_drafts (topology, etag, sealed, updated_at, by_owner) VALUES (?1, ?2, ?3, ?4, ?5)", params![&id.0[..], &etag, sealed, i(now), i64::from(by_owner)])?;
        tx.commit()?;
        Ok(etag)
    }

    /// Nonce for a request whose signature has been verified and whose key has been looked up.
    pub fn take_nonce_checked(&self, key: &[u8; 32], nonce: &[u8], now: u64) -> TopoResult<()> {
        if self.take_nonce(key, nonce, now)? {
            Ok(())
        } else {
            Err(TopoError::unauthorized("replay", "this signed request was already accepted once"))
        }
    }
}

// -------------------------------------------------------------------------- free functions

pub(super) fn read_row(conn: &Connection, id: &[u8; 32]) -> rusqlite::Result<Option<TopoRow>> {
    conn.query_row(
        "SELECT owner, genesis, epoch, head_rev, head_hash, state, grant_key, issuer_deleg, lease_head, lease_until FROM topo2 WHERE id = ?1",
        params![&id[..]],
        |r| {
            Ok(TopoRow {
                id: *id,
                owner: r.get(0)?,
                genesis: r.get(1)?,
                epoch: u(r.get(2)?),
                head_rev: u(r.get(3)?),
                head_hash: arr32(r.get(4)?).unwrap_or([0; 32]),
                active: r.get::<_, String>(5)? == "active",
                grant_key: r.get::<_, Option<Vec<u8>>>(6)?.and_then(arr32),
                issuer_deleg: r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                lease_head: r.get::<_, Option<Vec<u8>>>(8)?.and_then(arr32),
                lease_until: u(r.get(9)?),
            })
        },
    )
    .optional()
}

pub(super) fn take_nonce_tx(tx: &Connection, key: &[u8; 32], nonce: &[u8], now: u64) -> rusqlite::Result<bool> {
    tx.execute("DELETE FROM topo2_nonces WHERE seen_at < ?1", params![i(now.saturating_sub(NONCE_RETAIN_SECS))])?;
    Ok(tx.execute("INSERT OR IGNORE INTO topo2_nonces (key_fp, nonce, seen_at) VALUES (?1, ?2, ?3)", params![&key[..], nonce, i(now)])? == 1)
}

pub(super) fn event(tx: &Connection, id: &[u8; 32], kind: &str, number: u64, now: u64) -> rusqlite::Result<()> {
    // Kind and number only: no name, no service, no key.
    tx.execute("INSERT INTO topo2_events (topology, at, kind, number) VALUES (?1, ?2, ?3, ?4)", params![&id[..], i(now), kind, i(number)])?;
    tx.execute(
        "DELETE FROM topo2_events WHERE topology = ?1 AND rowid NOT IN (SELECT rowid FROM topo2_events WHERE topology = ?1 ORDER BY rowid DESC LIMIT ?2)",
        params![&id[..], EVENTS_KEPT],
    )?;
    Ok(())
}

/// Rebuild the chain state from what is stored.
fn read_log(conn: &Connection, id: &[u8; 32]) -> TopoResult<Vec<(String, Vec<u8>)>> {
    let mut q = conn.prepare("SELECT kind, bytes FROM topo2_log WHERE topology = ?1 ORDER BY seq")?;
    let rows = q.query_map(params![&id[..]], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn replay(log: &[(String, Vec<u8>)], row: &TopoRow) -> TopoResult<ChainState> {
    let mut st = ChainState::start(TopologyId(row.id), &row.genesis).map_err(TopoError::internal)?;
    for (kind, bytes) in log {
        let bytes = bytes.as_slice();
        st = if kind == "r" {
            let b = Bundle::decode(bytes).map_err(TopoError::internal)?;
            accept(&st, &b, REPLAY_NOW).map_err(TopoError::internal)?
        } else {
            let c = CheckpointBundle::decode(bytes).map_err(TopoError::internal)?;
            apply_checkpoint_with(&st, &c, REPLAY_NOW, u64::MAX / 2).map_err(TopoError::internal)?
        };
    }
    if st.number() != row.head_rev || *st.head() != row.head_hash {
        return Err(TopoError::internal("stored chain does not end at the stored head"));
    }
    Ok(st)
}

/// Members, channels and removal marks follow the admission list, in the caller's transaction.
/// `register` is the grant key and the name-key proofs of a revision; `None` only removes.
/// Returns how many members were taken out.
pub(super) type Proofs = BTreeMap<[u8; 32], [u8; 32]>;

pub(super) fn reconcile(tx: &Transaction, id: &[u8; 32], wanted: &Wanted, register: Option<(&[u8; 32], &Proofs)>, now: i64) -> TopoResult<usize> {
    let tag = owner_tag(id);
    let existing = col32(tx, "SELECT channel FROM topo2_channels WHERE topology = ?1", id)?;
    for c in &existing {
        if !wanted.contains_key(c) {
            drop_channel(tx, c)?;
            tx.execute("DELETE FROM topo2_channels WHERE channel = ?1", params![&c[..]])?;
            tx.execute("DELETE FROM topo2_slots WHERE topology = ?1 AND channel = ?2", params![&id[..], &c[..]])?;
        }
    }
    if let Some((grant_key, proofs)) = register {
        let mut preclaimed: Vec<[u8; 32]> = Vec::new();
        let mut unproven: Vec<[u8; 32]> = Vec::new();
        for c in wanted.keys() {
            let row_owner: Option<String> = tx.query_row("SELECT owner FROM channels WHERE channel = ?1", params![&c[..]], |r| r.get(0)).optional()?;
            let registered: Option<Vec<u8>> = tx.query_row("SELECT topology FROM topo2_channels WHERE channel = ?1", params![&c[..]], |r| r.get(0)).optional()?;
            if let Some(t) = &registered {
                if t.as_slice() != &id[..] {
                    return Err(TopoError::conflict("channel_taken", "another signed topology already uses this channel id").object(ct_common::hex::encode(c)));
                }
            }
            let ours = registered.is_some();
            match row_owner {
                Some(o) if ours && o == tag => {
                    tx.execute("UPDATE channels SET operator = ?2 WHERE channel = ?1 AND owner = ?3", params![&c[..], &grant_key[..], &tag])?;
                    continue;
                }
                Some(_) => {
                    // A row this topology did not write. An older row without proof gives way to
                    // the issuer's signed registration only if the issuer proves it made the id:
                    // the name key whose one-way image the id is. A stranger who pre-claimed the
                    // id has the id, not the key; an issuer who names someone else's channel has
                    // neither.
                    let proven = proofs.get(c).map(|k| ref_of(k) == *c).unwrap_or(false);
                    let wrap: bool = tx.query_row("SELECT 1 FROM wrap_channels WHERE channel = ?1", params![&c[..]], |_| Ok(())).optional()?.is_some();
                    if !proven || wrap {
                        preclaimed.push(*c);
                        continue;
                    }
                    drop_channel(tx, c)?;
                }
                None => {
                    // Nobody has the id yet, and still the issuer must have made it: whoever
                    // registers first would otherwise own it, and the id is the one thing a
                    // topology cannot change later.
                    if !proofs.get(c).map(|k| ref_of(k) == *c).unwrap_or(false) {
                        unproven.push(*c);
                        continue;
                    }
                }
            }
            tx.execute("INSERT INTO channels (channel, operator, owner) VALUES (?1, ?2, ?3)", params![&c[..], &grant_key[..], &tag])?;
            tx.execute("INSERT OR REPLACE INTO topo2_channels (channel, topology) VALUES (?1, ?2)", params![&c[..], &id[..]])?;
        }
        if let Some(first) = preclaimed.first() {
            return Err(TopoError::conflict("channel_preclaimed", format!("{} channel id(s) are already registered by another row; prove the id with its name key", preclaimed.len()))
                .action("repeat the revision with channel_proofs for these channels")
                .object(ct_common::hex::encode(first)));
        }
        if let Some(first) = unproven.first() {
            return Err(TopoError::new(StatusCode::UNPROCESSABLE_ENTITY, "channel_proof_required", format!("{} channel id(s) come without the name key they are made from", unproven.len()))
                .action("send channel_proofs: the name key of every channel the revision admits")
                .object(ct_common::hex::encode(first)));
        }
    }
    let mut removed = 0;
    for (c, hs) in wanted {
        let members = col32(tx, "SELECT holder FROM channel_members WHERE channel = ?1", c)?;
        for h in members {
            if !hs.contains(&h) {
                remove_member_rows(tx, c, &h, now)?;
                tx.execute("DELETE FROM topo2_slots WHERE topology = ?1 AND channel = ?2 AND holder = ?3", params![&id[..], &c[..], &h[..]])?;
                removed += 1;
            }
        }
        // Admitted by the owner's signed list: an earlier removal mark no longer stands.
        for h in hs {
            tx.execute("DELETE FROM channel_removed_members WHERE channel = ?1 AND holder = ?2", params![&c[..], &h[..]])?;
        }
    }
    Ok(removed)
}

/// A member is taken out completely: the member row, its deposited grant, its claim link, a
/// mark that stops a drawn edge from letting it back, and the digest of the grant it enrolled with.
pub(super) fn remove_member_rows(tx: &Connection, channel: &[u8; 32], holder: &[u8; 32], now: i64) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM channel_members WHERE channel = ?1 AND holder = ?2", params![&channel[..], &holder[..]])?;
    tx.execute("DELETE FROM channel_grant_deposits WHERE channel = ?1 AND holder = ?2", params![&channel[..], &holder[..]])?;
    tx.execute("DELETE FROM channel_member_subjects WHERE channel = ?1 AND holder = ?2", params![&channel[..], &holder[..]])?;
    tx.execute(
        "INSERT OR REPLACE INTO channel_removed_members (channel, holder, removed_at, subject, email) VALUES (?1, ?2, ?3, NULL, NULL)",
        params![&channel[..], &holder[..], now],
    )?;
    let grant: Option<(Vec<u8>, i64)> = tx
        .query_row("SELECT grant_digest, grant_expires FROM topo2_slots WHERE channel = ?1 AND holder = ?2", params![&channel[..], &holder[..]], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    if let Some((digest, expires)) = grant {
        tx.execute(
            "INSERT OR REPLACE INTO channel_grant_revocations (channel, grant_digest, revoked_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![&channel[..], digest, now, expires],
        )?;
    }
    Ok(())
}

fn drop_channel(tx: &Connection, channel: &[u8; 32]) -> rusqlite::Result<()> {
    for t in CHANNEL_DEPENDENT_TABLES {
        tx.execute(&format!("DELETE FROM {t} WHERE channel = ?1"), params![&channel[..]])?;
    }
    tx.execute("DELETE FROM channels WHERE channel = ?1", params![&channel[..]])?;
    Ok(())
}

/// Members of admission lines that ran out leave, in the caller's transaction.
pub(super) fn sweep_tx(tx: &Transaction, id: &[u8; 32], now: u64) -> TopoResult<usize> {
    let mut wanted = Wanted::new();
    let mut q = tx.prepare("SELECT channel, holder FROM topo2_admissions WHERE topology = ?1 AND expires > ?2")?;
    let rows = q.query_map(params![&id[..], i(now)], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    for item in rows {
        let (c, h) = item?;
        if let (Some(c), Some(h)) = (arr32(c), arr32(h)) {
            wanted.entry(c).or_default().insert(h);
        }
    }
    drop(q);
    // Channels whose lines all ran out stay registered until a revision drops them; only
    // their members go.
    let keep: Vec<[u8; 32]> = col32(tx, "SELECT channel FROM topo2_channels WHERE topology = ?1", id)?;
    for c in keep {
        wanted.entry(c).or_default();
    }
    reconcile(tx, id, &wanted, None, i(now))
}

pub(super) fn ensure_schema(conn: &Connection) -> Result<(), String> {
    let err = |e: rusqlite::Error| e.to_string();
    conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_meta (component TEXT PRIMARY KEY, version INTEGER NOT NULL, min_reader INTEGER NOT NULL);").map_err(err)?;
    let min_reader: Option<i64> = conn.query_row("SELECT min_reader FROM schema_meta WHERE component = 'topo2'", [], |r| r.get(0)).optional().map_err(err)?;
    if min_reader.is_some_and(|m| m > SCHEMA_VERSION) {
        return Err("the database was migrated past this build's reader".to_string());
    }
    // Staging of an earlier build of this module had no author; it is only a waiting room.
    for t in ["topo2_staged", "topo2_staged_gen"] {
        let cols: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{t}')"), [], |r| r.get(0)).map_err(err)?;
        let has: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{t}') WHERE name = 'author'"), [], |r| r.get(0)).map_err(err)?;
        if cols > 0 && has == 0 {
            conn.execute_batch(&format!("DROP TABLE {t};")).map_err(err)?;
        }
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS topo2 (
             id          BLOB PRIMARY KEY,
             owner       TEXT NOT NULL,
             genesis     BLOB NOT NULL,
             epoch       INTEGER NOT NULL,
             head_rev    INTEGER NOT NULL,
             head_hash   BLOB NOT NULL,
             state       TEXT NOT NULL,
             created_at  INTEGER NOT NULL,
             grant_key   BLOB,
             issuer_deleg BLOB,
             lease_head  BLOB,
             lease_until INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_owner ON topo2 (owner);
         -- The chain, in the order it was accepted: 'r' a bundle, 'c' an owner checkpoint.
         CREATE TABLE IF NOT EXISTS topo2_log (
             topology BLOB NOT NULL,
             seq      INTEGER NOT NULL,
             kind     TEXT NOT NULL,
             number   INTEGER NOT NULL,
             bytes    BLOB NOT NULL,
             PRIMARY KEY (topology, seq)
         );
         CREATE UNIQUE INDEX IF NOT EXISTS idx_topo2_log_number ON topo2_log (topology, number) WHERE kind = 'r';
         -- The current admission list, readable by the provider by design.
         CREATE TABLE IF NOT EXISTS topo2_admissions (
             topology BLOB NOT NULL,
             channel  BLOB NOT NULL,
             member   BLOB NOT NULL,
             role     INTEGER NOT NULL,
             holder   BLOB NOT NULL,
             expires  INTEGER NOT NULL,
             PRIMARY KEY (topology, channel, member, role)
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_admissions_holder ON topo2_admissions (topology, holder);
         -- Which channel rows belong to which topology (a channel id is in one topology only).
         CREATE TABLE IF NOT EXISTS topo2_channels (
             channel  BLOB PRIMARY KEY,
             topology BLOB NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_channels_topology ON topo2_channels (topology);
         CREATE TABLE IF NOT EXISTS topo2_revoked (
             topology BLOB NOT NULL,
             key      BLOB NOT NULL,
             PRIMARY KEY (topology, key)
         );
         -- Sealed parts of the head revision, opaque; one per place.
         CREATE TABLE IF NOT EXISTS topo2_slices (
             topology BLOB NOT NULL,
             slot     BLOB NOT NULL,
             number   INTEGER NOT NULL,
             sealed   BLOB NOT NULL,
             PRIMARY KEY (topology, slot)
         );
         -- Enrolments: the grant a holder enrolled with on a channel.
         CREATE TABLE IF NOT EXISTS topo2_slots (
             topology     BLOB NOT NULL,
             channel      BLOB NOT NULL,
             holder       BLOB NOT NULL,
             grant_digest BLOB NOT NULL,
             grant_expires INTEGER NOT NULL,
             enrolled_at  INTEGER NOT NULL,
             PRIMARY KEY (topology, channel, holder)
         );
         -- The hybrid key a holder gave in its signed enrolment: the author of its sealed reports.
         CREATE TABLE IF NOT EXISTS topo2_authors (
             topology BLOB NOT NULL,
             holder   BLOB NOT NULL,
             key      BLOB NOT NULL,
             PRIMARY KEY (topology, holder)
         );
         -- Sealed slices uploaded ahead of the revision that commits to them, one per place.
         CREATE TABLE IF NOT EXISTS topo2_staged (
             topology BLOB NOT NULL,
             slot     BLOB NOT NULL,
             author   BLOB NOT NULL,
             sealed   BLOB NOT NULL,
             at       INTEGER NOT NULL,
             PRIMARY KEY (topology, slot, author)
         );
         -- The freshness proof for the current head, as signed (the one that reaches furthest).
         CREATE TABLE IF NOT EXISTS topo2_lease (
             topology   BLOB PRIMARY KEY,
             head       BLOB NOT NULL,
             until      INTEGER NOT NULL,
             lease      BLOB NOT NULL,
             delegation BLOB NOT NULL,
             renewal    BLOB
         );
         CREATE TABLE IF NOT EXISTS topo2_staged_gen (
             topology BLOB NOT NULL,
             author   BLOB NOT NULL,
             gen      INTEGER NOT NULL,
             PRIMARY KEY (topology, author)
         );
         -- One-time tickets of the claims door: the hash of what an invited agent presents.
         CREATE TABLE IF NOT EXISTS topo2_invites (
             topology BLOB NOT NULL,
             tag      BLOB NOT NULL,
             expires  INTEGER NOT NULL,
             PRIMARY KEY (topology, tag)
         );
         -- A deletion asked for with the login alone, waiting out its delay.
         CREATE TABLE IF NOT EXISTS topo2_pending_delete (
             topology BLOB PRIMARY KEY,
             due      INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS topo2_claims (
             id         INTEGER PRIMARY KEY AUTOINCREMENT,
             topology   BLOB NOT NULL,
             sealed     BLOB NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_claims_topology ON topo2_claims (topology, id);
         CREATE TABLE IF NOT EXISTS topo2_drafts (
             topology   BLOB PRIMARY KEY,
             etag       TEXT NOT NULL,
             sealed     BLOB NOT NULL,
             updated_at INTEGER NOT NULL,
             by_owner   INTEGER NOT NULL DEFAULT 0
         );
         -- What happened, never what it was about: kind and number.
         CREATE TABLE IF NOT EXISTS topo2_events (
             topology BLOB NOT NULL,
             at       INTEGER NOT NULL,
             kind     TEXT NOT NULL,
             number   INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_events_topology ON topo2_events (topology);
         CREATE TABLE IF NOT EXISTS topo2_nonces (
             key_fp  BLOB NOT NULL,
             nonce   BLOB NOT NULL,
             seen_at INTEGER NOT NULL,
             PRIMARY KEY (key_fp, nonce)
         );
         CREATE INDEX IF NOT EXISTS idx_topo2_nonces_seen ON topo2_nonces (seen_at);",
    )
    .map_err(err)?;
    // A drafts table made by an earlier build of this module has no `by_owner`: add it (a draft
    // of unknown origin counts as the issuer's, which the owner may always replace).
    let has: bool = conn.query_row("SELECT 1 FROM pragma_table_info('topo2_drafts') WHERE name = 'by_owner'", [], |_| Ok(())).optional().map_err(err)?.is_some();
    if !has {
        conn.execute_batch("ALTER TABLE topo2_drafts ADD COLUMN by_owner INTEGER NOT NULL DEFAULT 0;").map_err(err)?;
    }
    conn.execute("INSERT OR IGNORE INTO schema_meta (component, version, min_reader) VALUES ('topo2', ?1, ?1)", params![SCHEMA_VERSION]).map_err(err)?;
    Ok(())
}
