//! Multi-edge preparation (ADR-0021): a durable registry of which edge
//! instance currently serves which routing token / hostname, so the system
//! can add edge hosts without the tunnel-routing state living only in one
//! process's memory.
//!
//! Today there is exactly one edge, and this registry is a no-op fast path
//! (every tunnel is "assigned" to that one edge, every lookup resolves
//! locally). The value delivered *now*, with zero new infrastructure:
//!
//! - **Fixes the restart-wipes-host-auth bug.** `crates/edge/src/state.rs`'s
//!   `host_auth` map is purely in-process memory with no persistence — every
//!   edge container recreation silently drops every hostname authorization
//!   (this caused a real production outage this session, #214). Because the
//!   control plane already originates every hostname authorization (it mints
//!   the token and pushes `authorize-host` to the edge), it can durably
//!   record that fact here and hand it back to the edge on boot to replay.
//! - **Lays the real groundwork for horizontal scale.** Once a second edge
//!   exists, [`assign_edge`] starts round-robining new tunnels across every
//!   edge that's heartbeated recently, and any edge can look up which peer
//!   holds a token/hostname it doesn't have locally via `GET
//!   /internal/edges/lookup`.
//!
//! The edge-to-edge byte-relay itself (ADR-0021 Part 1) IS built on top of
//! that lookup — `crate::edge`'s `relay_via_peer_edge`/the `'M'`-framed
//! relay role in `serve.rs` — but stays off by default
//! (`CT_EDGE_MESH_RELAY_ENABLED`) until an operator actually runs a second
//! edge; with exactly one edge every local route always hits, so the relay
//! path is a no-op either way.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::storage::{ensure_column, open_tuned, sqlite_store_ctors, write_tx};
use ct_common::sync::MutexExt;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// #287: the domain-separated preimage an edge signs to prove it controls the identity
/// key bound to `id` — see [`SqliteEdgeMesh::heartbeat`]'s doc comment for the full TOFU
/// design this closes a real spoofing gap with. Binds `id` AND `peer_addr` (not just `id`)
/// so a captured signature over one `peer_addr` can't be replayed to claim a different one
/// for the same, legitimately-owned `id`.
pub fn edge_heartbeat_signing_bytes(id: &str, peer_addr: &str) -> Vec<u8> {
    ct_common::edge_heartbeat::signing_bytes_v1(id, peer_addr)
}

/// #983: the v2 preimage (signed `ts` + `seq`, new domain tag) -- see
/// [`ct_common::edge_heartbeat::signing_bytes_v2`].
pub fn edge_heartbeat_signing_bytes_v2(id: &str, peer_addr: &str, ts: i64, seq: u64) -> Vec<u8> {
    ct_common::edge_heartbeat::signing_bytes_v2(id, peer_addr, ts, seq)
}

fn verify_heartbeat_proof_v2(pubkey: &[u8; 32], sig: &[u8; 64], id: &str, peer_addr: &str, ts: i64, seq: u64) -> bool {
    match VerifyingKey::from_bytes(pubkey) {
        Ok(vk) => vk
            .verify(&edge_heartbeat_signing_bytes_v2(id, peer_addr, ts, seq), &Signature::from_bytes(sig))
            .is_ok(),
        Err(_) => false,
    }
}

/// #983: the proof a heartbeat carries. `V1` signs only (id, peer_addr) and has no
/// freshness; `V2` adds `ts` + `seq` inside the signature.
#[derive(Clone, Copy)]
pub enum HeartbeatProof<'a> {
    None,
    V1(&'a [u8; 32], &'a [u8; 64]),
    V2 { pubkey: &'a [u8; 32], sig: &'a [u8; 64], ts: i64, seq: u64 },
}

/// #983: why a heartbeat was refused (all map to HTTP 403; the reason is for the log and
/// the response text, so an operator can tell a skewed clock from an attack).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatReject {
    /// Missing, mismatching or non-verifying proof for an id with a bound key (#287).
    Proof,
    /// v2 `ts` outside the freshness window.
    Stale,
    /// v2 `seq` not greater than the last accepted one for this id (replay / reorder).
    Replay,
    /// A v1 signed proof while `CT_CP_EDGE_HEARTBEAT_REFUSE_V1` is on.
    V1Refused,
    /// A v1 signed proof for an id that already completed a v2 heartbeat (downgrade).
    V1AfterV2,
}

impl HeartbeatReject {
    fn message(self) -> &'static str {
        match self {
            Self::Proof => "heartbeat rejected: this id has a bound identity key and the presented proof did not verify against it (#287)",
            Self::Stale => "heartbeat rejected: v2 timestamp outside the freshness window (check the edge's clock) (#983)",
            Self::Replay => "heartbeat rejected: v2 sequence is not newer than the last accepted one (#983)",
            Self::V1Refused => "heartbeat rejected: v1 signed heartbeats are refused by this control plane (CT_CP_EDGE_HEARTBEAT_REFUSE_V1) (#983)",
            Self::V1AfterV2 => "heartbeat rejected: this id already uses v2 heartbeats, v1 is a downgrade (#983)",
        }
    }
}

/// #948: why a key-rotation request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateReject {
    /// No `mesh_edges` row for this id.
    UnknownId,
    /// The id has no bound key (nothing to rotate; its next signed heartbeat binds).
    NoBinding,
    /// `ts` outside the freshness window.
    Stale,
    /// New key equals the bound one.
    SameKey,
    /// A signature (old or new) did not verify, or the stored key is unusable.
    Proof,
}

/// #983: verifier knobs. `Default` = freshness window 120 s, v1 still accepted, so the
/// rollout order of edge and control plane does not matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatPolicy {
    /// v2 heartbeats are accepted iff `|ts - now| <= skew_secs` (inclusive).
    pub skew_secs: i64,
    /// Refuse v1 *signed* proofs. Unsigned heartbeats for ids without a bound key are NOT
    /// affected (every deployed edge and this control plane's own boot self-heartbeat send
    /// exactly those).
    pub refuse_v1: bool,
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        Self { skew_secs: 120, refuse_v1: false }
    }
}

impl HeartbeatPolicy {
    /// `CT_CP_EDGE_HEARTBEAT_SKEW_SECS` (default 120, clamped to 1..=3600) and
    /// `CT_CP_EDGE_HEARTBEAT_REFUSE_V1` (`1`/`true`/`on`; default off).
    pub fn from_env() -> Self {
        let skew_secs = std::env::var("CT_CP_EDGE_HEARTBEAT_SKEW_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 3600))
            .unwrap_or(120);
        let refuse_v1 = std::env::var("CT_CP_EDGE_HEARTBEAT_REFUSE_V1")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
            .unwrap_or(false);
        Self { skew_secs, refuse_v1 }
    }
}

/// Verify `sig` is `pubkey`'s ed25519 signature over
/// [`edge_heartbeat_signing_bytes`]`(id, peer_addr)`. `false` on a malformed pubkey, not a
/// panic — a garbage 32 bytes must never be treated as "verification succeeded."
fn verify_heartbeat_proof(pubkey: &[u8; 32], sig: &[u8; 64], id: &str, peer_addr: &str) -> bool {
    match VerifyingKey::from_bytes(pubkey) {
        Ok(vk) => vk.verify(&edge_heartbeat_signing_bytes(id, peer_addr), &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

use ct_common::hex::encode as hex_encode;

use ct_common::hex::decode_32 as hex_decode_32;

fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    // #596: same char-boundary hazard as hex_decode_32.
    if s.len() != 128 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// #285: liveness window for [`SqliteEdgeMesh::lookup_by_token`]/[`SqliteEdgeMesh::lookup_by_host`]
/// -- an edge that hasn't heartbeated within this many seconds is treated as dead for ownership
/// resolution, even if its `mesh_edges` row hasn't been pruned yet. The edge heartbeats every 30s
/// (`crates/edge/src/serve.rs`); 4x that tolerates a couple of missed beats from transient network
/// blips (matching this file's existing "generous, not aggressive" cutoff philosophy — see
/// [`SqliteEdgeMesh::prune_stale_edges`]'s own doc comment) without treating a briefly-jittery-but-
/// alive edge as gone.
const OWNERSHIP_LIVENESS_SECS: i64 = 120;

/// SQLite-backed registry: which edge last heartbeated with which peer
/// address, and which edge owns which routing token / hostname.
pub struct SqliteEdgeMesh {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteEdgeMesh);

impl SqliteEdgeMesh {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mesh_edges (
                 id         TEXT PRIMARY KEY,
                 peer_addr  TEXT NOT NULL,
                 last_seen  INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS mesh_ownership (
                 token       TEXT PRIMARY KEY,
                 hostname    TEXT,
                 edge_id     TEXT NOT NULL,
                 updated_at  INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_mesh_ownership_hostname
                 ON mesh_ownership (hostname);",
        )?;
        // #287: additive (#44 pattern) — a pre-existing self-host DB gains this column on
        // upgrade. NULL means "no identity key bound yet" (a legacy or not-yet-upgraded
        // edge), preserving today's exact behavior for anyone not yet presenting a key.
        ensure_column(&conn, "mesh_edges", "pubkey", "TEXT")?;
        // #983: last accepted v2 heartbeat sequence. NULL = this id never completed a v2
        // heartbeat (v1/unsigned only); non-NULL also locks the id against v1 downgrade.
        ensure_column(&conn, "mesh_edges", "hb_seq", "INTEGER")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// An edge announces itself: `id` reachable at `peer_addr` (the address a *peer* edge
    /// would use for mesh-relay, not the public listener) — with an OPTIONAL identity
    /// `proof`: the edge's ed25519 public key + its signature over
    /// [`edge_heartbeat_signing_bytes`]`(id, peer_addr)`, proving it controls the private
    /// half.
    ///
    /// **#287: closes a real spoofing gap.** Before this, `id` was a bare client-supplied
    /// string authorized only by the shared admin token every edge holds — any edge (or
    /// anything else holding that token) could heartbeat with `id = "edge-1"` (a different,
    /// real edge's id) and silently clobber its `peer_addr`, redirecting mesh-relay traffic
    /// intended for that edge to the attacker instead.
    ///
    /// **Trust-on-first-use, per `id`**: the FIRST heartbeat for a given `id` that presents
    /// a valid `proof` binds that pubkey to `id` (`Ok(true)`, recorded). Every SUBSEQUENT
    /// heartbeat for that `id` — whether or not the proof is presented — is checked against
    /// the bound key: a missing proof, a different pubkey, or a signature that doesn't
    /// verify are all rejected (`Ok(false)`, `peer_addr`/`last_seen` left untouched) rather
    /// than silently upserted. An `id` with NO bound key yet (never presented a proof, the
    /// legacy/today's-only path) keeps behaving exactly as before this fix — accepted
    /// unconditionally — so a single-edge or not-yet-upgraded deployment is unaffected;
    /// this only closes the gap for an id that has actually claimed a key.
    pub fn heartbeat(
        &self,
        id: &str,
        peer_addr: &str,
        proof: Option<(&[u8; 32], &[u8; 64])>,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let proof = match proof {
            Some((pk, sig)) => HeartbeatProof::V1(pk, sig),
            None => HeartbeatProof::None,
        };
        Ok(self.heartbeat_checked(id, peer_addr, proof, now, &HeartbeatPolicy::default())?.is_ok())
    }

    /// [`Self::heartbeat`] with the v2 proof (#983) and the verifier policy. Everything
    /// (key lookup, freshness, signature, sequence check and the write) runs under one
    /// connection lock, so two concurrent replays of one body cannot both pass the
    /// sequence check.
    ///
    /// **v2** (`ts`+`seq` inside the signature): accepted only if `|ts - now| <=
    /// policy.skew_secs`, the signature verifies (against the bound key, or itself for a
    /// first bind) and `seq` is strictly greater than the last accepted `seq` of this id.
    /// **v1** (no freshness): behaves as before #983 unless `policy.refuse_v1` is set, and
    /// is always refused for an id that already completed a v2 heartbeat -- otherwise a
    /// captured v1 body could roll back the `peer_addr` a newer v2 heartbeat set. Unsigned
    /// heartbeats for ids without a bound key are unchanged.
    pub fn heartbeat_checked(
        &self,
        id: &str,
        peer_addr: &str,
        proof: HeartbeatProof<'_>,
        now: i64,
        policy: &HeartbeatPolicy,
    ) -> rusqlite::Result<Result<(), HeartbeatReject>> {
        use HeartbeatReject as R;
        let conn = self.conn.lock_safe();
        let (existing_pubkey, last_seq): (Option<String>, Option<i64>) = conn
            .query_row("SELECT pubkey, hb_seq FROM mesh_edges WHERE id = ?1", params![id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .unwrap_or((None, None));

        let (proof_pubkey_hex, new_seq): (Option<String>, Option<i64>) = match proof {
            HeartbeatProof::None => {
                // A key bound to this id means every heartbeat must prove itself
                // (a missing proof is a downgrade attempt, not a legacy caller).
                if existing_pubkey.is_some() {
                    return Ok(Err(R::Proof));
                }
                (None, None)
            }
            HeartbeatProof::V1(pk, sig) => {
                if policy.refuse_v1 {
                    return Ok(Err(R::V1Refused));
                }
                if last_seq.is_some() {
                    return Ok(Err(R::V1AfterV2));
                }
                let presented = hex_encode(pk);
                // Bound: the SAME key must verify. Unbound: the proof must at least verify
                // against itself before it is trust-on-first-use bound -- a garbage
                // signature must never become this id's identity.
                if existing_pubkey.as_deref().is_some_and(|b| b != presented) || !verify_heartbeat_proof(pk, sig, id, peer_addr) {
                    return Ok(Err(R::Proof));
                }
                (Some(presented), None)
            }
            HeartbeatProof::V2 { pubkey, sig, ts, seq } => {
                // abs_diff: `ts` is attacker-controlled before the first bind, so no
                // signed subtraction that could overflow.
                if ts.abs_diff(now) > policy.skew_secs.max(0) as u64 {
                    return Ok(Err(R::Stale));
                }
                let presented = hex_encode(pubkey);
                if existing_pubkey.as_deref().is_some_and(|b| b != presented)
                    || !verify_heartbeat_proof_v2(pubkey, sig, id, peer_addr, ts, seq)
                {
                    return Ok(Err(R::Proof));
                }
                let Ok(seq_i) = i64::try_from(seq) else { return Ok(Err(R::Proof)) };
                if last_seq.is_some_and(|l| seq_i <= l) {
                    return Ok(Err(R::Replay));
                }
                (Some(presented), Some(seq_i))
            }
        };
        conn.execute(
            "INSERT INTO mesh_edges (id, peer_addr, last_seen, pubkey, hb_seq) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET peer_addr = excluded.peer_addr, last_seen = excluded.last_seen,
                 pubkey = COALESCE(mesh_edges.pubkey, excluded.pubkey),
                 hb_seq = COALESCE(excluded.hb_seq, mesh_edges.hb_seq)",
            params![id, peer_addr, now, proof_pubkey_hex, new_seq],
        )?;
        Ok(Ok(()))
    }

    /// Rotate `id`'s bound identity key to `new_pubkey` (#948), authorised by the key that
    /// is bound **right now** -- not by the shared admin token, which every edge holds and
    /// which is exactly what the #287 binding exists to defend against.
    ///
    /// `sig_old` (by the currently bound key) and `sig_new` (by `new_pubkey`) must both
    /// verify over [`ct_common::edge_heartbeat::signing_bytes_rotate`]`(id, old, new, ts)`:
    /// the old signature is the authority to change the identity, the new one proves that
    /// somebody actually holds the key being installed (a typo can not lock an edge out).
    /// `ts` must be within `skew_secs` of `now`. Replaying a captured request fails because
    /// afterwards the old key is no longer the bound one. `hb_seq` is deliberately kept: the
    /// new key continues the sequence, so a rotation is no way to reset replay protection or
    /// to re-enable v1 for the id.
    ///
    /// An id with no bound key has nothing to rotate ([`RotateReject::NoBinding`]): its next
    /// signed heartbeat binds as usual. Losing the key is **not** recoverable through this
    /// function by design; see [`Self::operator_unbind`].
    pub fn rotate_key(
        &self,
        id: &str,
        new_pubkey: &[u8; 32],
        ts: i64,
        sig_old: &[u8; 64],
        sig_new: &[u8; 64],
        now: i64,
        skew_secs: i64,
    ) -> rusqlite::Result<Result<(), RotateReject>> {
        use RotateReject as R;
        let conn = self.conn.lock_safe();
        let Some(bound): Option<Option<String>> =
            conn.query_row("SELECT pubkey FROM mesh_edges WHERE id = ?1", params![id], |r| r.get(0)).optional()?
        else {
            return Ok(Err(R::UnknownId));
        };
        let Some(bound_hex) = bound else { return Ok(Err(R::NoBinding)) };
        let Some(old_pk) = hex_decode_32(&bound_hex) else { return Ok(Err(R::Proof)) };
        if ts.abs_diff(now) > skew_secs.max(0) as u64 {
            return Ok(Err(R::Stale));
        }
        if &old_pk == new_pubkey {
            return Ok(Err(R::SameKey));
        }
        let msg = ct_common::edge_heartbeat::signing_bytes_rotate(id, &old_pk, new_pubkey, ts);
        let ok = |pk: &[u8; 32], sig: &[u8; 64]| {
            VerifyingKey::from_bytes(pk).is_ok_and(|vk| vk.verify(&msg, &Signature::from_bytes(sig)).is_ok())
        };
        if !ok(&old_pk, sig_old) || !ok(new_pubkey, sig_new) {
            return Ok(Err(R::Proof));
        }
        conn.execute(
            "UPDATE mesh_edges SET pubkey = ?2 WHERE id = ?1 AND pubkey = ?3",
            params![id, hex_encode(new_pubkey), bound_hex],
        )?;
        Ok(Ok(()))
    }

    /// Clear `id`'s bound identity key **and** heartbeat sequence -- the lost-key recovery.
    /// **Not reachable over the network** (#948): the former `POST .../rebind` authorised
    /// by the shared admin token let any holder of that token unbind a victim edge and bind
    /// its own key. This is only called by the host-local operator command
    /// `ct-control-plane edge-unbind <id>` (see [`unbind_on_host`]), i.e. by someone who can
    /// already read the database file. `peer_addr`/`last_seen` stay; the next heartbeat
    /// re-runs first-bind from a clean slate. Returns whether a row existed.
    pub fn operator_unbind(&self, id: &str) -> rusqlite::Result<bool> {
        let n = self
            .conn
            .lock_safe()
            .execute("UPDATE mesh_edges SET pubkey = NULL, hb_seq = NULL WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Delete `mesh_edges` rows that haven't heartbeated since `since` (#290
    /// housekeeping); returns the count removed. A permanently decommissioned
    /// edge's row otherwise lives forever — `live_edges`/`assign_edge` already
    /// filter it out of the *active* pool by `last_seen`, but it still bloats
    /// the table and every future full scan. Safe to call periodically with a
    /// generous cutoff (comfortably past any real edge's longest expected
    /// downtime, e.g. a redeploy window) — an edge that heartbeats again after
    /// being pruned just re-inserts on its next call, same as a brand-new one.
    ///
    /// **#948: rows with a bound identity key are kept.** Deleting one would also delete
    /// the binding, and whoever heartbeated first afterwards (with the shared token alone)
    /// could claim the id. Stale-but-bound rows are harmless otherwise: every lookup and
    /// the assignment pool already filter by `last_seen`. To retire an edge for good,
    /// unbind it first (`ct-control-plane edge-unbind <id>`), after which the normal
    /// pruning removes the row.
    pub fn prune_stale_edges(&self, since: i64) -> rusqlite::Result<usize> {
        self.conn
            .lock_safe()
            .execute("DELETE FROM mesh_edges WHERE last_seen < ?1 AND pubkey IS NULL", params![since])
    }

    /// Edges that have heartbeated at or after `since` (a Unix-seconds
    /// cutoff) — the pool [`assign_edge`] balances across.
    fn live_edges(&self, since: i64) -> rusqlite::Result<Vec<String>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare("SELECT id FROM mesh_edges WHERE last_seen >= ?1 ORDER BY id")?;
        let rows = stmt
            .query_map(params![since], |r| r.get::<_, String>(0))?
            .collect();
        rows
    }

    /// Pick which edge a *new* tunnel should be assigned to: the least-loaded
    /// (fewest existing ownership rows) among edges that heartbeated since
    /// `live_since`, or `default_id` when none have (today's single-edge
    /// reality, or a fresh deployment before any heartbeat has landed).
    pub fn assign_edge(&self, default_id: &str, live_since: i64) -> rusqlite::Result<String> {
        let live = self.live_edges(live_since)?;
        if live.is_empty() {
            return Ok(default_id.to_string());
        }
        let conn = self.conn.lock_safe();
        let mut best = live[0].clone();
        let mut best_count = i64::MAX;
        for id in &live {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM mesh_ownership WHERE edge_id = ?1",
                params![id],
                |r| r.get(0),
            )?;
            if count < best_count {
                best_count = count;
                best = id.clone();
            }
        }
        Ok(best)
    }

    /// Record that `edge_id` now owns `token` (and `hostname`, if this
    /// tunnel has a Browser-Plane binding). Upserts — a tunnel re-authorized
    /// or reassigned just overwrites its previous row.
    ///
    /// #334: `token` is this table's primary key, not `hostname` (a hostname column
    /// is only indexed, not unique) -- so without this, a hostname that changes which
    /// token owns it (its old tunnel deleted/replaced by a new one, a re-onboard under
    /// the same hostname with a fresh token, etc.) can end up with TWO rows both
    /// claiming it: the stale old token's row (never explicitly removed) and the new
    /// token's freshly-recorded one. `owned_by`/rehydration then replays BOTH pairs to
    /// the edge with no ordering guarantee tied to which is actually current -- an edge
    /// restart can rehydrate the stale one last and silently reject the live agent's
    /// real token. A hostname belongs to exactly one token at a time in reality, so
    /// enforce that here: clear any OTHER token's claim on this hostname before
    /// recording this one, rather than leaving that invariant to rehydration replay
    /// order (which was never a real ordering guarantee in the first place).
    pub fn record_ownership(
        &self,
        token: &str,
        hostname: Option<&str>,
        edge_id: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        // #446: the delete-then-insert wasn't wrapped in a real SQL transaction --
        // both ran on the same locked connection (safe against a CONCURRENT writer
        // in this same process), but a crash between the two (power loss, OOM-kill)
        // could still persist the delete without the insert, losing this token's
        // ownership row entirely. A transaction makes the pair atomic against that.
        let mut conn = self.conn.lock_safe();
        let tx = write_tx(&mut conn)?;
        if let Some(h) = hostname {
            tx.execute("DELETE FROM mesh_ownership WHERE hostname = ?1 AND token != ?2", params![h, token])?;
        }
        tx.execute(
            "INSERT INTO mesh_ownership (token, hostname, edge_id, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(token) DO UPDATE SET
                 hostname = excluded.hostname, edge_id = excluded.edge_id, updated_at = excluded.updated_at",
            params![token, hostname, edge_id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Which edge (id, peer_addr) owns `token`, if any. #285: the owning edge must have
    /// heartbeated within [`OWNERSHIP_LIVENESS_SECS`] -- an edge that died (or was
    /// decommissioned) without its stale `mesh_edges` row being pruned yet must not keep
    /// resolving as a live owner, or mesh-relay/promotion traffic black-holes against its
    /// dead `peer_addr` until someone notices and prunes manually.
    pub fn lookup_by_token(&self, token: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT e.id, e.peer_addr FROM mesh_ownership o
                 JOIN mesh_edges e ON e.id = o.edge_id
                 WHERE o.token = ?1 AND e.last_seen >= ?2",
                params![token, now_secs() - OWNERSHIP_LIVENESS_SECS],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// [`lookup_by_token`](Self::lookup_by_token), batched: one query for every token
    /// instead of one query per token (#775 tier-3 -- `admin_ui_tunnels`'s per-row loop
    /// was doing exactly that, one `SELECT` per tunnel on every dashboard load). Missing
    /// or dead-owner tokens are simply absent from the returned map, same as `None` from
    /// the single-token form. Empty `tokens` short-circuits to an empty map without
    /// touching the connection at all.
    pub fn lookup_by_token_bulk(&self, tokens: &[String]) -> rusqlite::Result<HashMap<String, (String, String)>> {
        if tokens.is_empty() {
            return Ok(HashMap::new());
        }
        let placeholders = std::iter::repeat("?").take(tokens.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT o.token, e.id, e.peer_addr FROM mesh_ownership o
             JOIN mesh_edges e ON e.id = o.edge_id
             WHERE o.token IN ({placeholders}) AND e.last_seen >= ?"
        );
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare(&sql)?;
        let cutoff = now_secs() - OWNERSHIP_LIVENESS_SECS;
        let params_iter = tokens.iter().map(|t| t as &dyn rusqlite::ToSql).chain(std::iter::once(&cutoff as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(params_from_iter(params_iter), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out = HashMap::with_capacity(tokens.len());
        for row in rows {
            let (token, edge_id, peer_addr) = row?;
            out.insert(token, (edge_id, peer_addr));
        }
        Ok(out)
    }

    /// Whether `token` has ANY recorded ownership row at all (#445) — a plain existence
    /// check, deliberately NOT liveness-gated like [`lookup_by_token`](Self::lookup_by_token).
    /// Boot-time backfill uses this to decide whether a tunnel's row is genuinely MISSING
    /// and needs creating; `lookup_by_token`'s liveness join routinely reports "none" at
    /// boot for perfectly-correct existing rows too (their owning edge just hasn't
    /// heartbeated yet this boot) — using that as the existence check would silently
    /// re-home every tunnel to the local edge on every restart in a multi-edge deployment.
    pub fn has_ownership(&self, token: &str) -> rusqlite::Result<bool> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT 1 FROM mesh_ownership WHERE token = ?1",
                params![token],
                |_| Ok(()),
            )
            .optional()
            .map(|row| row.is_some())
    }

    /// Whether `token` is the recorded owner of exactly `hostname` — the
    /// authorization check the ACME DNS-01 endpoint gates on (#153 follow-up):
    /// an agent proves it may claim `_acme-challenge.<hostname>` by presenting
    /// the routing token this registry already knows is bound to that
    /// hostname, so no separate credential/allowlist is needed.
    pub fn token_owns_hostname(&self, token: &str, hostname: &str) -> rusqlite::Result<bool> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT 1 FROM mesh_ownership WHERE token = ?1 AND hostname = ?2",
                params![token, hostname],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
    }

    /// Which edge (id, peer_addr) owns `hostname`, if any. #285: same liveness gate as
    /// [`Self::lookup_by_token`] -- see its doc comment.
    pub fn lookup_by_host(&self, hostname: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT e.id, e.peer_addr FROM mesh_ownership o
                 JOIN mesh_edges e ON e.id = o.edge_id
                 WHERE o.hostname = ?1 AND e.last_seen >= ?2",
                params![hostname, now_secs() - OWNERSHIP_LIVENESS_SECS],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// Every (token, hostname) pair currently assigned to `edge_id` — what a
    /// booting edge replays into its local `host_auth`/`hosts` maps so a
    /// restart no longer silently forgets every authorization.
    pub fn owned_by(&self, edge_id: &str) -> rusqlite::Result<Vec<(String, Option<String>)>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare("SELECT token, hostname FROM mesh_ownership WHERE edge_id = ?1")?;
        let rows = stmt
            .query_map(params![edge_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect();
        rows
    }

    /// Forget `token`'s ownership record — a tunnel revoke/delete, so a stale row
    /// doesn't keep claiming an edge still owns a token nobody authorized anymore.
    pub fn remove_ownership(&self, token: &str) -> rusqlite::Result<()> {
        self.conn
            .lock_safe()
            .execute("DELETE FROM mesh_ownership WHERE token = ?1", params![token])?;
        Ok(())
    }

    /// #334: remove any OTHER token's stale claim on `hostname`, without touching
    /// `keep_token`'s own row (unlike [`Self::record_ownership`], this never
    /// creates or reassigns `keep_token`'s row — safe to call for a tunnel whose
    /// own row already exists and must NOT have its `edge_id` silently
    /// reassigned). Used by the boot-time reconciliation pass to self-heal
    /// hostnames that predate the fix in `record_ownership` -- a live tunnel
    /// whose hostname a now-stale token's row still also claims.
    pub fn reconcile_hostname_owner(&self, hostname: &str, keep_token: &str) -> rusqlite::Result<()> {
        self.conn
            .lock_safe()
            .execute("DELETE FROM mesh_ownership WHERE hostname = ?1 AND token != ?2", params![hostname, keep_token])?;
        Ok(())
    }
}

/// Shared handle the two ownership-recording hook points use (portal_api.rs's tunnel
/// creation flow, service.rs's `/registry/authorize-host` proxy) to record which edge
/// now owns a freshly-authorized (token, hostname) pair. Best-effort: a registry write
/// failure is logged, never surfaces to the caller — the tunnel/authorization itself
/// already succeeded and must not fail because of this bookkeeping.
#[derive(Clone)]
pub struct EdgeMeshHandle {
    store: Arc<SqliteEdgeMesh>,
    local_edge_id: Arc<str>,
}

impl EdgeMeshHandle {
    pub fn new(store: Arc<SqliteEdgeMesh>, local_edge_id: Arc<str>) -> Self {
        Self { store, local_edge_id }
    }

    /// Record that this deployment's local edge now owns `token` (and `host`, if any).
    pub fn record(&self, token: &str, host: Option<&str>) {
        if let Err(e) = self.store.record_ownership(token, host, &self.local_edge_id, now_secs()) {
            eprintln!("ct-cp: edge_mesh record_ownership failed: {e}");
        }
    }

    /// Forget `token`'s ownership record (a tunnel revoke/delete).
    pub fn forget(&self, token: &str) {
        if let Err(e) = self.store.remove_ownership(token) {
            eprintln!("ct-cp: edge_mesh remove_ownership failed: {e}");
        }
    }

    /// Look up which edge (if any) owns `host`, straight through to the
    /// underlying registry -- used by the Rot->Gelb synchronous promotion
    /// (`acme_broker::try_promote_rot_to_gelb`) to confirm the edge already
    /// knows about a hostname before promoting it.
    pub fn lookup_by_host(&self, host: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.store.lookup_by_host(host)
    }

    /// Look up which edge (if any) owns `token`, straight through to the
    /// underlying registry -- ADR-0025 Decision 6: the admin console's live
    /// tunnel/topology dashboard's "which edge is this tunnel on" column.
    pub fn lookup_by_token(&self, token: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.store.lookup_by_token(token)
    }

    /// [`lookup_by_token`](Self::lookup_by_token), batched (#775 tier-3) -- straight
    /// through to [`SqliteEdgeMesh::lookup_by_token_bulk`].
    pub fn lookup_by_token_bulk(&self, tokens: &[String]) -> rusqlite::Result<HashMap<String, (String, String)>> {
        self.store.lookup_by_token_bulk(tokens)
    }
}

#[derive(Deserialize)]
struct HeartbeatBody {
    id: String,
    peer_addr: String,
    /// #287: this edge's ed25519 public identity key (64-hex), optional for backward
    /// compatibility with a not-yet-upgraded edge. Present together with `signature` or
    /// not at all — one without the other is treated as no proof presented.
    #[serde(default)]
    pubkey: Option<String>,
    /// #287: this edge's signature (128-hex) over
    /// `edge_heartbeat_signing_bytes(id, peer_addr)`, proving possession of `pubkey`'s
    /// private half.
    #[serde(default)]
    signature: Option<String>,
    /// #983: the v2 proof (signed `ts` + `seq`, see [`edge_heartbeat_signing_bytes_v2`]).
    /// A separate object, not new meaning for `pubkey`/`signature`: a control plane that
    /// predates #983 ignores the unknown field and treats the heartbeat as v1/unsigned, so
    /// the edge can be upgraded first. When present it takes precedence over the v1 pair.
    #[serde(default)]
    proof_v2: Option<ProofV2Body>,
}

#[derive(Deserialize)]
struct ProofV2Body {
    /// 64-hex ed25519 public key.
    pubkey: String,
    /// Unix seconds the edge signed at.
    ts: i64,
    /// Strictly increasing per edge id (the edge seeds it from its clock in ms).
    seq: u64,
    /// 128-hex signature over `edge_heartbeat_signing_bytes_v2(id, peer_addr, ts, seq)`.
    signature: String,
}

#[derive(Deserialize)]
struct LookupQuery {
    token: Option<String>,
    host: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct OwnerResp {
    edge_id: String,
    peer_addr: String,
}

#[derive(Serialize, Deserialize)]
struct OwnedPair {
    token: String,
    hostname: Option<String>,
    /// #779: the tunnel's access window, when the owner set one. Omitted from the JSON
    /// entirely when absent (and `default` when parsing), so an edge and a control
    /// plane on either side of this change still understand each other: absent =
    /// unrestricted, exactly what every pair meant before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<ct_common::access_window::AccessPolicy>,
}

#[derive(Clone)]
struct MeshState {
    store: Arc<SqliteEdgeMesh>,
    admin_token: Option<[u8; 32]>,
    /// #779: where the access windows live (`tunnel_access_policies`, keyed by tunnel
    /// and joined to the routing token). `None` (the original [`edge_mesh_router`]
    /// constructor, every pre-existing test) = rehydrate answers without policies,
    /// byte-for-byte what it answered before.
    tunnels: Option<Arc<crate::storage::SqliteTunnelStore>>,
    /// #983: freshness window / v1 switch for the heartbeat verifier.
    hb_policy: HeartbeatPolicy,
    /// #983: the clock the heartbeat handler uses (injected so tests need neither
    /// `set_var` nor sleeping).
    now: fn() -> i64,
}

use ct_common::time::now_secs_i64 as now_secs;

async fn heartbeat(
    State(st): State<MeshState>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    crate::service::require_admin(&headers, &st.admin_token, "edge heartbeat requires the admin token")?;
    let now = (st.now)();
    // #983: a v2 proof takes precedence. Malformed hex is a 400, never "no proof" (same
    // reasoning as the v1 branch below).
    if let Some(p2) = &body.proof_v2 {
        let pk = hex_decode_32(&p2.pubkey).ok_or((StatusCode::BAD_REQUEST, "proof_v2.pubkey must be 64 hex chars".to_string()))?;
        let sig = hex_decode_64(&p2.signature).ok_or((StatusCode::BAD_REQUEST, "proof_v2.signature must be 128 hex chars".to_string()))?;
        let proof = HeartbeatProof::V2 { pubkey: &pk, sig: &sig, ts: p2.ts, seq: p2.seq };
        return finish_heartbeat(&st, &body.id, &body.peer_addr, proof, now);
    }
    // #287: a pubkey/signature present but not valid 64/128-hex is a malformed proof, not
    // "no proof" -- reject outright rather than silently treating it as an unkeyed
    // heartbeat (which would let a malformed-on-purpose request bypass a bound key's check
    // by masquerading as a legacy no-proof caller).
    let proof = match (body.pubkey.as_deref(), body.signature.as_deref()) {
        (Some(pk_hex), Some(sig_hex)) => {
            let pk = hex_decode_32(pk_hex).ok_or((StatusCode::BAD_REQUEST, "pubkey must be 64 hex chars".to_string()))?;
            let sig = hex_decode_64(sig_hex).ok_or((StatusCode::BAD_REQUEST, "signature must be 128 hex chars".to_string()))?;
            Some((pk, sig))
        }
        (None, None) => None,
        _ => return Err((StatusCode::BAD_REQUEST, "pubkey and signature must be presented together".to_string())),
    };
    if proof.is_some() {
        // #983: deprecated -- v1 carries no freshness. One line per heartbeat (30 s per
        // edge), so an operator can see which edges still need the v2 signer.
        eprintln!("ct-cp: edge heartbeat for id {:?} uses the deprecated v1 proof (no freshness, replayable; #983) -- upgrade the edge to v2 signing", body.id);
    }
    let hp = match &proof {
        Some((pk, sig)) => HeartbeatProof::V1(pk, sig),
        None => HeartbeatProof::None,
    };
    finish_heartbeat(&st, &body.id, &body.peer_addr, hp, now)
}

fn finish_heartbeat(
    st: &MeshState,
    id: &str,
    peer_addr: &str,
    proof: HeartbeatProof<'_>,
    now: i64,
) -> Result<StatusCode, (StatusCode, String)> {
    match st
        .store
        .heartbeat_checked(id, peer_addr, proof, now, &st.hb_policy)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        Ok(()) => Ok(StatusCode::OK),
        Err(why) => {
            eprintln!("ct-cp: edge heartbeat for id {id:?} refused: {why:?}");
            Err((StatusCode::FORBIDDEN, why.message().to_string()))
        }
    }
}

/// Body of `POST /internal/edges/:id/rebind` (#948): a key **rotation**, signed by the key
/// bound now and by the new key (see [`SqliteEdgeMesh::rotate_key`]).
#[derive(Deserialize)]
struct RotateBody {
    /// 64-hex ed25519 public key to install.
    new_pubkey: String,
    /// Unix seconds the request was signed at.
    ts: i64,
    /// 128-hex signature by the CURRENTLY bound key over
    /// `ct_common::edge_heartbeat::signing_bytes_rotate(id, old, new, ts)`.
    sig_old: String,
    /// 128-hex signature by `new_pubkey` over the same bytes.
    sig_new: String,
}

/// `POST /internal/edges/:id/rebind` (#409, reworked by #948): rotate `id`'s identity key.
/// The shared admin token is still required (it is the transport gate) but **no longer
/// sufficient**: the request must carry a rotation signed by the key currently bound to
/// `id`. Without a body -- the pre-#948 call -- it answers 403 and changes nothing. Losing
/// the key is a host operation, not a network one: `ct-control-plane edge-unbind <id>`
/// (docs/ops/runbook.md).
async fn rebind(
    State(st): State<MeshState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<StatusCode, (StatusCode, String)> {
    crate::service::require_admin(&headers, &st.admin_token, "edge rebind requires the admin token")?;
    if body.is_empty() {
        eprintln!("ct-cp: edge rebind for id {id:?} REFUSED: shared admin token alone cannot clear an identity binding (#948)");
        return Err((
            StatusCode::FORBIDDEN,
            "rebind needs a key-rotation proof signed by the key currently bound to this id; \
             if that key is lost, an operator runs `ct-control-plane edge-unbind <id>` on the control-plane host (#948)"
                .to_string(),
        ));
    }
    let b: RotateBody =
        serde_json::from_slice(&body).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid rotation body: {e}")))?;
    let pk = hex_decode_32(&b.new_pubkey).ok_or((StatusCode::BAD_REQUEST, "new_pubkey must be 64 hex chars".to_string()))?;
    let sig_old = hex_decode_64(&b.sig_old).ok_or((StatusCode::BAD_REQUEST, "sig_old must be 128 hex chars".to_string()))?;
    let sig_new = hex_decode_64(&b.sig_new).ok_or((StatusCode::BAD_REQUEST, "sig_new must be 128 hex chars".to_string()))?;
    let verdict = st
        .store
        .rotate_key(&id, &pk, b.ts, &sig_old, &sig_new, (st.now)(), st.hb_policy.skew_secs)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match verdict {
        Ok(()) => {
            eprintln!("ct-cp: NOTICE edge identity key for id {id:?} ROTATED to {} (signed by the previous key; #948)", b.new_pubkey);
            Ok(StatusCode::OK)
        }
        Err(why) => {
            eprintln!("ct-cp: edge key rotation for id {id:?} refused: {why:?} (#948)");
            let (code, msg) = match why {
                RotateReject::UnknownId => (StatusCode::NOT_FOUND, format!("no mesh_edges row for id {id:?}")),
                RotateReject::NoBinding => (StatusCode::CONFLICT, "this id has no bound key; its next signed heartbeat binds one".to_string()),
                RotateReject::Stale => (StatusCode::FORBIDDEN, "rotation timestamp outside the freshness window (check the clock)".to_string()),
                RotateReject::SameKey => (StatusCode::CONFLICT, "new_pubkey is already the bound key".to_string()),
                RotateReject::Proof => (StatusCode::FORBIDDEN, "rotation signatures did not verify against the bound key and the new key".to_string()),
            };
            Err((code, msg))
        }
    }
}

/// Host-local lost-key recovery, behind `ct-control-plane edge-unbind <id>` (#948): opens
/// the database file directly, so it needs the same access as reading `mesh_edges` itself
/// -- the shared token is neither needed nor of any use. Safe against a running control
/// plane (WAL). Returns the message to print; `Err` for an unknown id or a DB failure.
pub fn unbind_on_host(db_path: &str, id: &str) -> Result<String, String> {
    let store = SqliteEdgeMesh::open(db_path).map_err(|e| format!("cannot open {db_path}: {e}"))?;
    match store.operator_unbind(id) {
        Ok(true) => {
            let line = format!(
                "ct-cp: NOTICE edge identity binding for id {id:?} CLEARED by the host operator (edge-unbind); \
                 the next signed heartbeat from that id binds a new key (#948)"
            );
            eprintln!("{line}");
            Ok(line)
        }
        Ok(false) => Err(format!("no mesh_edges row for id {id:?} (nothing to clear)")),
        Err(e) => Err(format!("database error: {e}")),
    }
}

/// `GET /internal/edges/lookup` -- by `host=`, or by routing token. #936: the token goes in
/// the `x-ct-routing-token` header; the old `?token=` query form is still accepted (and
/// logged once per caller, see `legacy_token_layer`) for senders of an older release. The
/// header wins if both are present. (`host` is not a credential and stays a query parameter.)
async fn lookup(
    State(st): State<MeshState>,
    headers: HeaderMap,
    Query(q): Query<LookupQuery>,
) -> Result<Json<OwnerResp>, (StatusCode, String)> {
    crate::service::require_admin(&headers, &st.admin_token, "mesh lookup requires the admin token")?;
    let header_token = headers
        .get("x-ct-routing-token")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());
    let found = if let Some(t) = header_token.or(q.token.as_deref()) {
        st.store.lookup_by_token(t)
    } else if let Some(h) = q.host.as_deref() {
        st.store.lookup_by_host(h)
    } else {
        return Err((StatusCode::BAD_REQUEST, "token or host required".to_string()));
    }
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match found {
        Some((edge_id, peer_addr)) => Ok(Json(OwnerResp { edge_id, peer_addr })),
        None => Err((StatusCode::NOT_FOUND, "no owner recorded".to_string())),
    }
}

async fn rehydrate(
    State(st): State<MeshState>,
    headers: HeaderMap,
    Path(edge_id): Path<String>,
) -> Result<Json<Vec<OwnedPair>>, (StatusCode, String)> {
    crate::service::require_admin(&headers, &st.admin_token, "rehydration requires the admin token")?;
    // #779: attach each pair's access window so a restarted edge enforces it from its
    // first accepted connection, not from the next portal change. Best-effort: a
    // policy-store read failure is logged and the pairs go out without policies (the
    // hostname authorizations are the part a boot cannot do without).
    let mut policies = match st.tunnels.as_ref().map(|t| t.access_policies_by_token()) {
        Some(Ok(map)) => map,
        Some(Err(e)) => {
            eprintln!(
                "ct-cp: rehydrate for {edge_id}: access policies unreadable ({e}) -- replayed without them (#779)"
            );
            std::collections::HashMap::new()
        }
        None => std::collections::HashMap::new(),
    };
    // ADR-0030: the registry holds one hostname per token, so the key origin of a web
    // application host is not in it; the edge is told it as a second pair of the same token
    // (with the same access window), or it would serve the application and refuse its keys
    // after every restart. A failed read is loud: the edge would come up without them.
    let mut key_hosts = match st.tunnels.as_ref().map(|t| t.key_hosts_by_token()) {
        Some(Ok(map)) => map,
        Some(Err(e)) => {
            eprintln!("ct-cp: rehydrate for {edge_id}: key hosts unreadable ({e}) -- replayed without them (ADR-0030)");
            std::collections::HashMap::new()
        }
        None => std::collections::HashMap::new(),
    };
    let mut pairs = Vec::new();
    for (token, hostname) in st.store.owned_by(&edge_id).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))? {
        let policy = policies.remove(&token);
        if let Some(key_host) = key_hosts.remove(&token) {
            pairs.push(OwnedPair { token: token.clone(), hostname: Some(key_host), policy: policy.clone() });
        }
        pairs.push(OwnedPair { token, hostname, policy });
    }
    Ok(Json(pairs))
}

/// Build the edge-mesh router: `POST /internal/edges/heartbeat`,
/// `GET /internal/edges/lookup?host=` (or the token via `x-ct-routing-token`; `?token=` is the
/// deprecated form, #936), `GET /internal/edges/rehydrate/:edge_id`.
/// Gated by the same shared admin token as every other admin-facing writer
/// here (`#186`'s one extract-and-compare). **`None` mounts nothing** (#934, fail closed:
/// every route 404s and a loud line names `CT_CP_EDGE_ADMIN_TOKEN`).
pub fn edge_mesh_router(store: Arc<SqliteEdgeMesh>, admin_token: Option<[u8; 32]>) -> Router {
    edge_mesh_router_with_policies(store, admin_token, None)
}

/// #779: [`edge_mesh_router`] plus the tunnel store, so `GET /internal/edges/rehydrate/
/// :edge_id` can attach each pair's access window. Production wiring (`service.rs`)
/// uses this; `tunnels: None` behaves exactly like [`edge_mesh_router`].
pub fn edge_mesh_router_with_policies(
    store: Arc<SqliteEdgeMesh>,
    admin_token: Option<[u8; 32]>,
    tunnels: Option<Arc<crate::storage::SqliteTunnelStore>>,
) -> Router {
    edge_mesh_router_configured(store, admin_token, tunnels, HeartbeatPolicy::from_env(), now_secs)
}

/// #983: [`edge_mesh_router_with_policies`] with the heartbeat verifier policy and clock
/// injected (production passes `HeartbeatPolicy::from_env()` and the wall clock).
pub fn edge_mesh_router_configured(
    store: Arc<SqliteEdgeMesh>,
    admin_token: Option<[u8; 32]>,
    tunnels: Option<Arc<crate::storage::SqliteTunnelStore>>,
    hb_policy: HeartbeatPolicy,
    now: fn() -> i64,
) -> Router {
    // #934: fail closed. `rehydrate` returns every routing token an edge owns (a bearer
    // credential) and an unauthenticated heartbeat overwrites an edge's `peer_addr`, so
    // "no token configured" must mean "no routes", never "open". There is deliberately no
    // opt-in switch for an open mode: a single-edge deployment without the token has no
    // edge-to-control-plane link at all (the edge's mesh client needs the same token) and
    // does not use these routes.
    if admin_token.is_none() {
        eprintln!("{}", mesh_disabled_startup_line());
        return Router::new();
    }
    build_router(store, admin_token, tunnels, hb_policy, now)
}

/// #934: the loud startup line for the missing-token case (kept as a function so the test
/// pins that it names the variable the operator has to set).
pub fn mesh_disabled_startup_line() -> String {
    "ct-cp: ERROR #934: CT_CP_EDGE_ADMIN_TOKEN is NOT SET -- the edge-mesh routes \
     (/internal/edges/heartbeat|lookup|rehydrate|rebind) are NOT MOUNTED (404). Multi-edge \
     routing, token rehydration after an edge restart and mesh relay are OFF. Set \
     CT_CP_EDGE_ADMIN_TOKEN (64 hex, the same value as the edge's CT_EDGE_ADMIN_TOKEN) and \
     restart the control plane."
        .to_string()
}

/// The router itself. Private: the only way in from production code is
/// [`edge_mesh_router_configured`], which refuses `admin_token == None`. (Tests of the
/// handlers' own logic build it open on purpose.)
fn build_router(
    store: Arc<SqliteEdgeMesh>,
    admin_token: Option<[u8; 32]>,
    tunnels: Option<Arc<crate::storage::SqliteTunnelStore>>,
    hb_policy: HeartbeatPolicy,
    now: fn() -> i64,
) -> Router {
    crate::legacy_token_layer::warn_legacy_token_forms(
        Router::new()
            .route("/internal/edges/heartbeat", post(heartbeat))
            .route("/internal/edges/lookup", get(lookup))
            .route("/internal/edges/rehydrate/:edge_id", get(rehydrate))
            .route("/internal/edges/:id/rebind", post(rebind))
            .with_state(MeshState { store, admin_token, tunnels, hb_policy, now }),
        crate::legacy_token_layer::MESH_LOOKUP_LEGACY,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use ed25519_dalek::{Signer, SigningKey};
    use tower::ServiceExt;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sign_heartbeat(sk: &SigningKey, id: &str, peer_addr: &str) -> (String, String) {
        let pk_hex = hex_encode(sk.verifying_key().as_bytes());
        let sig = sk.sign(&edge_heartbeat_signing_bytes(id, peer_addr));
        (pk_hex, hex_encode(&sig.to_bytes()))
    }

    fn store() -> Arc<SqliteEdgeMesh> {
        Arc::new(SqliteEdgeMesh::open_in_memory().unwrap())
    }

    #[test]
    fn hex_decoders_reject_non_ascii_input_instead_of_panicking_596() {
        // #596: same char-boundary hazard as service.rs::hex_decode_32/64 (#401) -- a
        // multi-byte UTF-8 char can pass the byte-length guard and still land mid-char at
        // a later `s[i..j]` slice, which panics rather than returning `None` as each
        // function's own `Option` contract promises.
        let euro_64 = format!("{}{}", '€', "a".repeat(61));
        assert_eq!(euro_64.len(), 64);
        assert_eq!(hex_decode_32(&euro_64), None, "must reject, not panic");

        let euro_128 = format!("{}{}", '€', "a".repeat(125));
        assert_eq!(euro_128.len(), 128);
        assert_eq!(hex_decode_64(&euro_128), None, "must reject, not panic");

        // Real valid hex still round-trips correctly (the fix must not reject legitimate input).
        let real = "ab".repeat(32);
        assert!(hex_decode_32(&real).is_some());
    }

    #[test]
    fn assign_edge_defaults_when_nothing_has_heartbeated() {
        let s = store();
        assert_eq!(s.assign_edge("edge-1", now_secs() - 60).unwrap(), "edge-1");
    }

    #[test]
    fn assign_edge_balances_across_live_edges_by_current_load() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.heartbeat("edge-2", "10.0.0.2:4437", None, now).unwrap();
        // edge-1 already has 3 tunnels, edge-2 has 0 -> new ones go to edge-2.
        for i in 0..3 {
            s.record_ownership(&format!("tok{i}"), None, "edge-1", now).unwrap();
        }
        assert_eq!(s.assign_edge("edge-1", now - 60).unwrap(), "edge-2");
    }

    #[test]
    fn assign_edge_ignores_stale_edges() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now - 600).unwrap(); // stale
        assert_eq!(s.assign_edge("edge-1", now - 60).unwrap(), "edge-1", "falls back to default, not the stale edge");
    }

    // #287: TOFU identity binding on SqliteEdgeMesh::heartbeat.

    #[test]
    fn unkeyed_heartbeats_remain_unaffected_for_backward_compatibility() {
        let s = store();
        let now = now_secs();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap(), "no proof presented, no key ever bound -> accepted");
        assert!(s.heartbeat("edge-1", "10.0.0.2:4437", None, now + 1).unwrap(), "still unbound -> a later unkeyed heartbeat can move the peer_addr");
    }

    #[test]
    fn first_keyed_heartbeat_binds_the_key_for_that_id() {
        let s = store();
        let now = now_secs();
        let sk = signing_key(1);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap(), "first proof for this id binds the key");
    }

    #[test]
    fn subsequent_heartbeat_with_the_bound_key_is_accepted_and_updates_peer_addr() {
        let s = store();
        let now = now_secs();
        let sk = signing_key(2);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap());

        let (pk_hex2, sig_hex2) = sign_heartbeat(&sk, "edge-1", "10.0.0.9:4437");
        let pk2 = hex_decode_32(&pk_hex2).unwrap();
        let sig2 = hex_decode_64(&sig_hex2).unwrap();
        assert!(
            s.heartbeat("edge-1", "10.0.0.9:4437", Some((&pk2, &sig2)), now + 1).unwrap(),
            "same bound key, new peer_addr -> accepted (legit edge moved/restarted)"
        );
        assert_eq!(s.live_edges(now).unwrap(), vec!["edge-1".to_string()]);
    }

    #[test]
    fn heartbeat_with_a_different_key_is_rejected_once_a_key_is_bound() {
        let s = store();
        let now = now_secs();
        let legit = signing_key(3);
        let (pk_hex, sig_hex) = sign_heartbeat(&legit, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap());

        // A rogue holder of the shared admin token, but NOT edge-1's private key, tries to
        // redirect edge-1's traffic to an attacker-controlled peer_addr (#287's exact scenario).
        let rogue = signing_key(4);
        let (rogue_pk_hex, rogue_sig_hex) = sign_heartbeat(&rogue, "edge-1", "6.6.6.6:4437");
        let rogue_pk = hex_decode_32(&rogue_pk_hex).unwrap();
        let rogue_sig = hex_decode_64(&rogue_sig_hex).unwrap();
        assert!(
            !s.heartbeat("edge-1", "6.6.6.6:4437", Some((&rogue_pk, &rogue_sig)), now + 1).unwrap(),
            "different key than the one bound to edge-1 -> rejected"
        );
        assert_eq!(
            s.live_edges(now).unwrap(),
            vec!["edge-1".to_string()],
            "sanity: edge-1 row still present"
        );
    }

    #[test]
    fn operator_unbind_clears_a_lost_key_so_a_fresh_key_can_bind_again_409() {
        // #409: the #287 TOFU binding has no recovery path on its own -- an edge that
        // lost its identity key (fresh volume, rotated secret, restored-from-backup host)
        // can never heartbeat under its own id again without this. Real proof: bind a
        // key, confirm a DIFFERENT key is rejected (matching #287's own test above),
        // rebind, then confirm that SAME different key -- representing the edge's new,
        // legitimately-generated identity -- now binds cleanly.
        let s = store();
        let now = now_secs();
        let lost_key = signing_key(5);
        let (pk_hex, sig_hex) = sign_heartbeat(&lost_key, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap());

        let new_key = signing_key(6);
        let (new_pk_hex, new_sig_hex) = sign_heartbeat(&new_key, "edge-1", "10.0.0.1:4437");
        let new_pk = hex_decode_32(&new_pk_hex).unwrap();
        let new_sig = hex_decode_64(&new_sig_hex).unwrap();
        assert!(
            !s.heartbeat("edge-1", "10.0.0.1:4437", Some((&new_pk, &new_sig)), now + 1).unwrap(),
            "before rebind: the new key is correctly rejected, same as any other mismatched key"
        );

        assert!(s.operator_unbind("edge-1").unwrap(), "a row existed for edge-1, so unbind reports true");
        assert!(!s.operator_unbind("no-such-edge").unwrap(), "an unknown id has nothing to clear");

        assert!(
            s.heartbeat("edge-1", "10.0.0.1:4437", Some((&new_pk, &new_sig)), now + 2).unwrap(),
            "after rebind: the new key binds cleanly, as if this were a fresh id"
        );
        // And the OLD (lost) key is now correctly rejected -- the binding really moved,
        // not just "anything goes now".
        let (old_pk_hex2, old_sig_hex2) = sign_heartbeat(&lost_key, "edge-1", "10.0.0.1:4437");
        let old_pk2 = hex_decode_32(&old_pk_hex2).unwrap();
        let old_sig2 = hex_decode_64(&old_sig_hex2).unwrap();
        assert!(
            !s.heartbeat("edge-1", "10.0.0.1:4437", Some((&old_pk2, &old_sig2)), now + 3).unwrap(),
            "the old, lost key is rejected once the new one is bound"
        );
    }

    #[test]
    fn heartbeat_with_no_proof_is_rejected_once_a_key_is_bound() {
        let s = store();
        let now = now_secs();
        let sk = signing_key(5);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap());

        assert!(
            !s.heartbeat("edge-1", "6.6.6.6:4437", None, now + 1).unwrap(),
            "once a key is bound, an unkeyed heartbeat for the same id is rejected, not treated as legacy"
        );
    }

    #[test]
    fn heartbeat_with_a_signature_over_the_wrong_peer_addr_is_rejected() {
        let s = store();
        let now = now_secs();
        let sk = signing_key(6);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:4437");
        let pk = hex_decode_32(&pk_hex).unwrap();
        let sig = hex_decode_64(&sig_hex).unwrap();
        assert!(s.heartbeat("edge-1", "10.0.0.1:4437", Some((&pk, &sig)), now).unwrap());

        // Same bound key, but the signature was over a different peer_addr than the one now
        // presented -- a captured signature must not be replayable to claim a new address.
        let stale_sig_over_new_addr = sig; // signed "10.0.0.1:4437", replayed against "9.9.9.9:4437"
        assert!(
            !s.heartbeat("edge-1", "9.9.9.9:4437", Some((&pk, &stale_sig_over_new_addr)), now + 1).unwrap(),
            "signature doesn't cover the presented peer_addr -> rejected"
        );
    }

    #[test]
    fn distinct_ids_bind_independent_keys() {
        let s = store();
        let now = now_secs();
        let sk1 = signing_key(7);
        let sk2 = signing_key(8);
        let (pk1, sig1) = sign_heartbeat(&sk1, "edge-1", "10.0.0.1:4437");
        let (pk2, sig2) = sign_heartbeat(&sk2, "edge-2", "10.0.0.2:4437");
        assert!(s
            .heartbeat("edge-1", "10.0.0.1:4437", Some((&hex_decode_32(&pk1).unwrap(), &hex_decode_64(&sig1).unwrap())), now)
            .unwrap());
        assert!(s
            .heartbeat("edge-2", "10.0.0.2:4437", Some((&hex_decode_32(&pk2).unwrap(), &hex_decode_64(&sig2).unwrap())), now)
            .unwrap());

        // edge-2's key must not authorize heartbeats for edge-1.
        assert!(!s
            .heartbeat("edge-1", "6.6.6.6:4437", Some((&hex_decode_32(&pk2).unwrap(), &hex_decode_64(&sig2).unwrap())), now + 1)
            .unwrap());
    }

    #[test]
    fn prune_stale_edges_removes_only_rows_older_than_the_cutoff_290() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-live", "10.0.0.1:4437", None, now).unwrap();
        s.heartbeat("edge-decommissioned", "10.0.0.2:4437", None, now - 1_000).unwrap();

        assert_eq!(s.prune_stale_edges(now - 500).unwrap(), 1, "exactly the decommissioned row is pruned");
        assert_eq!(s.live_edges(now - 60).unwrap(), vec!["edge-live".to_string()], "the live edge survives");

        // A pruned edge that heartbeats again just re-inserts, same as brand-new.
        s.heartbeat("edge-decommissioned", "10.0.0.2:4438", None, now).unwrap();
        assert_eq!(
            s.live_edges(now - 60).unwrap(),
            vec!["edge-decommissioned".to_string(), "edge-live".to_string()]
        );

        // A second prune with the same cutoff finds nothing new to remove.
        assert_eq!(s.prune_stale_edges(now - 500).unwrap(), 0);
    }

    #[test]
    fn record_and_lookup_ownership_by_token_and_host() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.record_ownership("deadbeef", Some("app.example.com"), "edge-1", now).unwrap();

        let by_token = s.lookup_by_token("deadbeef").unwrap().expect("found by token");
        assert_eq!(by_token, ("edge-1".to_string(), "10.0.0.1:4437".to_string()));

        let by_host = s.lookup_by_host("app.example.com").unwrap().expect("found by host");
        assert_eq!(by_host, ("edge-1".to_string(), "10.0.0.1:4437".to_string()));

        assert!(s.lookup_by_token("unknown").unwrap().is_none());
        assert!(s.lookup_by_host("unknown.example.com").unwrap().is_none());
    }

    #[test]
    fn lookup_by_token_and_host_stop_resolving_a_dead_edges_stale_ownership_row_285() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.record_ownership("deadbeef", Some("app.example.com"), "edge-1", now).unwrap();

        // Fresh heartbeat -> still resolves normally.
        assert!(s.lookup_by_token("deadbeef").unwrap().is_some());
        assert!(s.lookup_by_host("app.example.com").unwrap().is_some());

        // edge-1 dies without its mesh_edges row being pruned: its last heartbeat ages
        // past OWNERSHIP_LIVENESS_SECS, but mesh_ownership still points at it.
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now - OWNERSHIP_LIVENESS_SECS - 1).unwrap();

        assert!(
            s.lookup_by_token("deadbeef").unwrap().is_none(),
            "a dead edge's stale ownership row must not keep resolving as a live owner"
        );
        assert!(
            s.lookup_by_host("app.example.com").unwrap().is_none(),
            "same liveness gate applies to host lookups"
        );

        // Once edge-1 heartbeats again (comes back, or a replacement reuses its id), the
        // same ownership row resolves again -- this isn't a permanent black hole.
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        assert!(s.lookup_by_token("deadbeef").unwrap().is_some());
    }

    #[test]
    fn lookup_by_token_bulk_matches_the_single_token_form_row_by_row_775() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.heartbeat("edge-2", "10.0.0.2:4437", None, now).unwrap();
        s.record_ownership("deadbeef", Some("app.example.com"), "edge-1", now).unwrap();
        s.record_ownership("cafef00d", Some("other.example.com"), "edge-2", now).unwrap();
        // A dead edge's stale ownership row -- must be absent from the bulk result too,
        // same liveness gate as the single-token form (#285).
        s.heartbeat("edge-3", "10.0.0.3:4437", None, now - OWNERSHIP_LIVENESS_SECS - 1).unwrap();
        s.record_ownership("stale-owner", None, "edge-3", now).unwrap();

        let tokens = vec![
            "deadbeef".to_string(),
            "cafef00d".to_string(),
            "unknown-token".to_string(),
            "stale-owner".to_string(),
        ];
        let bulk = s.lookup_by_token_bulk(&tokens).unwrap();

        assert_eq!(bulk.len(), 2, "only the two live, recorded tokens resolve");
        assert_eq!(bulk.get("deadbeef"), Some(&("edge-1".to_string(), "10.0.0.1:4437".to_string())));
        assert_eq!(bulk.get("cafef00d"), Some(&("edge-2".to_string(), "10.0.0.2:4437".to_string())));
        assert!(bulk.get("unknown-token").is_none());
        assert!(bulk.get("stale-owner").is_none(), "same liveness gate as the single-token form");

        // Every entry matches what the single-token form would independently return.
        for t in &tokens {
            assert_eq!(bulk.get(t).cloned(), s.lookup_by_token(t).unwrap());
        }
    }

    #[test]
    fn lookup_by_token_bulk_of_empty_slice_is_an_empty_map_775() {
        let s = store();
        assert!(s.lookup_by_token_bulk(&[]).unwrap().is_empty());
    }

    #[test]
    fn token_owns_hostname_matches_only_the_exact_recorded_pair() {
        let s = store();
        let now = now_secs();
        s.record_ownership("deadbeef", Some("app.example.com"), "edge-1", now).unwrap();
        s.record_ownership("cafef00d", Some("other.example.com"), "edge-1", now).unwrap();

        assert!(s.token_owns_hostname("deadbeef", "app.example.com").unwrap());
        assert!(!s.token_owns_hostname("deadbeef", "other.example.com").unwrap(), "wrong hostname for this token");
        assert!(!s.token_owns_hostname("cafef00d", "app.example.com").unwrap(), "wrong token for this hostname");
        assert!(!s.token_owns_hostname("unknown", "app.example.com").unwrap(), "unknown token");
    }

    #[test]
    fn record_ownership_is_idempotent_reassignment() {
        // A tunnel re-authorized (or moved to a different edge) just overwrites
        // its row rather than erroring or duplicating.
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.heartbeat("edge-2", "10.0.0.2:4437", None, now).unwrap();
        s.record_ownership("tok", Some("app.example.com"), "edge-1", now).unwrap();
        s.record_ownership("tok", Some("app.example.com"), "edge-2", now + 1).unwrap();
        let (edge_id, peer_addr) = s.lookup_by_token("tok").unwrap().unwrap();
        assert_eq!(edge_id, "edge-2");
        assert_eq!(peer_addr, "10.0.0.2:4437");
    }

    #[test]
    fn record_ownership_clears_a_stale_other_tokens_claim_on_the_same_hostname_334() {
        // #334: the real bug -- a hostname's OLD token's row was never cleared when a
        // NEW token claimed the same hostname (e.g. the old tunnel was deleted and
        // replaced), so BOTH rows coexisted in the durable registry (unique per
        // token, not per hostname) and rehydration replayed both with no ordering
        // guarantee, letting the edge pick up the stale token after a restart.
        // Proves the real property: after the new token records the hostname, the
        // OLD token's row for it is gone -- owned_by/rehydration can never replay
        // both again, not just "the new one also got recorded".
        let s = store();
        let now = now_secs();
        s.record_ownership("old-tok", Some("app.example.com"), "edge-1", now).unwrap();
        assert!(s.token_owns_hostname("old-tok", "app.example.com").unwrap());

        // The hostname moves to a new tunnel/token (old tunnel deleted+replaced).
        s.record_ownership("new-tok", Some("app.example.com"), "edge-1", now + 1).unwrap();

        assert!(s.token_owns_hostname("new-tok", "app.example.com").unwrap(), "the new owner is recorded");
        assert!(
            !s.token_owns_hostname("old-tok", "app.example.com").unwrap(),
            "the stale old owner's claim on this hostname must be gone, not just superseded"
        );
        // The old token itself wasn't touched otherwise -- only its claim on THIS
        // hostname was cleared (matches remove_ownership's own narrower "the whole
        // token is gone" semantics being a distinct, separate operation).
        assert!(s.lookup_by_token("old-tok").unwrap().is_none(), "old-tok's row (hostname=None now) was replaced, not left dangling");

        let owned: Vec<_> = s.owned_by("edge-1").unwrap();
        let app_claims: Vec<_> = owned.iter().filter(|(_, h)| h.as_deref() == Some("app.example.com")).collect();
        assert_eq!(app_claims.len(), 1, "exactly one token claims this hostname, never two");
        assert_eq!(app_claims[0].0, "new-tok");
    }

    #[test]
    fn reconcile_hostname_owner_removes_a_stale_claim_without_touching_the_kept_tokens_own_row_334() {
        // #334: the boot-time self-heal path -- for a hostname whose CURRENT owner
        // (per subject_tunnels) already has a correct row, reconciliation must still
        // remove any OTHER stale token's leftover claim on that same hostname, and
        // must NOT touch/reassign the kept token's own row (record_ownership itself
        // is deliberately not reused here for exactly that reason).
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.heartbeat("edge-2", "10.0.0.2:4437", None, now).unwrap();
        // Simulate the pre-fix legacy state directly via raw SQL (not
        // record_ownership, which now cleans this up itself) -- two tokens both
        // claiming the same hostname, exactly what could accumulate over time
        // before this fix existed.
        {
            let conn = s.conn.lock_safe();
            conn.execute(
                "INSERT INTO mesh_ownership (token, hostname, edge_id, updated_at) VALUES ('stale-tok', 'app.example.com', 'edge-1', ?1)",
                params![now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO mesh_ownership (token, hostname, edge_id, updated_at) VALUES ('current-tok', 'app.example.com', 'edge-2', ?1)",
                params![now + 1],
            )
            .unwrap();
        }
        assert!(s.token_owns_hostname("stale-tok", "app.example.com").unwrap(), "sanity: both rows coexist before reconciling");

        s.reconcile_hostname_owner("app.example.com", "current-tok").unwrap();

        assert!(!s.token_owns_hostname("stale-tok", "app.example.com").unwrap(), "stale claim removed");
        let (edge_id, _) = s.lookup_by_token("current-tok").unwrap().unwrap();
        assert_eq!(edge_id, "edge-2", "the kept token's own row (edge_id) is untouched by reconciliation");
    }

    #[test]
    fn owned_by_lists_exactly_that_edges_pairs_for_rehydration() {
        let s = store();
        let now = now_secs();
        s.record_ownership("tok-a", Some("a.example.com"), "edge-1", now).unwrap();
        s.record_ownership("tok-b", None, "edge-1", now).unwrap();
        s.record_ownership("tok-c", Some("c.example.com"), "edge-2", now).unwrap();

        let mut owned = s.owned_by("edge-1").unwrap();
        owned.sort();
        assert_eq!(
            owned,
            vec![
                ("tok-a".to_string(), Some("a.example.com".to_string())),
                ("tok-b".to_string(), None),
            ]
        );
        assert_eq!(s.owned_by("edge-2").unwrap(), vec![("tok-c".to_string(), Some("c.example.com".to_string()))]);
        assert!(s.owned_by("edge-3-never-seen").unwrap().is_empty());
    }

    #[test]
    fn remove_ownership_drops_the_row_and_is_a_no_op_on_an_unknown_token() {
        let s = store();
        let now = now_secs();
        s.heartbeat("edge-1", "10.0.0.1:4437", None, now).unwrap();
        s.record_ownership("tok", Some("app.example.com"), "edge-1", now).unwrap();
        assert!(s.lookup_by_token("tok").unwrap().is_some());
        s.remove_ownership("tok").unwrap();
        assert!(s.lookup_by_token("tok").unwrap().is_none(), "removed");
        s.remove_ownership("never-existed").unwrap(); // no-op, not an error
    }

    #[test]
    fn edge_mesh_handle_records_under_its_configured_local_edge_id_and_forgets_on_revoke() {
        let s = store();
        s.heartbeat("primary", "10.0.0.1:4437", None, now_secs()).unwrap();
        let handle = EdgeMeshHandle::new(s.clone(), Arc::from("primary"));

        handle.record("tok-a", Some("a.example.com"));
        let (edge_id, _) = s.lookup_by_token("tok-a").unwrap().expect("recorded under the local edge id");
        assert_eq!(edge_id, "primary");
        assert_eq!(
            s.lookup_by_host("a.example.com").unwrap().map(|(id, _)| id),
            Some("primary".to_string()),
            "hostname lookup resolves too"
        );

        // A token authorized with no hostname (Mesh-Plane only) records fine with hostname = None.
        handle.record("tok-b", None);
        assert!(s.lookup_by_token("tok-b").unwrap().is_some());

        handle.forget("tok-a");
        assert!(s.lookup_by_token("tok-a").unwrap().is_none(), "forgotten on revoke");
        assert!(s.lookup_by_token("tok-b").unwrap().is_some(), "unrelated token untouched");
    }

    fn test_router(admin_token: Option<[u8; 32]>) -> (Router, Arc<SqliteEdgeMesh>) {
        let store = store();
        (build_router(store.clone(), admin_token, None, HeartbeatPolicy::from_env(), now_secs), store)
    }

    use ct_common::hex::encode as hex32;

    #[tokio::test]
    async fn heartbeat_endpoint_requires_the_admin_token_when_configured() {
        let (app, _store) = test_router(Some([7u8; 32]));
        let resp = app
            .oneshot(
                Request::post("/internal/edges/heartbeat")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"id":"edge-1","peer_addr":"10.0.0.1:4437"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no token presented -> refused");
    }

    #[tokio::test]
    async fn heartbeat_endpoint_records_a_live_edge() {
        let (app, store) = test_router(Some([7u8; 32]));
        let resp = app
            .oneshot(
                Request::post("/internal/edges/heartbeat")
                    .header("content-type", "application/json")
                    .header("x-ct-admin-token", hex32(&[7u8; 32]))
                    .body(Body::from(r#"{"id":"edge-1","peer_addr":"10.0.0.1:4437"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(store.live_edges(now_secs() - 5).unwrap(), vec!["edge-1".to_string()]);
    }

    #[tokio::test]
    async fn heartbeat_endpoint_blocks_a_spoofed_peer_addr_redirect_once_a_key_is_bound() {
        let (app, store) = test_router(Some([7u8; 32]));
        let legit = signing_key(9);
        let (pk_hex, sig_hex) = sign_heartbeat(&legit, "edge-1", "10.0.0.1:4437");

        let bind = app
            .clone()
            .oneshot(
                Request::post("/internal/edges/heartbeat")
                    .header("content-type", "application/json")
                    .header("x-ct-admin-token", hex32(&[7u8; 32]))
                    .body(Body::from(format!(
                        r#"{{"id":"edge-1","peer_addr":"10.0.0.1:4437","pubkey":"{pk_hex}","signature":"{sig_hex}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bind.status(), StatusCode::OK, "first proof binds edge-1's key");

        // A rogue caller holds the shared admin token but not edge-1's private key, and tries
        // to redirect edge-1's mesh-relay traffic to an attacker-controlled address (#287).
        let rogue = app
            .oneshot(
                Request::post("/internal/edges/heartbeat")
                    .header("content-type", "application/json")
                    .header("x-ct-admin-token", hex32(&[7u8; 32]))
                    .body(Body::from(r#"{"id":"edge-1","peer_addr":"6.6.6.6:4437"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rogue.status(), StatusCode::FORBIDDEN, "unkeyed heartbeat rejected once edge-1's key is bound");
        assert_eq!(
            store.live_edges(now_secs() - 5).unwrap(),
            vec!["edge-1".to_string()],
            "sanity: edge-1's row is still present; the rejected heartbeat never reached the UPDATE"
        );
    }

    #[tokio::test]
    async fn lookup_endpoint_returns_404_for_an_unknown_token_and_200_for_a_known_one() {
        let (app, store) = test_router(None);
        store.record_ownership("deadbeef", None, "edge-1", now_secs()).unwrap();
        store.heartbeat("edge-1", "10.0.0.1:4437", None, now_secs()).unwrap();

        let resp = app
            .clone()
            .oneshot(Request::get("/internal/edges/lookup?token=deadbeef").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let owner: OwnerResp = serde_json::from_slice(&body).unwrap();
        assert_eq!(owner.edge_id, "edge-1");
        assert_eq!(owner.peer_addr, "10.0.0.1:4437");

        let miss = app
            .oneshot(Request::get("/internal/edges/lookup?token=unknown").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    }

    fn rotate_body_at(old: &SigningKey, new: &SigningKey, id: &str, ts: i64) -> String {
        let (opk, npk) = (pk_of(old), pk_of(new));
        let msg = ct_common::edge_heartbeat::signing_bytes_rotate(id, &opk, &npk, ts);
        format!(
            r#"{{"new_pubkey":"{}","ts":{ts},"sig_old":"{}","sig_new":"{}"}}"#,
            hex_encode(&npk),
            hex_encode(&old.sign(&msg).to_bytes()),
            hex_encode(&new.sign(&msg).to_bytes()),
        )
    }

    async fn post_rebind(app: &Router, tok: Option<[u8; 32]>, id: &str, body: String) -> StatusCode {
        let mut r = Request::post(format!("/internal/edges/{id}/rebind")).header("content-type", "application/json");
        if let Some(t) = tok {
            r = r.header("x-ct-admin-token", hex32(&t));
        }
        app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap().status()
    }

    #[tokio::test]
    async fn rebind_endpoint_requires_the_admin_token_and_the_current_keys_signature_948() {
        let tok = [9u8; 32];
        let (app, st) = test_router(Some(tok));
        let (old, new, attacker) = (signing_key(3), signing_key(4), signing_key(5));
        let now = now_secs();
        hb2(&st, &old, "10.0.0.1:1", now, 1, now, &HeartbeatPolicy::default()).unwrap();
        let good = rotate_body_at(&old, &new, "edge-1", now);

        assert_eq!(post_rebind(&app, None, "edge-1", good.clone()).await, StatusCode::UNAUTHORIZED, "no admin token");
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", String::new()).await, StatusCode::FORBIDDEN, "token alone");
        assert_eq!(post_rebind(&app, Some(tok), "no-such", good.clone()).await, StatusCode::NOT_FOUND, "unknown id");
        // The attacker holds the shared token and its own key, but not the bound key.
        let forged = rotate_body_at(&attacker, &new, "edge-1", now);
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", forged).await, StatusCode::FORBIDDEN, "wrong old key");
        // ... or signs the new-key half with a key it does not hold.
        let half = {
            let m = ct_common::edge_heartbeat::signing_bytes_rotate("edge-1", &pk_of(&old), &pk_of(&new), now);
            format!(r#"{{"new_pubkey":"{}","ts":{now},"sig_old":"{}","sig_new":"{}"}}"#,
                hex_encode(&pk_of(&new)), hex_encode(&old.sign(&m).to_bytes()), hex_encode(&attacker.sign(&m).to_bytes()))
        };
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", half).await, StatusCode::FORBIDDEN, "new key not proven");
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", rotate_body_at(&old, &new, "edge-1", now - 3600)).await, StatusCode::FORBIDDEN, "stale");
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", "{not json".to_string()).await, StatusCode::BAD_REQUEST);
        let pol = HeartbeatPolicy::default();
        assert_eq!(hb2(&st, &new, "6.6.6.6:1", now + 1, 2, now + 1, &pol), Err(HeartbeatReject::Proof), "nothing above moved the binding");

        // The legitimate rotation: signed by the bound key AND the new key.
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", good.clone()).await, StatusCode::OK);
        assert_eq!(hb2(&st, &old, "10.0.0.1:1", now + 2, 3, now + 2, &pol), Err(HeartbeatReject::Proof), "old key retired");
        assert_eq!(hb2(&st, &new, "10.0.0.9:1", now + 3, 4, now + 3, &pol), Ok(()), "new key continues the sequence");
        // A captured rotation cannot be replayed: the old key is no longer the bound one.
        assert!(post_rebind(&app, Some(tok), "edge-1", good).await.is_client_error(), "replay refused");
        // The sequence survived the rotation: no reset of replay protection, no v1 downgrade.
        assert_eq!(hb2(&st, &new, "10.0.0.9:1", now + 4, 4, now + 4, &pol), Err(HeartbeatReject::Replay));
    }

    #[tokio::test]
    async fn rotation_of_an_unbound_id_is_a_conflict_not_a_bind_948() {
        let tok = [9u8; 32];
        let (app, st) = test_router(Some(tok));
        st.heartbeat("edge-1", "10.0.0.1:1", None, now_secs()).unwrap();
        let (a, b) = (signing_key(3), signing_key(4));
        assert_eq!(post_rebind(&app, Some(tok), "edge-1", rotate_body_at(&a, &b, "edge-1", now_secs())).await, StatusCode::CONFLICT);
    }

    #[test]
    fn rotation_to_the_same_key_is_refused_948() {
        let (s, pol) = (store(), HeartbeatPolicy::default());
        let k = signing_key(3);
        hb2(&s, &k, "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        let m = ct_common::edge_heartbeat::signing_bytes_rotate("edge-1", &pk_of(&k), &pk_of(&k), T0);
        let sig = k.sign(&m).to_bytes();
        assert_eq!(s.rotate_key("edge-1", &pk_of(&k), T0, &sig, &sig, T0, 120).unwrap(), Err(RotateReject::SameKey));
    }

    #[test]
    fn host_unbind_recovers_a_lost_key_without_any_token_948() {
        let path = std::env::temp_dir().join(format!("ct-948-{}-{}.db", std::process::id(), now_secs()));
        let db = path.to_str().unwrap().to_string();
        let (lost, fresh, pol) = (signing_key(3), signing_key(4), HeartbeatPolicy::default());
        {
            let s = SqliteEdgeMesh::open(&db).unwrap();
            hb2(&s, &lost, "10.0.0.1:1", T0, 5, T0, &pol).unwrap();
            assert_eq!(hb2(&s, &fresh, "10.0.0.1:1", T0 + 1, 1, T0 + 1, &pol), Err(HeartbeatReject::Proof), "locked out");
        }
        assert!(unbind_on_host(&db, "no-such").is_err(), "unknown id reports an error");
        assert!(unbind_on_host(&db, "edge-1").unwrap().contains("CLEARED"));
        let s = SqliteEdgeMesh::open(&db).unwrap();
        assert_eq!(hb2(&s, &fresh, "10.0.0.1:1", T0 + 2, 1, T0 + 2, &pol), Ok(()), "the fresh key binds again, sequence reset");
        drop(s);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{db}{suffix}"));
        }
    }

    #[test]
    fn prune_removes_unbound_stale_rows_but_keeps_bound_ones_948() {
        let (s, pol) = (store(), HeartbeatPolicy::default());
        s.heartbeat("plain", "10.0.0.2:1", None, T0).unwrap();
        hb2(&s, &signing_key(3), "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        assert_eq!(s.prune_stale_edges(T0 + 1_000).unwrap(), 1, "only the unbound row goes");
        assert_eq!(peer_of(&s), "10.0.0.1:1", "the bound row stays");
        // After the operator unbinds it, normal pruning retires it.
        assert!(s.operator_unbind("edge-1").unwrap());
        assert_eq!(s.prune_stale_edges(T0 + 1_000).unwrap(), 1);
    }

    #[test]
    fn the_disabled_line_names_the_variable_to_set_934() {
        let l = mesh_disabled_startup_line();
        assert!(l.contains("CT_CP_EDGE_ADMIN_TOKEN") && l.contains("NOT MOUNTED") && l.contains("ERROR"), "{l}");
    }

    #[tokio::test]
    async fn with_a_token_the_public_constructor_mounts_the_routes_934() {
        let tok = [7u8; 32];
        let app = edge_mesh_router(store(), Some(tok));
        let r = Request::post("/internal/edges/heartbeat")
            .header("content-type", "application/json")
            .header("x-ct-admin-token", hex32(&tok))
            .body(Body::from(hb_json("edge-1", "10.0.0.1:1")))
            .unwrap();
        assert_eq!(app.oneshot(r).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rehydrate_endpoint_returns_exactly_that_edges_pairs() {
        let (app, store) = test_router(None);
        store.record_ownership("tok-a", Some("a.example.com"), "edge-1", now_secs()).unwrap();
        store.record_ownership("tok-b", Some("b.example.com"), "edge-2", now_secs()).unwrap();

        let resp = app
            .oneshot(Request::get("/internal/edges/rehydrate/edge-1").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let pairs: Vec<OwnedPair> = serde_json::from_slice(&body).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].token, "tok-a");
        assert_eq!(pairs[0].hostname.as_deref(), Some("a.example.com"));
        // #779: without a tunnel store the response is byte-for-byte the pre-#779 shape.
        let raw: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(raw[0].get("policy").is_none(), "no `policy` key at all when absent: {raw}");
    }

    #[tokio::test]
    async fn rehydrate_endpoint_attaches_the_access_policy_per_pair_779() {
        // #779: a pair whose tunnel has an access window carries it as `policy` (the
        // exact JSON the portal stored); pairs without one carry no key at all, so an
        // older edge's parser is untouched.
        use ct_common::access_window::AccessPolicy;
        let store = store();
        let tunnels = Arc::new(crate::storage::SqliteTunnelStore::open_in_memory().unwrap());
        let app = edge_mesh_router_with_policies(store.clone(), Some([7u8; 32]), Some(tunnels.clone()));
        let limited = tunnels.create("alice", "limited", Some("a.example.com")).unwrap().created().unwrap();
        let open = tunnels.create("alice", "open", Some("b.example.com")).unwrap().created().unwrap();
        let policy = AccessPolicy { expires_at: Some(1_789_084_800), schedule: None };
        assert!(tunnels.set_access_policy("alice", &limited.id, &policy, 1_000).unwrap());
        store.record_ownership(&limited.routing_token, Some("a.example.com"), "edge-1", now_secs()).unwrap();
        store.record_ownership(&open.routing_token, Some("b.example.com"), "edge-1", now_secs()).unwrap();

        let resp = app
            .oneshot(
                Request::get("/internal/edges/rehydrate/edge-1")
                    .header("x-ct-admin-token", hex32(&[7u8; 32]))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let raw: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(raw.len(), 2);
        let by_token = |t: &str| raw.iter().find(|p| p["token"] == t).expect("pair present").clone();
        assert_eq!(by_token(&limited.routing_token)["policy"], serde_json::json!({"expires_at": 1_789_084_800}));
        assert!(by_token(&open.routing_token).get("policy").is_none(), "unrestricted -> no key, not null");
        let pairs: Vec<OwnedPair> = serde_json::from_slice(&body).unwrap();
        assert_eq!(pairs.iter().find(|p| p.token == limited.routing_token).unwrap().policy, Some(policy));
    }

    #[tokio::test]
    async fn rehydrate_endpoint_replays_the_key_host_of_a_web_application_host_as_a_second_pair_of_the_token() {
        // ADR-0030: the registry holds one hostname per token (the application host's), so
        // without this a restarted edge would serve the application and refuse its key origin.
        use ct_common::access_window::AccessPolicy;
        let store = store();
        let tunnels = Arc::new(crate::storage::SqliteTunnelStore::open_in_memory().unwrap());
        let app = edge_mesh_router_with_policies(store.clone(), Some([7u8; 32]), Some(tunnels.clone()));
        let wrap = tunnels.create_wrap_host("alice", "app", "app.example.com", None).unwrap().created().unwrap();
        let plain = tunnels.create("alice", "plain", Some("plain.example.com")).unwrap().created().unwrap();
        let policy = AccessPolicy { expires_at: Some(1_789_084_800), schedule: None };
        assert!(tunnels.set_access_policy("alice", &wrap.id, &policy, 1_000).unwrap());
        store.record_ownership(&wrap.routing_token, Some("app.example.com"), "edge-1", now_secs()).unwrap();
        store.record_ownership(&plain.routing_token, Some("plain.example.com"), "edge-1", now_secs()).unwrap();

        let resp = app
            .oneshot(Request::get("/internal/edges/rehydrate/edge-1").header("x-ct-admin-token", hex32(&[7u8; 32])).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let pairs: Vec<OwnedPair> = serde_json::from_slice(&body).unwrap();
        let mut hosts: Vec<_> = pairs.iter().map(|p| (p.hostname.clone().unwrap(), p.token.clone())).collect();
        hosts.sort();
        assert_eq!(
            hosts,
            [
                ("app-keys.example.com".to_string(), wrap.routing_token.clone()),
                ("app.example.com".to_string(), wrap.routing_token.clone()),
                ("plain.example.com".to_string(), plain.routing_token.clone()),
            ],
            "the key origin with the same token; an ordinary tunnel has no second pair"
        );
        for p in pairs.iter().filter(|p| p.token == wrap.routing_token) {
            assert_eq!(p.policy.as_ref(), Some(&policy), "{:?}: both names carry the access window", p.hostname);
        }
        assert!(store.lookup_by_host("app-keys.example.com").unwrap().is_none(), "the registry itself stays one hostname per token");
    }

    /// #936: the mesh lookup takes the routing token in `x-ct-routing-token`; the old `?token=`
    /// query form still works (deprecated, logged once per caller -- see `legacy_token_layer`),
    /// and `?host=` is unaffected (a hostname is not a credential).
    #[tokio::test]
    async fn lookup_accepts_the_token_in_a_header_and_still_the_legacy_query_form_936() {
        let (app, store) = test_router(None);
        store.record_ownership("deadbeef", Some("h.example"), "edge-1", now_secs()).unwrap();
        store.heartbeat("edge-1", "10.0.0.1:4437", None, now_secs()).unwrap();
        let get = |uri: &'static str, hdr: Option<&'static str>| {
            let mut req = Request::get(uri);
            if let Some(h) = hdr {
                req = req.header("x-ct-routing-token", h);
            }
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        assert_eq!(get("/internal/edges/lookup", Some("deadbeef")).await.unwrap().status(), StatusCode::OK, "header form");
        assert_eq!(get("/internal/edges/lookup", Some("unknown")).await.unwrap().status(), StatusCode::NOT_FOUND);
        assert_eq!(get("/internal/edges/lookup?token=deadbeef", None).await.unwrap().status(), StatusCode::OK, "legacy query form");
        assert_eq!(get("/internal/edges/lookup?host=h.example", None).await.unwrap().status(), StatusCode::OK, "host form");
        assert_eq!(get("/internal/edges/lookup", None).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    // #983: freshness (signed ts) + replay protection (signed, strictly increasing seq).

    const T0: i64 = 1_800_000_000;

    fn pk_of(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    fn sig_v2(sk: &SigningKey, id: &str, addr: &str, ts: i64, seq: u64) -> [u8; 64] {
        sk.sign(&edge_heartbeat_signing_bytes_v2(id, addr, ts, seq)).to_bytes()
    }

    fn hb2(s: &SqliteEdgeMesh, sk: &SigningKey, addr: &str, ts: i64, seq: u64, now: i64, pol: &HeartbeatPolicy) -> Result<(), HeartbeatReject> {
        let (pk, sig) = (pk_of(sk), sig_v2(sk, "edge-1", addr, ts, seq));
        s.heartbeat_checked("edge-1", addr, HeartbeatProof::V2 { pubkey: &pk, sig: &sig, ts, seq }, now, pol).unwrap()
    }

    fn hb1(s: &SqliteEdgeMesh, sk: &SigningKey, addr: &str, now: i64, pol: &HeartbeatPolicy) -> Result<(), HeartbeatReject> {
        let pk = pk_of(sk);
        let sig = sk.sign(&edge_heartbeat_signing_bytes("edge-1", addr)).to_bytes();
        s.heartbeat_checked("edge-1", addr, HeartbeatProof::V1(&pk, &sig), now, pol).unwrap()
    }

    fn peer_of(s: &SqliteEdgeMesh) -> String {
        s.conn.lock_safe().query_row("SELECT peer_addr FROM mesh_edges WHERE id='edge-1'", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn v2_binds_and_accepts_increasing_sequence_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0, 1, T0, &pol), Ok(()), "first v2 binds");
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0 + 30, 2, T0 + 30, &pol), Ok(()));
        assert_eq!(hb2(&s, &sk, "10.0.0.2:1", T0 + 60, 9, T0 + 60, &pol), Ok(()), "gaps in seq are fine");
        assert_eq!(peer_of(&s), "10.0.0.2:1");
    }

    #[test]
    fn captured_v2_heartbeat_replayed_after_the_window_is_rejected_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        let (pk, sig) = (pk_of(&sk), sig_v2(&sk, "edge-1", "10.0.0.1:1", T0, 5));
        let p = HeartbeatProof::V2 { pubkey: &pk, sig: &sig, ts: T0, seq: 5 };
        assert_eq!(s.heartbeat_checked("edge-1", "10.0.0.1:1", p, T0, &pol).unwrap(), Ok(()));
        // Same bytes, an hour later: stale (and also a replayed seq).
        assert_eq!(s.heartbeat_checked("edge-1", "10.0.0.1:1", p, T0 + 3600, &pol).unwrap(), Err(HeartbeatReject::Stale));
        // Same bytes, inside the window: refused by the sequence check.
        assert_eq!(s.heartbeat_checked("edge-1", "10.0.0.1:1", p, T0 + 5, &pol).unwrap(), Err(HeartbeatReject::Replay));
    }

    #[test]
    fn captured_v2_heartbeat_cannot_refresh_an_edge_that_never_sent_it_again_983() {
        // The attack from the issue: edge dies, an attacker replays its last body later to keep
        // last_seen fresh. The replay is stale; last_seen must stay where the real edge left it.
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        hb2(&s, &sk, "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0, 1, T0 + 500, &pol), Err(HeartbeatReject::Stale));
        let seen: i64 = s.conn.lock_safe().query_row("SELECT last_seen FROM mesh_edges WHERE id='edge-1'", [], |r| r.get(0)).unwrap();
        assert_eq!(seen, T0);
    }

    #[test]
    fn out_of_order_or_repeated_sequence_is_rejected_and_changes_nothing_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        hb2(&s, &sk, "10.0.0.2:1", T0, 10, T0, &pol).unwrap();
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0, 9, T0, &pol), Err(HeartbeatReject::Replay), "older seq, fresh ts");
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0, 10, T0, &pol), Err(HeartbeatReject::Replay), "equal seq");
        assert_eq!(peer_of(&s), "10.0.0.2:1", "a reordered older heartbeat must not roll the address back");
    }

    #[test]
    fn freshness_window_boundaries_are_inclusive_and_symmetric_983() {
        let sk = signing_key(3);
        for skew in [120i64, 1, 3600] {
            let pol = HeartbeatPolicy { skew_secs: skew, refuse_v1: false };
            let s = store();
            let mut seq = 0u64;
            let mut go = |ts: i64| {
                seq += 1;
                hb2(&s, &sk, "10.0.0.1:1", ts, seq, T0, &pol)
            };
            assert_eq!(go(T0 + skew), Ok(()), "exactly +window");
            assert_eq!(go(T0 - skew), Ok(()), "exactly -window");
            assert_eq!(go(T0 + skew + 1), Err(HeartbeatReject::Stale), "+window+1");
            assert_eq!(go(T0 - skew - 1), Err(HeartbeatReject::Stale), "-window-1");
        }
        // Hostile extremes must be a clean refusal, not an overflow panic.
        let (s, pol) = (store(), HeartbeatPolicy::default());
        assert_eq!(hb2(&s, &sk, "a", i64::MIN, 1, T0, &pol), Err(HeartbeatReject::Stale));
        assert_eq!(hb2(&s, &sk, "a", i64::MAX, 1, T0, &pol), Err(HeartbeatReject::Stale));
    }

    #[test]
    fn v2_signature_binds_ts_seq_peer_addr_and_is_not_a_v1_signature_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        let pk = pk_of(&sk);
        let sig = sig_v2(&sk, "edge-1", "10.0.0.1:1", T0, 1);
        let tampered = |addr: &str, ts: i64, seq: u64| {
            s.heartbeat_checked("edge-1", addr, HeartbeatProof::V2 { pubkey: &pk, sig: &sig, ts, seq }, T0, &pol).unwrap()
        };
        assert_eq!(tampered("10.0.0.1:1", T0 + 1, 1), Err(HeartbeatReject::Proof), "fresh ts on an old signature");
        assert_eq!(tampered("10.0.0.1:1", T0, 2), Err(HeartbeatReject::Proof), "bumped seq on an old signature");
        assert_eq!(tampered("6.6.6.6:1", T0, 1), Err(HeartbeatReject::Proof), "other peer_addr");
        // A v1 signature over (id, peer_addr) presented as v2 must not verify.
        let v1sig = sk.sign(&edge_heartbeat_signing_bytes("edge-1", "10.0.0.1:1")).to_bytes();
        let r = s.heartbeat_checked("edge-1", "10.0.0.1:1", HeartbeatProof::V2 { pubkey: &pk, sig: &v1sig, ts: T0, seq: 1 }, T0, &pol).unwrap();
        assert_eq!(r, Err(HeartbeatReject::Proof));
    }

    #[test]
    fn other_key_is_rejected_for_a_v2_bound_id_983() {
        let (s, pol) = (store(), HeartbeatPolicy::default());
        hb2(&s, &signing_key(3), "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        assert_eq!(hb2(&s, &signing_key(4), "6.6.6.6:1", T0, 2, T0, &pol), Err(HeartbeatReject::Proof));
        assert_eq!(peer_of(&s), "10.0.0.1:1");
    }

    #[test]
    fn v1_is_accepted_by_default_and_refused_with_the_switch_983() {
        let sk = signing_key(3);
        let s = store();
        assert_eq!(hb1(&s, &sk, "10.0.0.1:1", T0, &HeartbeatPolicy::default()), Ok(()), "default: transition, v1 accepted");
        let strict = HeartbeatPolicy { skew_secs: 120, refuse_v1: true };
        assert_eq!(hb1(&s, &sk, "10.0.0.1:1", T0 + 30, &strict), Err(HeartbeatReject::V1Refused));
        // The switch covers signed v1 only: unsigned heartbeats of an unbound id (what every
        // deployed edge and the CP's own boot self-heartbeat send) stay accepted.
        let s2 = store();
        assert_eq!(s2.heartbeat_checked("edge-9", "x", HeartbeatProof::None, T0, &strict).unwrap(), Ok(()));
        // v2 is unaffected by the switch.
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0, 1, T0, &strict), Ok(()));
    }

    #[test]
    fn v1_can_never_roll_back_state_set_by_a_newer_v2_even_without_the_switch_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        hb1(&s, &sk, "10.0.0.1:1", T0, &pol).unwrap(); // legacy-bound
        hb2(&s, &sk, "10.0.0.2:1", T0 + 30, 1, T0 + 30, &pol).unwrap(); // edge upgraded, relocated
        assert_eq!(hb1(&s, &sk, "10.0.0.1:1", T0 + 31, &pol), Err(HeartbeatReject::V1AfterV2), "captured old v1 body");
        assert_eq!(peer_of(&s), "10.0.0.2:1");
        // Unsigned is already refused for a bound id (#287); still true.
        assert!(!s.heartbeat("edge-1", "6.6.6.6:1", None, T0 + 32).unwrap());
    }

    #[test]
    fn a_v1_bound_id_upgrades_to_v2_with_the_same_key_983() {
        let (s, sk, pol) = (store(), signing_key(3), HeartbeatPolicy::default());
        hb1(&s, &sk, "10.0.0.1:1", T0, &pol).unwrap();
        assert_eq!(hb2(&s, &sk, "10.0.0.1:1", T0 + 30, 1, T0 + 30, &pol), Ok(()), "same key, first v2 for this id");
        // A different key never gets in via v2 either.
        assert_eq!(hb2(&s, &signing_key(4), "10.0.0.1:1", T0 + 31, 2, T0 + 31, &pol), Err(HeartbeatReject::Proof));
    }

    #[test]
    fn operator_unbind_also_clears_the_sequence_so_a_new_edge_identity_can_start_over_983() {
        let (s, pol) = (store(), HeartbeatPolicy::default());
        hb2(&s, &signing_key(3), "10.0.0.1:1", T0, 1_000_000, T0, &pol).unwrap();
        assert!(s.operator_unbind("edge-1").unwrap());
        assert_eq!(hb2(&s, &signing_key(4), "10.0.0.1:1", T0 + 1, 1, T0 + 1, &pol), Ok(()), "low seq, new key, after rebind");
    }

    #[test]
    fn hb_seq_column_is_added_to_a_pre_983_database_983() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE mesh_edges (id TEXT PRIMARY KEY, peer_addr TEXT NOT NULL, last_seen INTEGER NOT NULL, pubkey TEXT);
                            INSERT INTO mesh_edges VALUES ('edge-1','10.0.0.1:1',5,NULL);").unwrap();
        let s = SqliteEdgeMesh::from_connection(conn).unwrap();
        assert_eq!(hb2(&s, &signing_key(3), "10.0.0.1:1", T0, 1, T0, &HeartbeatPolicy::default()), Ok(()));
    }

    fn const_now() -> i64 {
        T0
    }

    fn router_983(refuse_v1: bool) -> (Router, Arc<SqliteEdgeMesh>) {
        let st = store();
        let app = build_router(st.clone(), None, None, HeartbeatPolicy { skew_secs: 120, refuse_v1 }, const_now);
        (app, st)
    }

    async fn post_hb(app: &Router, json: String) -> StatusCode {
        app.clone()
            .oneshot(Request::post("/internal/edges/heartbeat").header("content-type", "application/json").body(Body::from(json)).unwrap())
            .await
            .unwrap()
            .status()
    }

    fn v2_json(sk: &SigningKey, addr: &str, ts: i64, seq: u64) -> String {
        format!(
            r#"{{"id":"edge-1","peer_addr":"{addr}","proof_v2":{{"pubkey":"{}","ts":{ts},"seq":{seq},"signature":"{}"}}}}"#,
            hex_encode(&pk_of(sk)),
            hex_encode(&sig_v2(sk, "edge-1", addr, ts, seq)),
        )
    }

    #[tokio::test]
    async fn heartbeat_endpoint_v2_accepts_fresh_and_refuses_replay_stale_and_malformed_983() {
        let (app, _st) = router_983(false);
        let sk = signing_key(3);
        assert_eq!(post_hb(&app, v2_json(&sk, "10.0.0.1:1", T0, 1)).await, StatusCode::OK);
        assert_eq!(post_hb(&app, v2_json(&sk, "10.0.0.1:1", T0, 1)).await, StatusCode::FORBIDDEN, "exact replay");
        assert_eq!(post_hb(&app, v2_json(&sk, "10.0.0.1:1", T0 - 3600, 2)).await, StatusCode::FORBIDDEN, "stale ts");
        assert_eq!(post_hb(&app, v2_json(&sk, "10.0.0.1:1", T0 + 1, 2)).await, StatusCode::OK);
        let bad = r#"{"id":"edge-1","peer_addr":"x","proof_v2":{"pubkey":"zz","ts":1,"seq":1,"signature":"zz"}}"#.to_string();
        assert_eq!(post_hb(&app, bad).await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn heartbeat_endpoint_keeps_legacy_bodies_working_and_the_switch_refuses_only_signed_v1_983() {
        let sk = signing_key(3);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:1");
        let v1 = format!(r#"{{"id":"edge-1","peer_addr":"10.0.0.1:1","pubkey":"{pk_hex}","signature":"{sig_hex}"}}"#);
        let unsigned = r#"{"id":"edge-2","peer_addr":"10.0.0.2:1"}"#.to_string();
        let (open, _) = router_983(false);
        assert_eq!(post_hb(&open, unsigned.clone()).await, StatusCode::OK);
        assert_eq!(post_hb(&open, v1.clone()).await, StatusCode::OK, "v1 accepted by default");
        let (strict, _) = router_983(true);
        assert_eq!(post_hb(&strict, unsigned).await, StatusCode::OK, "unsigned unbound id unaffected by the switch");
        assert_eq!(post_hb(&strict, v1).await, StatusCode::FORBIDDEN, "signed v1 refused with the switch");
    }

    #[tokio::test]
    async fn dual_body_is_verified_as_v2_by_a_current_cp_and_v1_fields_are_ignored_983() {
        // What an edge in `dual` mode sends: v1 pair + proof_v2. A current CP must apply the
        // freshness rules (replay refused) even though a valid v1 pair is present.
        let (app, _st) = router_983(false);
        let sk = signing_key(3);
        let (pk_hex, sig_hex) = sign_heartbeat(&sk, "edge-1", "10.0.0.1:1");
        let dual = format!(
            r#"{{"id":"edge-1","peer_addr":"10.0.0.1:1","pubkey":"{pk_hex}","signature":"{sig_hex}","proof_v2":{{"pubkey":"{pk_hex}","ts":{T0},"seq":1,"signature":"{}"}}}}"#,
            hex_encode(&sig_v2(&sk, "edge-1", "10.0.0.1:1", T0, 1)),
        );
        assert_eq!(post_hb(&app, dual.clone()).await, StatusCode::OK);
        assert_eq!(post_hb(&app, dual).await, StatusCode::FORBIDDEN, "replay of the dual body is refused");
    }

    // ---- #934 / #948 -------------------------------------------------------------------

    fn hb_json(id: &str, addr: &str) -> String {
        format!(r#"{{"id":"{id}","peer_addr":"{addr}"}}"#)
    }

    #[tokio::test]
    async fn no_admin_token_configured_mounts_no_mesh_routes_934() {
        // #934: with no admin token the routes must be ABSENT (404 as if never mounted), not
        // open. Seed real data first so an open router would answer 200 on every one of them
        // (a bare 404 from "unknown id" must not be able to pass for the fix).
        let st = store();
        st.heartbeat("edge-1", "10.0.0.1:4437", None, now_secs()).unwrap();
        st.record_ownership("tok-a", Some("a.example.com"), "edge-1", now_secs()).unwrap();
        let app = edge_mesh_router(st.clone(), None);
        let calls = [
            ("POST", "/internal/edges/heartbeat", hb_json("edge-9", "6.6.6.6:1")),
            ("GET", "/internal/edges/lookup?host=a.example.com", String::new()),
            ("GET", "/internal/edges/rehydrate/edge-1", String::new()),
            ("POST", "/internal/edges/edge-1/rebind", String::new()),
        ];
        for (m, uri, body) in calls {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(m)
                        .uri(uri)
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{m} {uri} must be absent without an admin token");
        }
        // The unauthenticated heartbeat must also not have written anything.
        assert!(st.lookup_by_host("a.example.com").unwrap().is_some(), "seed intact");
        assert_eq!(peer_of_id(&st, "edge-9"), None, "the open heartbeat must not have created a row");
    }

    fn peer_of_id(s: &SqliteEdgeMesh, id: &str) -> Option<String> {
        s.conn
            .lock_safe()
            .query_row("SELECT peer_addr FROM mesh_edges WHERE id=?1", params![id], |r| r.get(0))
            .optional()
            .unwrap()
    }

    #[test]
    fn prune_keeps_the_bound_identity_so_a_returning_id_must_present_the_same_key_948() {
        let (s, pol) = (store(), HeartbeatPolicy::default());
        let (good, evil) = (signing_key(3), signing_key(4));
        hb2(&s, &good, "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        // The edge is silent for far longer than the retention cutoff; retention prunes.
        let _ = s.prune_stale_edges(T0 + 10_000).unwrap();
        // Another key must NOT be able to claim the id just because the row aged out ...
        assert_eq!(
            hb2(&s, &evil, "6.6.6.6:1", T0 + 20_000, 1, T0 + 20_000, &pol),
            Err(HeartbeatReject::Proof),
            "pruning must not clear the identity binding"
        );
        // ... while the real edge simply comes back with its key (and its seq state).
        assert_eq!(hb2(&s, &good, "10.0.0.1:2", T0 + 20_001, 2, T0 + 20_001, &pol), Ok(()));
    }

    #[tokio::test]
    async fn the_shared_token_alone_cannot_clear_or_replace_a_binding_948() {
        let tok = [9u8; 32];
        let (app, st) = test_router(Some(tok));
        let (pol, victim, evil) = (HeartbeatPolicy::default(), signing_key(3), signing_key(4));
        hb2(&st, &victim, "10.0.0.1:1", T0, 1, T0, &pol).unwrap();
        let resp = app
            .oneshot(
                Request::post("/internal/edges/edge-1/rebind")
                    .header("x-ct-admin-token", hex32(&tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_client_error(), "token-only rebind must be refused, got {}", resp.status());
        assert_eq!(
            hb2(&st, &evil, "6.6.6.6:1", T0 + 1, 1, T0 + 1, &pol),
            Err(HeartbeatReject::Proof),
            "the attacker's key must still be refused after the token-only rebind attempt"
        );
        assert_eq!(peer_of(&st), "10.0.0.1:1", "peer_addr untouched");
    }

    /// `cargo test -p ct-control-plane --lib --release write_tx_costs_what_a_deferred_write_cost -- --ignored --nocapture`
    /// The immediate transaction against the deferred one it replaced, same statements, same file.
    #[test]
    #[ignore]
    fn write_tx_costs_what_a_deferred_write_cost() {
        let path = std::env::temp_dir().join(format!("ct-wtx-{}-{}.db", std::process::id(), now_secs()));
        let mut conn = open_tuned(path.to_str().unwrap()).unwrap();
        conn.execute_batch("CREATE TABLE t (k TEXT PRIMARY KEY, v INTEGER)").unwrap();
        let (mut deferred, mut immediate) = (Vec::new(), Vec::new());
        for round in 0..5 {
            for (name, out) in [("deferred", &mut deferred), ("immediate", &mut immediate)] {
                let t0 = std::time::Instant::now();
                for i in 0..2000 {
                    let tx = if name == "deferred" { conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred).unwrap() } else { write_tx(&mut conn).unwrap() };
                    tx.execute("DELETE FROM t WHERE k = ?1", params![format!("x{}", i % 7)]).unwrap();
                    tx.execute("INSERT OR REPLACE INTO t (k, v) VALUES (?1, ?2)", params![format!("k{}", i % 50), round]).unwrap();
                    tx.commit().unwrap();
                }
                out.push(t0.elapsed().as_micros() as f64 / 2000.0);
            }
        }
        let med = |v: &mut Vec<f64>| { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] };
        eprintln!("per write, median of 5 rounds: deferred {:.1} us, immediate {:.1} us", med(&mut deferred), med(&mut immediate));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
