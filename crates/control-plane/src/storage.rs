//! SQLite-backed persistence (M18.1, productionization).
//!
//! Production requires durable state: the in-memory control-plane services lose
//! everything on restart. This module provides a SQLite-backed enrollment store
//! with the same semantics as [`crate::enrollment::Enrollment`], so it can
//! replace the in-memory version behind the HTTP layer. `rusqlite` with the
//! `bundled` SQLite (no system dependency) is called synchronously behind a
//! `Mutex`; the axum handlers already lock without holding the guard across an
//! `await`, so this fits the existing pattern.
//!
//! The store is deliberately backend-shaped (open / issue / redeem / binding) so
//! a Postgres backend for the hosted deployment can follow behind the same
//! surface.
//!
//! #344/#398: every `Sqlite*` store here still uses that single `Mutex<Connection>`
//! shape *except* [`SqliteTunnelStore`] (#344), [`SqliteAgentDirectory`],
//! [`SqlitePipelineRegistry`], [`SqliteChannelStore`] and [`SqliteTopologyStore`] (#398),
//! which also pool extra read-only connections via `r2d2`/`r2d2_sqlite` (see each store's own
//! struct doc for its specific read/write-contention reasoning). This is a deliberate,
//! per-store judgment call, not a uniform migration: #344 explicitly declined
//! [`SqliteEdgeMesh`] (its hot path is write-heavy, not read-heavy) rather than migrating it
//! just to hit a round number, and #398 re-verified that call plus made the same read/write
//! call-pattern judgment for every other store here. Migrated only where a real, hit,
//! read-heavy hot path justified it: `SqliteEnrollment`, `SqliteServiceAccountStore`,
//! `SqliteBootstrap`, `SqliteRegistry`, `SqliteLedger`, `SqliteNetworkStore` (all below) and
//! `SqliteEdgeMesh` (`edge_mesh.rs`) stay on the plain `Mutex<Connection>` shape -- see #398's
//! closing comment for the honest per-store reasoning on each.

use std::sync::Mutex;

use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};

use crate::accounts::{AccountId, LedgerError};
use crate::enrollment::{AgentPublicKey, EnrollError, JoinToken};
use crate::payment::{PaymentError, PaymentId};
use crate::registry::TunnelInfo;
use ct_common::channel::ChannelId;
use ct_common::{AgentId, RoutingToken, TenantId};
use ct_common::sync::MutexExt;

/// #407: `record_issuance_complete`'s minimum interval, per hostname, before it logs
/// another `acme_issuance_log` row — closes an unbounded-replay CA-budget amplifier (a
/// customer-controlled agent could otherwise flood the shared per-domain budget bucket by
/// re-POSTing "issuance complete" for its own already-gruen hostname). Real renewals are
/// ~60 days apart, so a 24h floor costs nothing legitimate.
pub(crate) const MIN_ISSUANCE_LOG_INTERVAL_SECS: i64 = 24 * 60 * 60;

/// Additive schema migration for in-place self-host upgrades (#44). SQLite's
/// `CREATE TABLE IF NOT EXISTS` never alters an existing table, so a column
/// introduced in a later commit is silently absent from a DB file created by an
/// older binary — the next write then fails with `no column named …` and 500s.
/// This ensures `table` has `column`, adding it via `ALTER TABLE … ADD COLUMN`
/// (which SQLite allows for a NOT NULL column only with a DEFAULT) when missing.
/// Idempotent: a no-op once the column exists, so it is safe on every startup.
///
/// `table`/`column`/`decl` are compile-time constants (never user input), so the
/// `format!` interpolation carries no injection surface.
pub(crate) fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) -> rusqlite::Result<()> {
    let present = {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<_>>()?;
        cols.iter().any(|c| c == column)
    };
    if !present {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}

/// Open a file-backed SQLite connection tuned for concurrent control-plane
/// writers (#110). Every control-plane store opens the **same** database file
/// through its own `Connection`, and SQLite's default rollback journal takes a
/// whole-file exclusive lock per write: a second connection touching the file
/// gets an immediate `SQLITE_BUSY` error instead of waiting. WAL lets readers
/// run alongside a single writer, and `busy_timeout` makes a contending writer
/// wait-and-retry (up to 5s) rather than failing outright. The `open_in_memory`
/// variants skip this — WAL and file locking are moot for a `:memory:` database.
pub(crate) fn open_tuned(path: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    tune_connection(&conn)?;
    // #608: `Connection::open` creates the file with the process's default umask
    // (typically 0644, world/group-readable) -- this file holds ledger balances,
    // payment/issuance records, and service-account data, none of which should be
    // readable by another local account on the host. Restricted AFTER
    // `tune_connection` engages WAL mode (not before): SQLite creates the
    // `-wal`/`-shm` sidecar files as part of that PRAGMA, so by this point all
    // three exist to restrict. Best-effort: a failure here doesn't fail `open` --
    // it only tightens a file that is otherwise already fully functional, never
    // blocks startup on it. Same gap+fix as `crates/edge/src/audit_log.rs`'s
    // `open_tuned` (this crate's own doc above notes the WAL tuning is duplicated
    // rather than shared between the two, same reasoning applies here).
    restrict_db_file_permissions(path);
    Ok(conn)
}

/// The read-only connection pool every pooled store opens next to its writer (#344/#398).
///
/// `build_unchecked`: connections open lazily, so a transient failure can never fail
/// store construction (the writer already proved `path` is openable). Each connection
/// gets the writer's WAL/busy_timeout tuning. #444: r2d2's default checkout timeout is
/// 30s, which would park a tokio worker that long before `read()` falls back to the
/// writer; 50ms is "try briefly, then degrade".
fn reader_pool(path: &str) -> r2d2::Pool<r2d2_sqlite::SqliteConnectionManager> {
    let manager =
        r2d2_sqlite::SqliteConnectionManager::file(path).with_init(|c: &mut Connection| tune_connection(c));
    r2d2::Pool::builder()
        .max_size(8)
        .connection_timeout(std::time::Duration::from_millis(50))
        .build_unchecked(manager)
}

/// See [`open_tuned`]'s call site for why. `path`'s `-wal`/`-shm` sidecar files (WAL
/// mode) can hold the same data as the main file (recent, not-yet-checkpointed rows),
/// so all three need the same restriction, not just the main path.
#[cfg(unix)]
fn restrict_db_file_permissions(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    for candidate in [path.to_string(), format!("{path}-wal"), format!("{path}-shm")] {
        if std::path::Path::new(&candidate).exists() {
            let _ = std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn restrict_db_file_permissions(_path: &str) {}

/// The WAL + busy_timeout tuning itself (#344), factored out of [`open_tuned`]
/// so [`SqliteTunnelStore::open`]'s pooled reader connections (via
/// `r2d2_sqlite::SqliteConnectionManager::with_init`) get the *identical*
/// tuning as the hand-opened `writer` connection above, from one source of
/// truth, instead of a second copy that could drift out of sync.
pub(crate) fn tune_connection(conn: &Connection) -> rusqlite::Result<()> {
    // `PRAGMA journal_mode` returns the resulting mode as a row, so it must be
    // set via `query_row` — `execute`/`pragma_update` reject row-returning
    // statements. The returned value is the mode SQLite actually applied.
    let _mode: String = conn.query_row("PRAGMA journal_mode=WAL;", [], |row| row.get(0))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(())
}

/// ADR-0030, the pair rule: why `subject` may not claim `host` as a tunnel hostname, or `None`.
/// A host pairs with its key origin and, if it is one, with its application host
/// (`ct_common::keyhost`); nobody claims a name whose partner belongs to another account, so
/// neither half of a pair can be taken from under the other's owner. `with_key_host` is a claim
/// of the pair itself: `host` must have a key origin, and that name must be free. The caller
/// holds the writer lock, which is what makes the answer hold until its insert.
fn host_claim_refusal(conn: &Connection, subject: &str, host: &str, with_key_host: bool) -> rusqlite::Result<Option<String>> {
    use ct_common::keyhost::{app_host, key_host, key_host_checked};
    for partner in key_host(host).into_iter().chain(app_host(host)) {
        let foreign = conn
            .query_row(
                "SELECT 1 FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE AND subject != ?2",
                params![partner, subject],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if foreign {
            return Ok(Some(format!(
                "{host} is paired with {partner} (a web application host and its key origin), which belongs to another account"
            )));
        }
    }
    if with_key_host {
        let key = match key_host_checked(host) {
            Ok(k) => k,
            Err(why) => return Ok(Some(format!("{host} cannot be a web application host: {why}"))),
        };
        let exists = conn
            .query_row("SELECT 1 FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE", params![key], |_| Ok(()))
            .optional()?
            .is_some();
        if exists {
            return Ok(Some(format!("the key origin {key} of {host} is already the hostname of a tunnel")));
        }
    }
    Ok(None)
}

/// The transaction every write method of this file runs in (#1180): it takes SQLite's
/// write lock at `BEGIN` (`BEGIN IMMEDIATE`) and waits up to `busy_timeout` for it.
///
/// The stores share one database file, each through its own connection. A deferred
/// transaction that READS first (an owner check, an idempotency lookup, a balance) holds
/// a read snapshot; when another store's connection commits before the first write,
/// SQLite cannot upgrade that snapshot and answers "database is locked" at once, without
/// waiting for `busy_timeout` (e416f540 found it on first login). Most write methods here
/// read before they write, so all of them go through this helper; for the few that write
/// first it only takes the lock one statement earlier. Read-only paths take no
/// transaction and are unchanged. `tests::no_write_method_opens_a_deferred_transaction`
/// keeps a bare deferred transaction from coming back.
pub(crate) fn write_tx(conn: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
}

/// A connection for a READ-only [`SqliteTunnelStore`] method (#344; see that
/// struct's doc): either one checked out of its `readers` pool, or —
/// in-memory store / pool exhausted — its single `writer` connection locked
/// directly, same as before this migration. `Deref`s to [`Connection`] so
/// every read method's existing `conn.prepare(...)` / `conn.query_row(...)`
/// call sites work completely unchanged regardless of which variant it holds.
pub(crate) enum ReadConn<'a> {
    Pooled(r2d2::PooledConnection<r2d2_sqlite::SqliteConnectionManager>),
    Direct(std::sync::MutexGuard<'a, Connection>),
}

impl std::ops::Deref for ReadConn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            ReadConn::Pooled(c) => c,
            ReadConn::Direct(c) => c,
        }
    }
}

/// #192: the identical `open` / `open_in_memory` constructor pair that every `Sqlite*` store below
/// repeated verbatim (only each store's own `from_connection` schema differs). `open` uses the tuned
/// WAL connection ([`open_tuned`]); `open_in_memory` a `:memory:` one; both delegate to the store's
/// inherent `from_connection`. Invoked once per store (`sqlite_store_ctors!(SqliteX);`), collapsing 10
/// copy-pasted ctor pairs to one declaration each. `from_connection` (schema + any `ensure_column`
/// migrations) stays hand-written per store — that is the only part that legitimately differs.
macro_rules! sqlite_store_ctors {
    ($name:ident) => {
        impl $name {
            /// Open (creating if needed) a durable store at `path` on a tuned WAL connection.
            pub fn open(path: &str) -> rusqlite::Result<Self> {
                Self::from_connection(open_tuned(path)?)
            }
            /// Open an ephemeral in-memory store (for tests / stateless runs).
            pub fn open_in_memory() -> rusqlite::Result<Self> {
                Self::from_connection(Connection::open_in_memory()?)
            }
        }
    };
}
pub(crate) use sqlite_store_ctors;

/// Why a persisted redemption failed: an enrollment rule or the database.
#[derive(Debug)]
pub enum RedeemError {
    /// The redemption violated an enrollment rule (unknown / already-used token).
    Enroll(EnrollError),
    /// The underlying database operation failed.
    Db(rusqlite::Error),
}

impl std::fmt::Display for RedeemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RedeemError::Enroll(e) => write!(f, "{e}"),
            RedeemError::Db(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for RedeemError {}

impl From<rusqlite::Error> for RedeemError {
    fn from(e: rusqlite::Error) -> Self {
        RedeemError::Db(e)
    }
}

/// Why an idempotent batch issuance could not be served (#145 idem-conflict).
#[derive(Debug)]
pub enum IssueBatchError {
    /// A retry reused an `idempotency_key` that already names an operation with a
    /// **different** `tenant` or `count`. Rather than silently return the original
    /// (wrong) token set — which, since issuance is one global admin across tenants,
    /// could hand tenant-A's tokens back to a "tenant-B, same key" retry — we refuse.
    /// The caller surfaces this as `409 Conflict`, turning a client key-reuse bug
    /// into a loud error instead of a mis-provisioning footgun.
    Conflict,
    /// The underlying database operation failed.
    Db(rusqlite::Error),
}

impl std::fmt::Display for IssueBatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueBatchError::Conflict => {
                write!(f, "idempotency_key reused with a different tenant or count")
            }
            IssueBatchError::Db(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for IssueBatchError {}

impl From<rusqlite::Error> for IssueBatchError {
    fn from(e: rusqlite::Error) -> Self {
        IssueBatchError::Db(e)
    }
}

/// SQLite-backed enrollment store (durable equivalent of [`crate::enrollment::Enrollment`]).
pub struct SqliteEnrollment {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteEnrollment);

/// #663: a join token's default lifetime from mint to redemption -- long enough
/// that an operator can generate an install link/QR and hand it to a new
/// device/person without a tight deadline, short enough that a token leaked
/// from a partial/failed install, a backup, or a log line stops being
/// exploitable for tenant-scoped rogue-agent enrollment after a bounded
/// window instead of forever. 7 days, matching common industry practice for
/// enrollment/invite links.
const JOIN_TOKEN_TTL_SECS: u64 = 7 * 24 * 3600;

impl SqliteEnrollment {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS join_tokens (
                 token    BLOB PRIMARY KEY,
                 tenant   TEXT NOT NULL,
                 redeemed INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS agent_bindings (
                 agent  TEXT PRIMARY KEY,
                 tenant TEXT NOT NULL,
                 pubkey BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS batch_issuance (
                 idem_key TEXT PRIMARY KEY,
                 tenant   TEXT NOT NULL,
                 tokens   BLOB NOT NULL
             );",
        )?;
        // #292: additive migration (same pattern as #44's `ensure_column`) so an
        // already-deployed store gains the timestamp `prune_batch_issuance` needs.
        // Pre-migration rows default to 0 -- deliberately never pruned by age (we
        // don't know their true age), so they don't vanish in one surprise sweep
        // right after an upgrade; only rows minted from here on age out normally.
        ensure_column(&conn, "batch_issuance", "created_at", "INTEGER NOT NULL DEFAULT 0")?;
        // #663: same additive-migration shape, same grandfather semantics --
        // `expires_at = 0` on an already-deployed row means "minted before this
        // fix existed", and is treated as never-expiring (`redeem`'s own check
        // skips 0 explicitly). This does NOT reopen the vulnerability for new
        // tokens: every `INSERT` from here on (issue_join_token[s][_idempotent])
        // always writes a real, positive `expires_at`. It only avoids silently
        // invalidating tokens an operator already handed out under the old
        // no-expiry contract, which would be a surprise breakage this migration
        // has no business causing.
        ensure_column(&conn, "join_tokens", "expires_at", "INTEGER NOT NULL DEFAULT 0")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Issue a fresh single-use join token for `tenant`, persisting it. Expires
    /// [`JOIN_TOKEN_TTL_SECS`] after `now` (#663) -- an unredeemed token past
    /// that point is refused (and consumed) by [`Self::redeem`].
    pub fn issue_join_token(&self, tenant: &TenantId, now: u64) -> rusqlite::Result<JoinToken> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let expires_at = now.saturating_add(JOIN_TOKEN_TTL_SECS);
        self.conn.lock_safe().execute(
            "INSERT INTO join_tokens (token, tenant, redeemed, expires_at) VALUES (?1, ?2, 0, ?3)",
            params![&bytes[..], tenant.0, expires_at as i64],
        )?;
        Ok(JoinToken(bytes))
    }

    /// [`issue_join_token`](Self::issue_join_token) for a page that mints one on every view
    /// (the portal's Install page): after minting, only the newest `keep` unredeemed tokens of
    /// the tenant are retained, so reloading the page cannot grow the table without bound.
    /// A token that is dropped here was by contract "shown once; reopen the page for a fresh
    /// one"; redeemed rows are not touched.
    pub fn issue_join_token_keeping_newest(&self, tenant: &TenantId, now: u64, keep: u32) -> rusqlite::Result<JoinToken> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let expires_at = now.saturating_add(JOIN_TOKEN_TTL_SECS);
        let mut conn = self.conn.lock_safe();
        let tx = write_tx(&mut conn)?;
        tx.execute(
            "INSERT INTO join_tokens (token, tenant, redeemed, expires_at) VALUES (?1, ?2, 0, ?3)",
            params![&bytes[..], tenant.0, expires_at as i64],
        )?;
        tx.execute(
            "DELETE FROM join_tokens WHERE tenant = ?1 AND redeemed = 0 AND rowid NOT IN (
                 SELECT rowid FROM join_tokens WHERE tenant = ?1 AND redeemed = 0 ORDER BY rowid DESC LIMIT ?2)",
            params![tenant.0, keep],
        )?;
        tx.commit()?;
        Ok(JoinToken(bytes))
    }

    /// Issue `count` fresh single-use join tokens for `tenant` in one call (#145 bulk provisioning):
    /// each is independently random + persisted + redeemable **exactly once**, so "provision N agents"
    /// becomes one mint instead of N.
    ///
    /// #465: previously N separate auto-committed statements (`(0..count).map(|_|
    /// self.issue_join_token(tenant))`) -- N lock round-trips and N separate disk
    /// commits for one logical bulk-provisioning operation. Now one transaction,
    /// mirroring `issue_join_tokens_idempotent`'s own mint-loop body (that sibling
    /// already documents at length why the crash-partway window matters). Unlike
    /// the idempotent version this has no operation-identity record to roll back
    /// to, so a mid-loop failure now aborts the whole batch (via the transaction's
    /// own drop-without-commit) rather than leaving a partial, silently-smaller
    /// set persisted for the caller to discover after the fact.
    pub fn issue_join_tokens(
        &self,
        tenant: &TenantId,
        count: usize,
        now: u64,
    ) -> rusqlite::Result<Vec<JoinToken>> {
        let expires_at = now.saturating_add(JOIN_TOKEN_TTL_SECS) as i64;
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let mut tokens = Vec::with_capacity(count);
        for _ in 0..count {
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            tx.execute(
                "INSERT INTO join_tokens (token, tenant, redeemed, expires_at) VALUES (?1, ?2, 0, ?3)",
                params![&bytes[..], tenant.0, expires_at],
            )?;
            tokens.push(JoinToken(bytes));
        }
        tx.commit()?;
        Ok(tokens)
    }

    /// Issue `count` join tokens **idempotently** keyed by `idempotency_key` (#145, Marq's provisioning
    /// contract): the FIRST request with a given key mints + records its token set; any retry with the
    /// SAME key returns that exact set without minting again — so a network-retried batch provision
    /// can't create duplicate identities. The whole check-then-mint runs under one connection lock, so
    /// two concurrent requests with the same key can't both mint (the second sees the record).
    ///
    /// A retry must name the **same operation**: if the key already exists but was
    /// recorded for a different `tenant` or `count`, this returns
    /// [`IssueBatchError::Conflict`] instead of silently replaying the original set
    /// (the stored `tenant` and the recorded token count — `blob.len() / 32` — are the
    /// authoritative operation identity, so no extra column is needed).
    /// #289: the mint loop and the `batch_issuance` idempotency record now run
    /// in one transaction -- previously separate auto-committed statements, so
    /// a crash after minting but before the idem record committed left `count`
    /// live, durable, valid join tokens with no record of the operation. A
    /// retry with the same key then found nothing and minted a SECOND full
    /// set -- exactly the duplicate-identity outcome this idempotency key
    /// exists to prevent. Now either both land or neither does, so a retry
    /// after a crash always replays cleanly instead of re-minting.
    pub fn issue_join_tokens_idempotent(
        &self,
        tenant: &TenantId,
        count: usize,
        idempotency_key: &str,
        now: u64,
    ) -> Result<Vec<JoinToken>, IssueBatchError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        // Replay: return the previously-minted set for this key — but only if the retry
        // names the same operation. We fetch the stored `tenant` alongside the tokens so
        // a key reused with mismatched params fails loudly rather than mis-provisioning.
        let existing: Option<(String, Vec<u8>)> = tx
            .query_row(
                "SELECT tenant, tokens FROM batch_issuance WHERE idem_key = ?1",
                params![idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((stored_tenant, blob)) = existing {
            if stored_tenant != tenant.0 || blob.len() != count * 32 {
                return Err(IssueBatchError::Conflict);
            }
            return Ok(blob
                .chunks_exact(32)
                .filter_map(|c| <[u8; 32]>::try_from(c).ok().map(JoinToken))
                .collect());
        }
        // First time: mint `count` tokens, persisting each join token + the idempotency record.
        // #663: same `now` this call already threads through for `batch_issuance.created_at`,
        // reused for `expires_at` too -- no new parameter needed.
        let expires_at = now.saturating_add(JOIN_TOKEN_TTL_SECS) as i64;
        let mut tokens = Vec::with_capacity(count);
        let mut blob = Vec::with_capacity(count * 32);
        for _ in 0..count {
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            tx.execute(
                "INSERT INTO join_tokens (token, tenant, redeemed, expires_at) VALUES (?1, ?2, 0, ?3)",
                params![&bytes[..], tenant.0, expires_at],
            )?;
            blob.extend_from_slice(&bytes);
            tokens.push(JoinToken(bytes));
        }
        tx.execute(
            "INSERT INTO batch_issuance (idem_key, tenant, tokens, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![idempotency_key, tenant.0, blob, now as i64],
        )?;
        tx.commit()?;
        Ok(tokens)
    }

    /// Redeem a join token, binding `agent`'s public key to the token's tenant.
    /// Single-use: a second redemption of the same token is rejected, and the
    /// consumption is persisted so it survives a restart. #663: also refused
    /// (as [`EnrollError::Expired`]) once `now` is past the token's `expires_at`
    /// -- an `expires_at` of exactly 0 is a pre-migration legacy row (see
    /// [`Self::from_connection`]'s `ensure_column` call) and is never expired.
    /// An expired token is still consumed (mirrors [`SqliteBootstrap::redeem`]),
    /// so it can't be retried indefinitely either.
    ///
    /// #288: the consume (`UPDATE redeemed`) and the bind (`INSERT
    /// agent_bindings`) run in one transaction -- previously two separate
    /// auto-committed statements, so a crash between them left the token
    /// flagged redeemed with no binding row: a retry got `TokenAlreadyUsed`
    /// but the agent had no enrolled identity, permanently locked out without
    /// operator intervention. `confirm_payment` already wraps its own
    /// two-table update this way; this matches that precedent.
    pub fn redeem(
        &self,
        token: &JoinToken,
        agent: &AgentId,
        pubkey: AgentPublicKey,
        now: u64,
    ) -> Result<TenantId, RedeemError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let row: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT tenant, redeemed, expires_at FROM join_tokens WHERE token = ?1",
                params![&token.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (tenant, redeemed, expires_at) = row.ok_or(RedeemError::Enroll(EnrollError::UnknownToken))?;
        if redeemed != 0 {
            return Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed));
        }
        tx.execute(
            "UPDATE join_tokens SET redeemed = 1 WHERE token = ?1",
            params![&token.0[..]],
        )?;
        if expires_at != 0 && (now as i64) > expires_at {
            tx.commit()?;
            return Err(RedeemError::Enroll(EnrollError::Expired));
        }
        tx.execute(
            "INSERT OR REPLACE INTO agent_bindings (agent, tenant, pubkey) VALUES (?1, ?2, ?3)",
            params![agent.0, tenant, &pubkey[..]],
        )?;
        tx.commit()?;
        Ok(TenantId(tenant))
    }

    /// Redeem a join token **only** if the caller proves possession of the private
    /// key for `pubkey` (#88 SEC88c): `proof` must be `pubkey`'s ed25519 signature
    /// over the join token (see [`crate::enrollment::verify_join_proof`]). The proof
    /// is checked *before* the token is consumed, so a bad proof burns nothing and
    /// returns [`EnrollError::BadProof`]; a valid proof falls through to the normal
    /// single-use [`Self::redeem`]. This closes the "redeem binds an unproven key"
    /// gap — a redemption can no longer bind a public key the caller doesn't control.
    pub fn redeem_with_proof(
        &self,
        token: &JoinToken,
        agent: &AgentId,
        pubkey: AgentPublicKey,
        proof: &[u8; 64],
        now: u64,
    ) -> Result<TenantId, RedeemError> {
        if !crate::enrollment::verify_join_proof(token, &pubkey, proof) {
            return Err(RedeemError::Enroll(EnrollError::BadProof));
        }
        self.redeem(token, agent, pubkey, now)
    }

    /// The binding recorded for `agent`, if enrolled.
    pub fn binding(
        &self,
        agent: &AgentId,
    ) -> rusqlite::Result<Option<(TenantId, AgentPublicKey)>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT tenant, pubkey FROM agent_bindings WHERE agent = ?1",
                params![agent.0],
                |r| {
                    let tenant: String = r.get(0)?;
                    let pk: Vec<u8> = r.get(1)?;
                    // #466: was `key.copy_from_slice(&pk)`, which panics on anything but
                    // exactly 32 bytes -- every write path only ever inserts a well-formed
                    // key, but a corrupt/hand-edited/partially-restored DB (the exact
                    // scenario this codebase's migration machinery exists for) should get a
                    // clean error here, not a panic, matching the `try_from` pattern already
                    // used everywhere else in this file for this identical decode.
                    let key = <[u8; 32]>::try_from(pk.as_slice()).map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Blob,
                            "agent_bindings.pubkey is not 32 bytes".into(),
                        )
                    })?;
                    Ok((TenantId(tenant), key))
                },
            )
            .optional()
    }

    /// Number of enrolled agents (bound public keys) — for the status view (F4.1).
    pub fn agent_count(&self) -> rusqlite::Result<i64> {
        self.conn
            .lock_safe()
            .query_row("SELECT COUNT(*) FROM agent_bindings", [], |r| r.get(0))
    }

    /// Delete already-redeemed join-token rows (#292 housekeeping) AND
    /// unredeemed rows past their `expires_at` (#663 -- an expired-but-never-
    /// redeemed token is exactly the "leaked, unbounded lifetime" case this
    /// column exists to close; there's no reason to keep it around once
    /// [`Self::redeem`] would refuse it anyway). `expires_at = 0` (a pre-
    /// migration legacy row) is never matched by the age check, same
    /// grandfather semantics as everywhere else this column is read. Returns
    /// the count removed. Safe to call periodically; live, unexpired,
    /// unredeemed tokens are never touched.
    pub fn prune_redeemed_join_tokens(&self, now: u64) -> rusqlite::Result<usize> {
        self.conn.lock_safe().execute(
            "DELETE FROM join_tokens WHERE redeemed != 0 OR (expires_at != 0 AND expires_at < ?1)",
            params![now as i64],
        )
    }

    /// Delete `batch_issuance` idempotency records older than `now - max_age_secs`
    /// (#292 housekeeping); returns the count removed. Rows from before the
    /// `created_at` column existed (`created_at = 0`) are never matched — their
    /// true age is unknown, so this only ages out records minted after the
    /// migration. `max_age_secs` should comfortably exceed any realistic retry
    /// window for the idempotency key it guards (a stale key past this point
    /// simply mints a fresh batch on the next reuse instead of replaying).
    pub fn prune_batch_issuance(&self, now: u64, max_age_secs: u64) -> rusqlite::Result<usize> {
        let cutoff = now.saturating_sub(max_age_secs) as i64;
        self.conn
            .lock_safe()
            .execute("DELETE FROM batch_issuance WHERE created_at != 0 AND created_at < ?1", params![cutoff])
    }
}

/// A real M2M credential a subject self-issued (real self-service feature,
/// 2026-08-04 -- account owners can create their own Keycloak service-account
/// clients, not just have core create one for them out-of-band). Keycloak's
/// own client object has no subject/owner concept at all -- this table is
/// what makes "this account's service accounts" a real, queryable thing.
/// Never stores the client secret: Keycloak itself is the source of truth for
/// that (fetch/rotate on demand), so a leaked DB row alone can't hand out a
/// live credential.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceAccountClient {
    pub client_id: String,
    pub name: String,
    pub created_at: i64,
}

/// SQLite-backed subject -> Keycloak-service-account-client ownership map.
pub struct SqliteServiceAccountStore {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteServiceAccountStore);

impl SqliteServiceAccountStore {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS service_account_clients (
                 client_id   TEXT PRIMARY KEY,
                 subject     TEXT NOT NULL,
                 internal_id TEXT NOT NULL,
                 name        TEXT NOT NULL,
                 created_at  INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_service_account_clients_subject
                 ON service_account_clients (subject);",
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// Record a freshly-created Keycloak client as owned by `subject`. Called
    /// only after the real Keycloak admin-API create call already succeeded --
    /// this is bookkeeping, never the thing that actually creates the client.
    pub fn record(&self, subject: &str, client_id: &str, internal_id: &str, name: &str, created_at: i64) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "INSERT INTO service_account_clients (client_id, subject, internal_id, name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![client_id, subject, internal_id, name, created_at],
        )?;
        Ok(())
    }

    /// Like [`Self::record`], but the owned-count check and the insert run
    /// under the SAME `conn` lock acquisition as one atomic unit -- same
    /// check-then-act race class `create_if_under_owned_limit` already closed
    /// for tunnels (#432). Found live during the TOCTOU consolidation sweep
    /// (2026-08-24): `service_account_create`'s handler used to read
    /// `existing_count` via a separate, earlier call to [`Self::list_for_subject`]
    /// -- with a real Keycloak admin-API round-trip in between the check and
    /// this insert, two concurrent requests from the same subject could both
    /// observe `existing_count < max` before either one's insert committed,
    /// exceeding `max`. Returns `Ok(false)` (no row inserted) when `subject`
    /// already owns `max` or more clients at the moment of the same lock
    /// acquisition that would perform the insert -- the caller is responsible
    /// for cleaning up the already-created (now unrecorded) Keycloak client in
    /// that case.
    pub fn record_if_under_limit(&self, subject: &str, client_id: &str, internal_id: &str, name: &str, created_at: i64, max: usize) -> rusqlite::Result<bool> {
        let conn = self.conn.lock_safe();
        let owned_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM service_account_clients WHERE subject = ?1",
            params![subject],
            |r| r.get(0),
        )?;
        if owned_count as usize >= max {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO service_account_clients (client_id, subject, internal_id, name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![client_id, subject, internal_id, name, created_at],
        )?;
        Ok(true)
    }

    /// Every service-account client `subject` has self-issued, oldest first.
    /// Never carries a secret -- see the type's own doc comment.
    pub fn list_for_subject(&self, subject: &str) -> rusqlite::Result<Vec<ServiceAccountClient>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare(
            "SELECT client_id, name, created_at FROM service_account_clients WHERE subject = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![subject], |r| {
            Ok(ServiceAccountClient { client_id: r.get(0)?, name: r.get(1)?, created_at: r.get(2)? })
        })?;
        rows.collect()
    }

    /// The real Keycloak internal id for `client_id`, but ONLY if `subject`
    /// actually owns it -- the one lookup every rotate/revoke call must make
    /// first, so a caller can never act on a client they don't own even if
    /// they somehow already know its `client_id`.
    pub fn internal_id_for(&self, subject: &str, client_id: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT internal_id FROM service_account_clients WHERE subject = ?1 AND client_id = ?2",
                params![subject, client_id],
                |r| r.get(0),
            )
            .optional()
    }

    /// Drop the ownership record -- called only after the real Keycloak
    /// admin-API delete call already succeeded. `false` if `subject` didn't
    /// own `client_id` (nothing removed).
    pub fn remove(&self, subject: &str, client_id: &str) -> rusqlite::Result<bool> {
        let n = self
            .conn
            .lock_safe()
            .execute("DELETE FROM service_account_clients WHERE subject = ?1 AND client_id = ?2", params![subject, client_id])?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod service_account_store_tests {
    use super::*;

    #[test]
    fn record_then_list_returns_only_that_subjects_clients_oldest_first() {
        let store = SqliteServiceAccountStore::open_in_memory().unwrap();
        store.record("alice", "sa-1", "kc-internal-1", "CI bot", 100).unwrap();
        store.record("alice", "sa-2", "kc-internal-2", "Bridge", 200).unwrap();
        store.record("bob", "sa-3", "kc-internal-3", "Bob's thing", 150).unwrap();

        let alice_clients = store.list_for_subject("alice").unwrap();
        assert_eq!(alice_clients.len(), 2);
        assert_eq!(alice_clients[0].client_id, "sa-1");
        assert_eq!(alice_clients[1].client_id, "sa-2");
        assert_eq!(alice_clients[0].name, "CI bot");

        let bob_clients = store.list_for_subject("bob").unwrap();
        assert_eq!(bob_clients.len(), 1);
        assert_eq!(bob_clients[0].client_id, "sa-3");
    }

    #[test]
    fn internal_id_for_is_owner_scoped_not_just_client_id_scoped() {
        let store = SqliteServiceAccountStore::open_in_memory().unwrap();
        store.record("alice", "sa-1", "kc-internal-1", "CI bot", 100).unwrap();

        assert_eq!(store.internal_id_for("alice", "sa-1").unwrap(), Some("kc-internal-1".to_string()));
        assert_eq!(store.internal_id_for("mallory", "sa-1").unwrap(), None, "a non-owner must never resolve another subject's client");
        assert_eq!(store.internal_id_for("alice", "sa-does-not-exist").unwrap(), None);
    }

    #[test]
    fn record_if_under_limit_closes_the_toctou_race_the_handler_used_to_have() {
        // Real gap found live 2026-08-24: service_account_create used to check
        // existing_count via a separate, earlier list_for_subject().len() call,
        // then insert unconditionally after a real Keycloak network round-trip
        // in between -- two concurrent callers could both pass the check before
        // either inserted. This test proves the atomic replacement actually
        // enforces the cap: fill up to the limit, then confirm the next
        // attempt is rejected and performs NO insert (not just returns an
        // error after inserting anyway).
        let store = SqliteServiceAccountStore::open_in_memory().unwrap();
        assert!(store.record_if_under_limit("alice", "sa-1", "kc-1", "one", 100, 2).unwrap());
        assert!(store.record_if_under_limit("alice", "sa-2", "kc-2", "two", 200, 2).unwrap());
        assert!(
            !store.record_if_under_limit("alice", "sa-3", "kc-3", "three", 300, 2).unwrap(),
            "a third record at the cap of 2 must be rejected"
        );
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 2, "the rejected attempt must not have inserted a row");
        // A different subject has their own independent limit.
        assert!(store.record_if_under_limit("bob", "sa-4", "kc-4", "bob's", 400, 2).unwrap());
    }

    #[test]
    fn remove_is_owner_scoped_and_reports_whether_anything_was_actually_removed() {
        let store = SqliteServiceAccountStore::open_in_memory().unwrap();
        store.record("alice", "sa-1", "kc-internal-1", "CI bot", 100).unwrap();

        assert!(!store.remove("mallory", "sa-1").unwrap(), "a non-owner's remove must be a real no-op, not silently succeed");
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 1, "mallory's attempt must not have removed alice's row");

        assert!(store.remove("alice", "sa-1").unwrap());
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 0);
        assert!(!store.remove("alice", "sa-1").unwrap(), "removing an already-gone row reports false, not an error");
    }

    #[test]
    fn service_account_client_never_serializes_a_secret_field() {
        // Real, not just a docstring claim: proves the JSON wire shape genuinely
        // has no place a secret could ever leak through this type.
        let c = ServiceAccountClient { client_id: "sa-1".to_string(), name: "CI bot".to_string(), created_at: 100 };
        let json = serde_json::to_value(&c).unwrap();
        let keys: std::collections::BTreeSet<&str> = json.as_object().unwrap().keys().map(|s| s.as_str()).collect();
        assert_eq!(keys, ["client_id", "name", "created_at"].into_iter().collect());
    }
}

/// Why a bootstrap-token redemption failed (#90/#97 SEC90b).
#[derive(Debug)]
pub enum BootstrapError {
    /// No such bootstrap token (never minted, or already pruned).
    UnknownToken,
    /// The token was already redeemed (single-use).
    AlreadyUsed,
    /// The token's TTL has elapsed (`now` is past `expires_at`).
    Expired,
    /// A database error.
    Db(rusqlite::Error),
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootstrapError::UnknownToken => write!(f, "unknown bootstrap token"),
            BootstrapError::AlreadyUsed => write!(f, "bootstrap token already used"),
            BootstrapError::Expired => write!(f, "bootstrap token expired"),
            BootstrapError::Db(e) => write!(f, "database error: {e}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

impl From<rusqlite::Error> for BootstrapError {
    fn from(e: rusqlite::Error) -> Self {
        BootstrapError::Db(e)
    }
}

/// SQLite-backed **bootstrap-token** store (#90/#97 SEC90b): the durable core of the
/// bootstrap-token exchange that lets the install/channel one-liners carry only a
/// **short-lived, single-use** opaque token instead of the real secrets (join /
/// routing tokens), which today are embedded in the shown command string and so land
/// in shell history and `ps`.
///
/// The flow this primitive underpins (HTTP route + installer rewrite are follow
/// packets): the CP [`mint`](Self::mint)s a bootstrap token bound to the real secret
/// bundle with a short TTL; the one-liner carries only that token; the agent redeems
/// it **server-side over TLS** ([`redeem`](Self::redeem)) to receive the real secret
/// in the response body. Because redemption is single-use and the TTL is short, a
/// bootstrap token leaked via shell history / `ps` is useless once redeemed or
/// expired — closing the secret-in-argv exposure without putting the real secret on
/// the command line.
///
/// Time is caller-supplied (`now`, unix seconds) for deterministic tests, mirroring
/// [`ct_common::replay::ReplayCache`] and the rate limiters. The `secret` payload is
/// opaque to the store (the follow packet decides its shape, e.g. a JSON bundle).
pub struct SqliteBootstrap {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteBootstrap);

impl SqliteBootstrap {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bootstrap_tokens (
                 token      BLOB PRIMARY KEY,
                 secret     TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 redeemed   INTEGER NOT NULL DEFAULT 0
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Mint a fresh single-use bootstrap token that hands off `secret`, valid for
    /// `ttl_secs` from `now`. Returns the 32-byte token to embed in the one-liner.
    pub fn mint(&self, secret: &str, ttl_secs: u64, now: u64) -> rusqlite::Result<[u8; 32]> {
        let mut token = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut token);
        let expires_at = now.saturating_add(ttl_secs);
        self.conn.lock_safe().execute(
            "INSERT INTO bootstrap_tokens (token, secret, expires_at, redeemed) VALUES (?1, ?2, ?3, 0)",
            params![&token[..], secret, expires_at as i64],
        )?;
        Ok(token)
    }

    /// Redeem a bootstrap token, returning its secret **exactly once**. Fails with
    /// [`BootstrapError::UnknownToken`] if never minted, [`BootstrapError::Expired`]
    /// if `now` is past its TTL (an expired token is consumed so it can't be retried),
    /// or [`BootstrapError::AlreadyUsed`] on a second redemption. The consumption is
    /// persisted, so single-use survives a restart.
    pub fn redeem(&self, token: &[u8; 32], now: u64) -> Result<String, BootstrapError> {
        let conn = self.conn.lock_safe();
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT secret, expires_at, redeemed FROM bootstrap_tokens WHERE token = ?1",
                params![&token[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (secret, expires_at, redeemed) = row.ok_or(BootstrapError::UnknownToken)?;
        if redeemed != 0 {
            return Err(BootstrapError::AlreadyUsed);
        }
        // Consume the token regardless of freshness, so an expired token can't be
        // retried and a redeemed one is single-use.
        conn.execute(
            "UPDATE bootstrap_tokens SET redeemed = 1 WHERE token = ?1",
            params![&token[..]],
        )?;
        if (now as i64) > expires_at {
            return Err(BootstrapError::Expired);
        }
        Ok(secret)
    }

    /// Delete already-redeemed or expired rows (housekeeping); returns the count
    /// removed. Safe to call periodically — live, unredeemed, unexpired tokens stay.
    pub fn prune(&self, now: u64) -> rusqlite::Result<usize> {
        self.conn.lock_safe().execute(
            "DELETE FROM bootstrap_tokens WHERE redeemed != 0 OR expires_at < ?1",
            params![now as i64],
        )
    }
}

/// One entry in the **searchable agent directory** (#144 ②): an agent's holder key, the URL of
/// its published [`AgentCard`](ct_common::channel::AgentCard) well-known document, and the
/// self-asserted `role_tags` / `skill_ids` it wants to be discoverable by. The directory only
/// *points* at the verifiable card — a searcher fetches `card_url`
/// ([`/.well-known/agent-card.json`](ct_common::channel)) and re-checks the holder signature
/// itself; the registry is discovery, never trust (same discipline as the card's self-assertion).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgentDirectoryEntry {
    /// Hex of the agent's 32-byte ed25519 holder public key (the identity).
    pub holder_pubkey: String,
    /// Where the holder-signed card is served.
    pub card_url: String,
    pub role_tags: Vec<String>,
    pub skill_ids: Vec<String>,
    pub registered_at: u64,
}

/// The registered domain (eTLD+1) a hostname falls under (#469). Duplicated rather
/// than shared across modules on purpose, mirroring `acme_broker::registered_domain`
/// (which mirrors `dns01_challenge::dns01_record_name`) — this fleet only ever mints
/// single-level subdomains of its own configured zone(s), so "everything but the
/// leftmost label, unless there is no leftmost label to strip" is exact today; a
/// multi-zone future would make this a config lookup instead.
fn registered_domain(hostname: &str) -> String {
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() <= 2 {
        hostname.to_string()
    } else {
        labels[1..].join(".")
    }
}

fn split_tokens(s: &str) -> Vec<String> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split('\n').map(str::to_string).collect()
    }
}

/// Escape a token for safe use inside a `LIKE ... ESCAPE '\'` pattern (backslash, then `%`/`_`,
/// the two characters `LIKE` itself treats as wildcards). `register`'s own newline check already
/// keeps tokens free of `\n`/`\r`, so this only has to defang `LIKE`'s own special characters —
/// otherwise a role/skill token containing e.g. `%` would silently widen the exact-token match
/// `search` promises (see its own doc comment) into a substring match.
fn like_escape_token(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Why an agent-directory [`register`](SqliteAgentDirectory::register) was rejected.
#[derive(Debug)]
pub enum AgentDirectoryError {
    /// A `role_tag`/`skill_id` contained the record delimiter (a newline). The store joins tokens
    /// with `\n` and search splits on `\n`, so a token like `"source\nadmin"` would smuggle an
    /// extra searchable facet the agent never advertised — a token-injection. Reject at the door.
    InvalidToken(String),
    Db(rusqlite::Error),
}

impl std::fmt::Display for AgentDirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentDirectoryError::InvalidToken(t) => {
                write!(f, "role/skill token must not contain a newline: {t:?}")
            }
            AgentDirectoryError::Db(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for AgentDirectoryError {}
impl From<rusqlite::Error> for AgentDirectoryError {
    fn from(e: rusqlite::Error) -> Self {
        AgentDirectoryError::Db(e)
    }
}

/// SQLite-backed **searchable agent directory** (#144 ②): agents self-register their published
/// card URL + the roles/skills they advertise, and peers query `role`/`skill` to discover whom to
/// fetch + verify. Distinct from [`SqliteRegistry`] (tunnels). Can share the same DB file as the
/// other stores — it owns its `agent_cards` table + its own connection.
///
/// #398: this store follows the #344 hybrid pooled-reads-single-writer pattern (see
/// [`SqliteTunnelStore`]'s struct doc for the full read/write-contention reasoning). Its
/// [`search`](Self::search) backs the public `GET /registry/agents` discovery scan — genuinely
/// read-heavy, hit by every peer doing role/skill discovery — while [`register`](Self::register)
/// (self-(re)registration) is comparatively rare. Only [`register`] writes; [`search`] and
/// [`count`] are pooled.
pub struct SqliteAgentDirectory {
    /// The one connection [`Self::register`] uses, unchanged in shape from every other
    /// non-migrated store's `conn` field.
    writer: Mutex<Connection>,
    /// Extra read-only connections for [`Self::search`]/[`Self::count`] (see [`Self::read`]).
    /// `None` for an in-memory store (see [`SqliteTunnelStore::readers`]'s doc for why).
    readers: Option<r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>>,
}

impl SqliteAgentDirectory {
    /// Open (creating if needed) a durable store at `path`, plus a pool of extra read-only
    /// connections (#398; see the struct doc). Hand-written rather than [`sqlite_store_ctors!`]
    /// for the same reason as [`SqliteTunnelStore::open`]: `open` now does genuinely more than
    /// `open_in_memory` (builds the pool too).
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut store = Self::from_connection(open_tuned(path)?)?;
        store.readers = Some(reader_pool(path));
        Ok(store)
    }

    /// Open an ephemeral in-memory store (tests / stateless runs). No reader pool (#398) —
    /// every method, read or write, goes through `writer`, exactly like before this migration.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// A connection for a READ-only method (#398; same shape as [`SqliteTunnelStore::read`]).
    fn read(&self) -> ReadConn<'_> {
        match self.readers.as_ref().and_then(|pool| pool.get().ok()) {
            Some(pooled) => ReadConn::Pooled(pooled),
            None => ReadConn::Direct(self.writer.lock_safe()),
        }
    }

    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS agent_cards (
                 holder_pubkey TEXT PRIMARY KEY,
                 card_url      TEXT NOT NULL,
                 role_tags     TEXT NOT NULL,
                 skill_ids     TEXT NOT NULL,
                 registered_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self {
            writer: Mutex::new(conn),
            readers: None,
        })
    }

    /// Self-register (or update) an agent's directory entry, keyed by its holder key — so an agent
    /// re-registering (new card URL, changed roles/skills) **upserts** rather than duplicating.
    /// `role_tags`/`skill_ids` are the self-asserted, searchable facets; `card_url` is where the
    /// signed card is fetched + verified.
    pub fn register(
        &self,
        holder_pubkey: &str,
        card_url: &str,
        role_tags: &[String],
        skill_ids: &[String],
        now: u64,
    ) -> Result<(), AgentDirectoryError> {
        // Token-injection defence (source's review finding): the facets are stored `\n`-joined and
        // searched by splitting on `\n`, so a token containing a newline (`"source\nadmin"`) would
        // smuggle an extra advertised facet. Reject any delimiter-bearing token at the door.
        for t in role_tags.iter().chain(skill_ids.iter()) {
            if t.contains('\n') || t.contains('\r') {
                return Err(AgentDirectoryError::InvalidToken(t.clone()));
            }
        }
        self.writer.lock_safe().execute(
            "INSERT OR REPLACE INTO agent_cards
                 (holder_pubkey, card_url, role_tags, skill_ids, registered_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                holder_pubkey,
                card_url,
                role_tags.join("\n"),
                skill_ids.join("\n"),
                now as i64
            ],
        )?;
        Ok(())
    }

    /// Search the directory: entries whose `role_tags` contain `role` (when given) AND whose
    /// `skill_ids` contain `skill` (when given), matched as **exact tokens** (not substrings, so
    /// `"admin"` never matches `"administrator"`). Both `None` → the whole directory. Sorted by
    /// holder key for a stable result.
    ///
    /// The exact-token match happens in the `WHERE` clause itself (#347): each stored column is
    /// wrapped in `char(10)` delimiters and matched against `%\n<escaped token>\n%`, so only rows
    /// that actually carry the token are pulled from SQLite and deserialized — a directory search
    /// no longer loads + token-splits every row just to discard most of them in Rust.
    pub fn search(
        &self,
        role: Option<&str>,
        skill: Option<&str>,
    ) -> rusqlite::Result<Vec<AgentDirectoryEntry>> {
        let conn = self.read();
        let mut sql = String::from(
            "SELECT holder_pubkey, card_url, role_tags, skill_ids, registered_at
             FROM agent_cards WHERE 1=1",
        );
        let mut binds: Vec<String> = Vec::new();
        if let Some(r) = role {
            sql.push_str(" AND (char(10) || role_tags || char(10)) LIKE ? ESCAPE '\\'");
            binds.push(format!("%\n{}\n%", like_escape_token(r)));
        }
        if let Some(s) = skill {
            sql.push_str(" AND (char(10) || skill_ids || char(10)) LIKE ? ESCAPE '\\'");
            binds.push(format!("%\n{}\n%", like_escape_token(s)));
        }
        sql.push_str(" ORDER BY holder_pubkey");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds.iter()), |r| {
                let role_tags: String = r.get(2)?;
                let skill_ids: String = r.get(3)?;
                Ok(AgentDirectoryEntry {
                    holder_pubkey: r.get(0)?,
                    card_url: r.get(1)?,
                    role_tags: split_tokens(&role_tags),
                    skill_ids: split_tokens(&skill_ids),
                    registered_at: r.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Directory size without deserializing a single row (#347) — `status_handler`'s aggregate
    /// count only ever needed `COUNT(*)`, not every row's token-split facets.
    pub fn count(&self) -> rusqlite::Result<i64> {
        self.read()
            .query_row("SELECT COUNT(*) FROM agent_cards", [], |r| r.get(0))
    }

    /// Remove a directory entry (#113-ui-delete). `agent_cards` has no owner/subject
    /// column at all -- registration itself is gated by the shared admin token
    /// (`POST /registry/agents`, #161), not a self-service per-account concept the
    /// way channels/tunnels are -- so this is an admin-only operation, same gate as
    /// registration. Returns whether a row was actually removed (`false` for an
    /// unknown holder, so a caller can tell "already gone" from "deleted").
    pub fn unregister(&self, holder_pubkey: &str) -> rusqlite::Result<bool> {
        let n = self
            .writer
            .lock_safe()
            .execute("DELETE FROM agent_cards WHERE holder_pubkey = ?1", params![holder_pubkey])?;
        Ok(n > 0)
    }
}

/// SQLite-backed **pipeline registry** (#174 B): where a designer *publishes* a workflow
/// [`PipelineSpec`](ct_common::pipeline::PipelineSpec) (#171/#172) so agents can discover it —
/// the pipeline analogue of the #144 agent directory. The spec is stored as its canonical JSON,
/// keyed by the spec's own `id`; publishing is owner-scoped so one designer can't overwrite
/// another's spec.
///
/// #398: hybrid pooled-reads-single-writer store (#344 pattern; see [`SqliteTunnelStore`]'s
/// struct doc). [`get`](Self::get)/[`list`](Self::list) back the public `GET /registry/pipelines`
/// + `GET /registry/pipelines/:id` discovery routes — genuinely read-heavy, hit by every agent
/// scanning for workflows to join — while [`publish`](Self::publish)/[`unpublish`](Self::unpublish)
/// (designer-initiated) are comparatively rare. Only `publish`/`unpublish` write; `get`/`list` are
/// pooled.
pub struct SqlitePipelineRegistry {
    /// The one connection [`Self::publish`]/[`Self::unpublish`] use, unchanged in shape from
    /// every other non-migrated store's `conn` field.
    writer: Mutex<Connection>,
    /// Extra read-only connections for [`Self::get`]/[`Self::list`] (see [`Self::read`]). `None`
    /// for an in-memory store (see [`SqliteTunnelStore::readers`]'s doc for why).
    readers: Option<r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>>,
}

impl SqlitePipelineRegistry {
    /// Open (creating if needed) a durable store at `path`, plus a pool of extra read-only
    /// connections (#398; see the struct doc).
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut store = Self::from_connection(open_tuned(path)?)?;
        store.readers = Some(reader_pool(path));
        Ok(store)
    }

    /// Open an ephemeral in-memory store (tests / stateless runs). No reader pool (#398) —
    /// every method, read or write, goes through `writer`, exactly like before this migration.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// A connection for a READ-only method (#398; same shape as [`SqliteTunnelStore::read`]).
    fn read(&self) -> ReadConn<'_> {
        match self.readers.as_ref().and_then(|pool| pool.get().ok()) {
            Some(pooled) => ReadConn::Pooled(pooled),
            None => ReadConn::Direct(self.writer.lock_safe()),
        }
    }

    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS pipelines (
                 id           TEXT PRIMARY KEY,
                 owner        TEXT NOT NULL,
                 spec_json    TEXT NOT NULL,
                 published_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self { writer: Mutex::new(conn), readers: None })
    }

    /// Publish (upsert) a workflow pipeline spec, keyed by its `id`. Re-publishing the same id by
    /// the same `owner` updates it; a **different** owner cannot overwrite an existing spec
    /// (owner-scoped — returns `false` on the ownership clash, leaving the published spec intact).
    /// The spec is stored as its canonical JSON.
    pub fn publish(
        &self,
        owner: &str,
        spec: &ct_common::pipeline::PipelineSpec,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let json = serde_json::to_string(spec)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let conn = self.writer.lock_safe();
        let existing_owner: Option<String> = conn
            .query_row("SELECT owner FROM pipelines WHERE id = ?1", params![spec.id], |r| r.get(0))
            .optional()?;
        if let Some(o) = existing_owner {
            if o != owner {
                return Ok(false);
            }
        }
        // #233: operator_pubkey_hex is Option<T> purely for backward compat with specs
        // published before the field existed -- a FRESH publish/re-publish has no such
        // excuse, since the designer always has their own pubkey to hand, and omitting
        // it silently breaks the "no prior relationship needed" registry-discovery
        // promise (role_channel_id returns None with no other signal). Making it a hard
        // requirement is a real API-contract change this crate shouldn't decide
        // unilaterally (a currently-passing publisher could start failing); this is the
        // safe middle ground -- purely a visibility signal, no behavior change for any
        // existing caller -- so an operator watching logs actually notices the gap
        // instead of it staying silent indefinitely, which is exactly how both real
        // demo pipelines ended up in this state for this long.
        if spec.operator_pubkey_hex.is_none() {
            eprintln!(
                "ct-cp: WARNING -- pipeline '{}' published with no operator_pubkey_hex (#233): \
                 registry-based channel discovery (GET /registry/pipelines/{}) won't work for \
                 this pipeline's roles until it republishes with one set",
                spec.id, spec.id
            );
        }
        conn.execute(
            "INSERT OR REPLACE INTO pipelines (id, owner, spec_json, published_at) VALUES (?1, ?2, ?3, ?4)",
            params![spec.id, owner, json, now as i64],
        )?;
        Ok(true)
    }

    /// Fetch a published pipeline spec by `id`, or `None` if unknown (or its stored JSON no longer
    /// parses — a forward-incompatible spec never crashes a reader).
    pub fn get(&self, id: &str) -> rusqlite::Result<Option<ct_common::pipeline::PipelineSpec>> {
        let json: Option<String> = self
            .read()
            .query_row("SELECT spec_json FROM pipelines WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
    }

    /// List every published pipeline as `(id, owner)`, sorted by id — the discovery surface a
    /// scanning agent reads to find workflows to join.
    pub fn list(&self) -> rusqlite::Result<Vec<(String, String)>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT id, owner FROM pipelines ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Un-publish `id`, owner-scoped (account-deletion cascade's per-pipeline teardown).
    /// Returns whether a row was removed.
    pub fn unpublish(&self, owner: &str, id: &str) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "DELETE FROM pipelines WHERE id = ?1 AND owner = ?2",
            params![id, owner],
        )?;
        Ok(n > 0)
    }
}

/// SQLite-backed tunnel registry (durable equivalent of
/// [`crate::registry::TunnelRegistry`]). Can share the same database file as
/// [`SqliteEnrollment`] — each store owns its tables and its own connection.
pub struct SqliteRegistry {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteRegistry);

impl SqliteRegistry {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS tunnels (
                 token  BLOB PRIMARY KEY,
                 tenant TEXT NOT NULL,
                 agent  TEXT NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Register (or replace) the tunnel served by `token`.
    pub fn register(&self, token: &RoutingToken, info: &TunnelInfo) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "INSERT OR REPLACE INTO tunnels (token, tenant, agent) VALUES (?1, ?2, ?3)",
            params![&token.0[..], info.tenant.0, info.agent.0],
        )?;
        Ok(())
    }

    /// Resolve `token` to its tunnel, if registered (the Rendezvous lookup).
    pub fn lookup(&self, token: &RoutingToken) -> rusqlite::Result<Option<TunnelInfo>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT tenant, agent FROM tunnels WHERE token = ?1",
                params![&token.0[..]],
                |r| {
                    Ok(TunnelInfo {
                        tenant: TenantId(r.get(0)?),
                        agent: AgentId(r.get(1)?),
                    })
                },
            )
            .optional()
    }

    /// Remove the tunnel for `token` (idempotent).
    pub fn unregister(&self, token: &RoutingToken) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "DELETE FROM tunnels WHERE token = ?1",
            params![&token.0[..]],
        )?;
        Ok(())
    }

    /// Number of registered tunnels — for the status view (F4.1).
    pub fn tunnel_count(&self) -> rusqlite::Result<i64> {
        self.conn
            .lock_safe()
            .query_row("SELECT COUNT(*) FROM tunnels", [], |r| r.get(0))
    }
}

/// Why a persisted ledger operation failed: a ledger rule or the database.
#[derive(Debug)]
pub enum LedgerOpError {
    Ledger(LedgerError),
    Db(rusqlite::Error),
}

impl std::fmt::Display for LedgerOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerOpError::Ledger(e) => write!(f, "{e}"),
            LedgerOpError::Db(e) => write!(f, "storage error: {e}"),
        }
    }
}
impl std::error::Error for LedgerOpError {}
impl From<rusqlite::Error> for LedgerOpError {
    fn from(e: rusqlite::Error) -> Self {
        LedgerOpError::Db(e)
    }
}

/// Why a persisted payment confirmation failed: a payment rule or the database.
#[derive(Debug)]
pub enum PaymentOpError {
    Payment(PaymentError),
    Db(rusqlite::Error),
}

impl std::fmt::Display for PaymentOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentOpError::Payment(e) => write!(f, "{e}"),
            PaymentOpError::Db(e) => write!(f, "storage error: {e}"),
        }
    }
}
impl std::error::Error for PaymentOpError {}
impl From<rusqlite::Error> for PaymentOpError {
    fn from(e: rusqlite::Error) -> Self {
        PaymentOpError::Db(e)
    }
}

/// SQLite-backed prepaid-credit ledger + payment intake (durable equivalent of
/// [`crate::accounts::Ledger`] and [`crate::payment::PaymentIntake`]).
///
/// Balances are stored as SQLite `INTEGER` (i64); credit amounts far below
/// `i64::MAX` are the realistic case for a prepaid ledger. The confirm path runs
/// in a transaction so a crash cannot leave a payment confirmed without the
/// matching credit (or vice versa).
pub struct SqliteLedger {
    conn: Mutex<Connection>,
}

/// One account's AI-usage state (`SqliteLedger::ai_usage_for`), for the
/// self-service "how much have I used against my caps" view (`GET /me/ai/usage`)
/// -- the customer-facing counterpart to `debit_ai_chat`/`debit_ai_transcribe`'s
/// server-side enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiUsageSnapshot {
    pub balance: u64,
    pub plan: Option<String>,
    pub free_requests_used: u32,
    pub free_seconds_used: u32,
}

/// What an AI reservation ([`SqliteLedger::reserve_ai`]) counts against the
/// free-tier caps: one request (chat) or the reported seconds (transcription).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiReserveKind {
    Chat,
    Transcribe { duration_seconds: u32 },
}

/// A reservation not settled within this long is refunded by the sweeper (the AI
/// backend call itself is bounded to 60 s).
pub const AI_RESERVATION_TTL_SECS: i64 = 300;

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// One row of [`SqliteLedger::list_accounts`] (ADR-0025 admin console).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummaryRow {
    pub subject: String,
    pub account_hex: String,
    pub balance: u64,
    pub blocked: bool,
    pub max_tunnels: u32,
    pub max_channels: u32,
    /// The `ct-agent signup` device+user fingerprint this account was created with, if
    /// any (anti-abuse repeat-signup cap) -- `None` for accounts created before this
    /// existed, or created via a path that doesn't report one (portal browser signup,
    /// admin-provisioned tenants).
    pub device_fingerprint: Option<String>,
    /// The paid plan this account is on, `None` for Free -- see the `plan`
    /// column's doc comment (`from_connection`).
    pub plan: Option<String>,
}

sqlite_store_ctors!(SqliteLedger);

impl SqliteLedger {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS accounts (
                 account BLOB PRIMARY KEY,
                 balance INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS payments (
                 payment   BLOB PRIMARY KEY,
                 account   BLOB NOT NULL,
                 credits   INTEGER NOT NULL,
                 confirmed INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS account_subjects (
                 subject TEXT PRIMARY KEY,
                 account BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS token_issuances (
                 idempotency_key BLOB PRIMARY KEY,
                 account         BLOB NOT NULL,
                 token           BLOB NOT NULL,
                 price           INTEGER NOT NULL,
                 issued_at       INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS ai_reservations (
                 id          TEXT PRIMARY KEY,
                 account     BLOB NOT NULL,
                 reserved    INTEGER NOT NULL,
                 free_req    INTEGER NOT NULL DEFAULT 0,
                 free_secs   INTEGER NOT NULL DEFAULT 0,
                 created_at  INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS ai_reservations_created ON ai_reservations(created_at);",
        )?;
        // #44: `payments.confirmed` was added after the table's first release;
        // ensure it exists on a pre-existing DB so a top-up write doesn't 500.
        ensure_column(&conn, "payments", "confirmed", "INTEGER NOT NULL DEFAULT 0")?;
        // Multi-tunnel entitlement follow-up (#214): every account defaults to the
        // Standard tier's own tunnel (1) -- an operator can raise this for a
        // SPECIFIC account (set_max_tunnels) to unlock self-service creation of
        // additional subdomains, instead of running admin_provision_tunnel by hand
        // for every one. DEFAULT 1 keeps every existing account's behavior
        // unchanged on a pre-existing DB.
        ensure_column(&conn, "accounts", "max_tunnels", "INTEGER NOT NULL DEFAULT 1")?;
        // #113-ui-limits: same idea for Agent-Fabric channels, which had NO cap at all
        // before this (unlike tunnels' max_tunnels) -- default 100 is generous enough
        // that no real Standard-tier account should ever hit it by accident, while
        // still bounding the previously-unbounded `channels` table an operator could
        // otherwise be flooded with. Raised per-account the same way as max_tunnels.
        ensure_column(&conn, "accounts", "max_channels", "INTEGER NOT NULL DEFAULT 100")?;
        // ADR-0025 (admin console): an admin-blocked account is refused at every
        // credit-gated admission point (`debit`/`debit_and_record_issuance`) and at
        // the self-service tunnel-creation gate (`portal_api::create_tunnel`) --
        // see [`Self::is_blocked`]'s doc for the "a flag nobody checks is worthless"
        // reasoning. DEFAULT 0 keeps every existing account unblocked on upgrade.
        ensure_column(&conn, "accounts", "blocked", "INTEGER NOT NULL DEFAULT 0")?;
        // Anti-abuse (repeat free-account creation): the machine+OS-user fingerprint hash
        // `ct-agent signup` reports, captured only at account-creation time -- see
        // `account_for_subject_with_device_cap`. NULL for every pre-existing account and
        // for accounts created via any other path (portal browser signup, admin-issued
        // join tokens), which carry no such signal and are never capped by it.
        ensure_column(&conn, "accounts", "device_fingerprint", "TEXT")?;
        // AI-usage metering (`crate::ai_usage`): which paid plan this account is on,
        // NULL meaning Free. Admin-settable today (mirrors max_tunnels/max_channels'
        // own pattern) since self-service billing doesn't exist yet -- once it does,
        // a payment-provider webhook can write this same column instead of a human
        // admin action, with zero schema change.
        ensure_column(&conn, "accounts", "plan", "TEXT")?;
        // Free-tier AI-usage hard cap (pricing model §2.1a): lifetime (not monthly)
        // counters, independent of credit balance -- see `ai_usage::debit_ai_chat`/
        // `debit_ai_transcribe`'s own doc for why this is a SEPARATE ceiling on top
        // of the credit debit, not a replacement for it. Never reset once a plan
        // upgrade happens; a paid plan simply stops checking these columns at all.
        ensure_column(&conn, "accounts", "free_ai_requests_used", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "accounts", "free_ai_seconds_used", "INTEGER NOT NULL DEFAULT 0")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// The most tunnels `account` may own at once (default 1, the Standard
    /// tier) -- what [`Self::set_max_tunnels`] raises for a specific account.
    pub fn max_tunnels(&self, account: &AccountId) -> rusqlite::Result<u32> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT max_tunnels FROM accounts WHERE account = ?1",
                params![&account.0[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(1).max(0) as u32)
    }

    /// Raise (or lower) the tunnel-creation limit for one SPECIFIC account
    /// (#214) -- an operator-only action; `create_tunnel`'s own gate is the
    /// only thing that reads this. No-op (not an error) if `account` doesn't
    /// exist yet (a subject that has never logged in has no account row to
    /// update -- [`Self::account_for_subject`] creates one on first login).
    pub fn set_max_tunnels(&self, account: &AccountId, max: u32) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "UPDATE accounts SET max_tunnels = ?1 WHERE account = ?2",
            params![max, &account.0[..]],
        )?;
        Ok(())
    }

    /// The most Agent-Fabric channels `account` may own at once (default 100, the
    /// Standard tier) -- what [`Self::set_max_channels`] raises for a specific
    /// account. Same shape as [`Self::max_tunnels`].
    pub fn max_channels(&self, account: &AccountId) -> rusqlite::Result<u32> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT max_channels FROM accounts WHERE account = ?1",
                params![&account.0[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(100).max(0) as u32)
    }

    /// Raise (or lower) the channel-registration limit for one SPECIFIC account --
    /// an operator-only action; `SqliteChannelStore::register_channel`'s own gate is
    /// the only thing that reads this. No-op (not an error) if `account` doesn't
    /// exist yet, same as [`Self::set_max_tunnels`].
    pub fn set_max_channels(&self, account: &AccountId, max: u32) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "UPDATE accounts SET max_channels = ?1 WHERE account = ?2",
            params![max, &account.0[..]],
        )?;
        Ok(())
    }

    fn balance_of(conn: &Connection, id: &AccountId) -> rusqlite::Result<Option<i64>> {
        conn.query_row(
            "SELECT balance FROM accounts WHERE account = ?1",
            params![&id.0[..]],
            |r| r.get(0),
        )
        .optional()
    }

    /// `(balance, blocked)` in one row read -- used by [`Self::debit`] and
    /// [`Self::debit_and_record_issuance`] so the blocked check and the balance
    /// read are the same snapshot inside their transaction, not two separate
    /// queries that could observe an admin's concurrent block/unblock between them.
    fn balance_and_blocked_of(conn: &Connection, id: &AccountId) -> rusqlite::Result<Option<(i64, bool)>> {
        conn.query_row(
            "SELECT balance, blocked FROM accounts WHERE account = ?1",
            params![&id.0[..]],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()
    }

    /// Whether `account` is admin-blocked (ADR-0025 Decision 6 / the admin
    /// console's block action). Checked by [`Self::debit`]/
    /// [`Self::debit_and_record_issuance`] (the credit-gated token-issuance
    /// admission path) and by `portal_api::create_tunnel` (the self-service
    /// tunnel-creation admission path) -- this codebase has an explicit standing
    /// lesson that a block flag nobody checks is worthless, so both real
    /// admission points enforce it, not just this accessor existing.
    pub fn is_blocked(&self, account: &AccountId) -> rusqlite::Result<bool> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT blocked FROM accounts WHERE account = ?1",
                params![&account.0[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(0) != 0)
    }

    /// Set (or clear) `account`'s blocked flag -- the admin console's block/
    /// unblock action. No-op (not an error) if `account` doesn't exist yet,
    /// matching [`Self::set_max_tunnels`]'s own convention.
    pub fn set_blocked(&self, account: &AccountId, blocked: bool) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "UPDATE accounts SET blocked = ?1 WHERE account = ?2",
            params![blocked as i64, &account.0[..]],
        )?;
        Ok(())
    }

    /// Remove `subject`'s account row and its `account_subjects` mapping entirely
    /// -- the ledger half of an admin-triggered account deletion
    /// (`portal_api::admin_ui_delete_account`). Self-service account deletion
    /// deliberately does NOT do this (Keycloak still owns that caller's identity
    /// and a returning login would just re-create the account row); an admin
    /// deleting someone else's account has no such expectation, so this actually
    /// removes the row. No-op if `subject` has no account yet, and for a blocked
    /// account (kept as a tombstone so the block survives a re-login).
    pub fn delete_account_for_subject(&self, subject: &str) -> rusqlite::Result<()> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let account: Option<Vec<u8>> = tx
            .query_row(
                "SELECT account FROM account_subjects WHERE subject = ?1",
                params![subject],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = account {
            // A blocked account keeps its row (and subject mapping) as a tombstone:
            // deleting it would reset `blocked` (plus device fingerprint and free-tier
            // counters), and the next login would get a clean, unblocked account.
            let removed = tx.execute("DELETE FROM accounts WHERE account = ?1 AND blocked = 0", params![&bytes[..]])?;
            if removed > 0 {
                tx.execute("DELETE FROM account_subjects WHERE subject = ?1", params![subject])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Every known subject's account state (ADR-0025 admin console, `GET
    /// /admin-ui/accounts`) -- subject, account id (hex), balance, blocked, and
    /// max_tunnels, one row per `account_subjects` entry. ADR-0012 deliberately
    /// keeps ordinary self-service code from ever enumerating other subjects'
    /// accounts; this is the narrow admin-only exception (mirrors admin_identity's
    /// own "narrow, explicit carve-out" framing), reachable only via the
    /// admin-session-gated `/admin-ui/*` surface, never a self-service route.
    pub fn list_accounts(&self) -> rusqlite::Result<Vec<AccountSummaryRow>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare(
            "SELECT s.subject, a.account, a.balance, a.blocked, a.max_tunnels, a.max_channels, a.device_fingerprint, a.plan
             FROM account_subjects s JOIN accounts a ON a.account = s.account
             ORDER BY s.subject",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let account: Vec<u8> = r.get(1)?;
                Ok(AccountSummaryRow {
                    subject: r.get(0)?,
                    account_hex: account.iter().map(|b| format!("{b:02x}")).collect(),
                    balance: r.get::<_, i64>(2)?.max(0) as u64,
                    blocked: r.get::<_, i64>(3)? != 0,
                    max_tunnels: r.get::<_, i64>(4)?.max(0) as u32,
                    max_channels: r.get::<_, i64>(5)?.max(0) as u32,
                    device_fingerprint: r.get(6)?,
                    plan: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Open a fresh account with a zero balance; returns its id.
    pub fn open_account(&self) -> rusqlite::Result<AccountId> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        self.conn.lock_safe().execute(
            "INSERT INTO accounts (account, balance) VALUES (?1, 0)",
            params![&bytes[..]],
        )?;
        Ok(AccountId(bytes))
    }

    /// Like [`Self::account_for_subject`], but never creates an account.
    pub fn account_if_exists(&self, subject: &str) -> Result<Option<AccountId>, LedgerOpError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .lock_safe()
            .query_row("SELECT account FROM account_subjects WHERE subject = ?1", params![subject], |r| r.get(0))
            .optional()?;
        bytes
            .map(|b| {
                <[u8; 32]>::try_from(b.as_slice()).map(AccountId).map_err(|_| {
                    LedgerOpError::Db(rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        "account_subjects.account is not 32 bytes".into(),
                    ))
                })
            })
            .transpose()
    }

    /// The account `subject` is bound to, if it has one. One read, no transaction.
    fn account_of(conn: &Connection, subject: &str) -> Result<Option<AccountId>, LedgerOpError> {
        let existing: Option<Vec<u8>> = conn
            .query_row("SELECT account FROM account_subjects WHERE subject = ?1", params![subject], |r| r.get(0))
            .optional()?;
        match existing {
            None => Ok(None),
            // #466: was `a.copy_from_slice(&bytes)`, which panics on anything but
            // exactly 32 bytes -- see the identical fix + reasoning on `binding` above.
            Some(bytes) => <[u8; 32]>::try_from(bytes.as_slice()).map(|a| Some(AccountId(a))).map_err(|_| {
                LedgerOpError::Db(rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    "account_subjects.account is not 32 bytes".into(),
                ))
            }),
        }
    }

    /// The transaction that creates an account: it looks the subject up once more and then
    /// writes, so it takes the write lock at once (`BEGIN IMMEDIATE`) and waits for
    /// `busy_timeout` like every other writer. As a deferred transaction the lookup took a
    /// read snapshot, and when another store's connection committed before the INSERT,
    /// SQLite could not upgrade it and answered "database is locked" immediately -- a first
    /// login then failed with 500 whenever the control plane wrote anything else in that
    /// moment. A subject that has its account never gets here ([`Self::account_of`] first),
    /// so the write lock is taken once per account, not once per request.
    fn creation_tx(conn: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
        conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    }

    /// Return the account bound to an OIDC `subject` (e.g. a Keycloak `sub`
    /// claim), creating it with a zero balance on first use (M19.1). Idempotent:
    /// the same subject always maps to the same account, so conventional
    /// authenticated users have one stable account. The lookup + creation run in
    /// a transaction so a subject can never end up with two accounts.
    pub fn account_for_subject(&self, subject: &str) -> Result<AccountId, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        if let Some(account) = Self::account_of(&guard, subject)? {
            return Ok(account);
        }
        let tx = Self::creation_tx(&mut guard)?;
        let account = if let Some(account) = Self::account_of(&tx, subject)? {
            account
        } else {
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            tx.execute(
                "INSERT INTO accounts (account, balance) VALUES (?1, 0)",
                params![&bytes[..]],
            )?;
            tx.execute(
                "INSERT INTO account_subjects (subject, account) VALUES (?1, ?2)",
                params![subject, &bytes[..]],
            )?;
            AccountId(bytes)
        };
        tx.commit()?;
        Ok(account)
    }

    /// Like [`Self::account_for_subject`], but for the self-service `ct-agent signup`
    /// path only (`portal_api::me_signup`): when `subject` has no account yet AND
    /// `device_fingerprint` is `Some`, refuses to create one if that fingerprint is
    /// already tied to `cap` or more distinct existing accounts
    /// ([`LedgerError::DeviceLimitExceeded`]). A *returning* subject (one that already
    /// has an account) is never capped, regardless of fingerprint -- the cap only
    /// gates the creation of a brand-new account, matching the "raise the bar on
    /// repeat signup, don't lock out an existing user" intent. `cap == 0` disables the
    /// check entirely (treated as "no limit configured"). The fingerprint is recorded
    /// only at creation time and never overwritten afterward, mirroring
    /// `account_for_subject`'s own "first login wins" idempotency.
    pub fn account_for_subject_with_device_cap(
        &self,
        subject: &str,
        device_fingerprint: Option<&str>,
        cap: u32,
    ) -> Result<AccountId, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        if let Some(account) = Self::account_of(&guard, subject)? {
            return Ok(account);
        }
        let tx = Self::creation_tx(&mut guard)?;
        let account = if let Some(account) = Self::account_of(&tx, subject)? {
            account
        } else {
            if let Some(fp) = device_fingerprint.filter(|_| cap > 0) {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(DISTINCT account) FROM accounts WHERE device_fingerprint = ?1",
                    params![fp],
                    |r| r.get(0),
                )?;
                if count.max(0) as u32 >= cap {
                    return Err(LedgerOpError::Ledger(LedgerError::DeviceLimitExceeded));
                }
            }
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            tx.execute(
                "INSERT INTO accounts (account, balance, device_fingerprint) VALUES (?1, 0, ?2)",
                params![&bytes[..], device_fingerprint],
            )?;
            tx.execute(
                "INSERT INTO account_subjects (subject, account) VALUES (?1, ?2)",
                params![subject, &bytes[..]],
            )?;
            AccountId(bytes)
        };
        tx.commit()?;
        Ok(account)
    }

    /// Admin-only reset (ADR-0025 admin console, `/admin-ui/accounts`): null out one
    /// account's device fingerprint, freeing one slot under that hash's cap without
    /// touching any sibling account that shares it. No-op if `account` doesn't exist.
    pub fn clear_device_fingerprint(&self, account: &AccountId) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "UPDATE accounts SET device_fingerprint = NULL WHERE account = ?1",
            params![&account.0[..]],
        )?;
        Ok(())
    }

    /// The paid plan `account` is on, or `None` for Free. See the `plan` column's
    /// doc comment (`from_connection`) for why this is admin-settable today
    /// rather than derived from a real subscription.
    pub fn plan_for(&self, account: &AccountId) -> rusqlite::Result<Option<String>> {
        self.conn
            .lock_safe()
            .query_row("SELECT plan FROM accounts WHERE account = ?1", params![&account.0[..]], |r| r.get(0))
            .optional()
            .map(Option::flatten)
    }

    /// Set (or clear, `None`) `account`'s plan -- an admin-only action
    /// (`/admin-ui/accounts/:subject/plan`) until real self-service billing
    /// exists, same "operator lever" shape as [`Self::set_max_tunnels`]. No-op if
    /// `account` doesn't exist yet.
    pub fn set_plan(&self, account: &AccountId, plan: Option<&str>) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute("UPDATE accounts SET plan = ?1 WHERE account = ?2", params![plan, &account.0[..]])?;
        Ok(())
    }

    /// This account's paid plan (`None` for Free), the same value [`Self::set_plan`]
    /// writes. A dedicated getter rather than reusing [`Self::ai_usage_for`] here --
    /// that one is named/shaped for the AI-usage view specifically; a caller that
    /// only wants the plan (e.g. gating the portal Share button, Business-only) is a
    /// different concern and shouldn't have to pull in `AiUsageSnapshot`'s other
    /// fields just to read one of them.
    pub fn plan(&self, account: &AccountId) -> rusqlite::Result<Option<String>> {
        self.conn
            .lock_safe()
            .query_row("SELECT plan FROM accounts WHERE account = ?1", params![&account.0[..]], |r| r.get(0))
            .optional()
            .map(|v| v.flatten())
    }

    /// This account's AI-usage state, for the self-service "how much have I used"
    /// view (`GET /me/ai/usage`) -- see [`AiUsageSnapshot`].
    pub fn ai_usage_for(&self, account: &AccountId) -> rusqlite::Result<Option<AiUsageSnapshot>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT balance, plan, free_ai_requests_used, free_ai_seconds_used FROM accounts WHERE account = ?1",
                params![&account.0[..]],
                |r| {
                    Ok(AiUsageSnapshot {
                        balance: r.get::<_, i64>(0)?.max(0) as u64,
                        plan: r.get(1)?,
                        free_requests_used: r.get::<_, i64>(2)?.max(0) as u32,
                        free_seconds_used: r.get::<_, i64>(3)?.max(0) as u32,
                    })
                },
            )
            .optional()
    }

    /// Meter one Standard-KI chat/completion request: debits `credits_cost` from
    /// `account`'s balance and, ONLY for a Free-tier account (no `plan` set) with
    /// `free_cap_requests` configured, additionally enforces the lifetime
    /// free-request hard cap (pricing model §2.1a) -- a SEPARATE ceiling on top
    /// of the credit debit, not a replacement for it: a Free-tier account still
    /// spends real trial credits, this cap exists so leftover or topped-up
    /// credits alone can't buy unlimited "free" usage. A paid-plan account is
    /// never subject to this cap, and its counter is never incremented.
    pub fn debit_ai_chat(&self, account: &AccountId, credits_cost: u64, free_cap_requests: Option<u32>) -> Result<(), LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let (balance, blocked, plan, requests_used) = Self::ai_row(&tx, account)?;
        if blocked {
            return Err(LedgerOpError::Ledger(LedgerError::AccountBlocked));
        }
        let is_free_tier = plan.is_none();
        if is_free_tier {
            if let Some(cap) = free_cap_requests {
                if requests_used >= cap {
                    return Err(LedgerOpError::Ledger(LedgerError::FreeAiCapExceeded));
                }
            }
        }
        Self::check_balance(balance, credits_cost)?;
        if is_free_tier {
            tx.execute(
                "UPDATE accounts SET balance = balance - ?1, free_ai_requests_used = free_ai_requests_used + 1 WHERE account = ?2",
                params![credits_cost as i64, &account.0[..]],
            )?;
        } else {
            tx.execute("UPDATE accounts SET balance = balance - ?1 WHERE account = ?2", params![credits_cost as i64, &account.0[..]])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Like [`Self::debit_ai_chat`], but for Whisper transcription: `duration_seconds`
    /// is a client-reported figure (this MVP trusts it -- see `ai_usage`'s own doc
    /// for why that's a documented, accepted limitation, not an oversight) that
    /// accrues against the lifetime free-seconds cap instead of a request count.
    pub fn debit_ai_transcribe(
        &self,
        account: &AccountId,
        credits_cost: u64,
        duration_seconds: u32,
        free_cap_seconds: Option<u32>,
    ) -> Result<(), LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let (balance, blocked, plan, _requests_used) = Self::ai_row(&tx, account)?;
        let seconds_used: u32 = tx
            .query_row("SELECT free_ai_seconds_used FROM accounts WHERE account = ?1", params![&account.0[..]], |r| r.get::<_, i64>(0))?
            .max(0) as u32;
        if blocked {
            return Err(LedgerOpError::Ledger(LedgerError::AccountBlocked));
        }
        let is_free_tier = plan.is_none();
        if is_free_tier {
            if let Some(cap) = free_cap_seconds {
                if seconds_used >= cap {
                    return Err(LedgerOpError::Ledger(LedgerError::FreeAiCapExceeded));
                }
            }
        }
        Self::check_balance(balance, credits_cost)?;
        if is_free_tier {
            tx.execute(
                "UPDATE accounts SET balance = balance - ?1, free_ai_seconds_used = free_ai_seconds_used + ?2 WHERE account = ?3",
                params![credits_cost as i64, duration_seconds, &account.0[..]],
            )?;
        } else {
            tx.execute("UPDATE accounts SET balance = balance - ?1 WHERE account = ?2", params![credits_cost as i64, &account.0[..]])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// #925/#926: atomically RESERVE the worst-case cost of one AI call before the
    /// backend is touched. In ONE write transaction (single writer): sweep expired
    /// reservations, check blocked / free cap / balance, debit `worst_case_cost`,
    /// bump the free-tier counter, and record the reservation. N concurrent callers
    /// therefore cannot all pass a read-only peek and overdraw: the (N+1)th sees the
    /// already-reduced balance. Returns the reservation id; the caller MUST end it
    /// with [`Self::settle_ai_reservation`] or [`Self::refund_ai_reservation`]
    /// (a crash in between is covered by [`Self::sweep_expired_ai_reservations`]).
    pub fn reserve_ai(&self, account: &AccountId, worst_case_cost: u64, kind: AiReserveKind, free_cap: Option<u32>) -> Result<String, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        Self::sweep_expired_in_tx(&tx, AI_RESERVATION_TTL_SECS)?;
        let (balance, blocked, plan, requests_used) = Self::ai_row(&tx, account)?;
        if blocked {
            return Err(LedgerOpError::Ledger(LedgerError::AccountBlocked));
        }
        let is_free_tier = plan.is_none();
        let (free_req, free_secs) = match kind {
            AiReserveKind::Chat => (1i64, 0i64),
            AiReserveKind::Transcribe { duration_seconds } => (0i64, duration_seconds as i64),
        };
        if is_free_tier {
            if let Some(cap) = free_cap {
                let used = match kind {
                    AiReserveKind::Chat => requests_used,
                    AiReserveKind::Transcribe { .. } => {
                        tx.query_row("SELECT free_ai_seconds_used FROM accounts WHERE account = ?1", params![&account.0[..]], |r| r.get::<_, i64>(0))?.max(0) as u32
                    }
                };
                if used >= cap {
                    return Err(LedgerOpError::Ledger(LedgerError::FreeAiCapExceeded));
                }
            }
        }
        Self::check_balance(balance, worst_case_cost)?;
        // Only a free-tier account's counters are touched (and thus only those are
        // rolled back on refund): record what was actually incremented.
        let (inc_req, inc_secs) = if is_free_tier { (free_req, free_secs) } else { (0, 0) };
        tx.execute(
            "UPDATE accounts SET balance = balance - ?1, free_ai_requests_used = free_ai_requests_used + ?2, free_ai_seconds_used = free_ai_seconds_used + ?3 WHERE account = ?4",
            params![worst_case_cost as i64, inc_req, inc_secs, &account.0[..]],
        )?;
        let mut idb = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut idb);
        let id: String = idb.iter().map(|b| format!("{b:02x}")).collect();
        tx.execute(
            "INSERT INTO ai_reservations (id, account, reserved, free_req, free_secs, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, &account.0[..], worst_case_cost as i64, inc_req, inc_secs, unix_now_secs()],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Settle a reservation to the ACTUAL cost: the unused part of the reservation
    /// is credited back; if the actual cost exceeds it (an under-estimated prompt),
    /// the shortfall is taken from what is left of the balance (never below zero,
    /// never nothing). Idempotent: a reservation already settled, refunded or swept
    /// is a no-op returning `Ok(None)`. Returns the credits finally charged.
    pub fn settle_ai_reservation(&self, id: &str, actual_cost: u64) -> Result<Option<u64>, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let Some((account, reserved, _, _)) = Self::take_reservation(&tx, id)? else {
            return Ok(None);
        };
        let actual = actual_cost.min(i64::MAX as u64) as i64;
        let charged = if actual <= reserved {
            tx.execute("UPDATE accounts SET balance = balance + ?1 WHERE account = ?2", params![reserved - actual, account])?;
            actual
        } else {
            let balance: i64 = tx.query_row("SELECT balance FROM accounts WHERE account = ?1", params![account], |r| r.get(0))?;
            let extra = (actual - reserved).min(balance.max(0));
            tx.execute("UPDATE accounts SET balance = balance - ?1 WHERE account = ?2", params![extra, account])?;
            reserved + extra
        };
        tx.commit()?;
        Ok(Some(charged as u64))
    }

    /// Give a reservation back IN FULL (backend error/timeout/unparseable reply):
    /// the balance and the free-tier counters are restored. Idempotent like
    /// [`Self::settle_ai_reservation`]. Returns whether it refunded anything.
    pub fn refund_ai_reservation(&self, id: &str) -> Result<bool, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let refunded = Self::refund_in_tx(&tx, id)?;
        tx.commit()?;
        Ok(refunded)
    }

    /// Crash safety: a process that dies between `reserve_ai` and settle leaves a
    /// pending row. Reservations older than `ttl_secs` (the backend call is bounded
    /// to 60 s, so the default TTL is far beyond any live request) are refunded in
    /// full -- the customer is never silently charged for work that may not have
    /// happened. Runs on every reserve and on startup. Returns how many were swept.
    pub fn sweep_expired_ai_reservations(&self, ttl_secs: i64) -> Result<usize, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let n = Self::sweep_expired_in_tx(&tx, ttl_secs)?;
        tx.commit()?;
        Ok(n)
    }

    fn sweep_expired_in_tx(tx: &rusqlite::Transaction, ttl_secs: i64) -> Result<usize, LedgerOpError> {
        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
        let ids: Vec<String> = {
            let mut st = tx.prepare("SELECT id FROM ai_reservations WHERE created_at <= ?1")?;
            let rows = st.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for id in &ids {
            Self::refund_in_tx(tx, id)?;
            eprintln!("ct-cp ai_usage: expired AI reservation {id} refunded in full (settlement never arrived)");
        }
        Ok(ids.len())
    }

    #[allow(clippy::type_complexity)]
    fn take_reservation(tx: &rusqlite::Transaction, id: &str) -> Result<Option<(Vec<u8>, i64, i64, i64)>, LedgerOpError> {
        let row = tx
            .query_row("SELECT account, reserved, free_req, free_secs FROM ai_reservations WHERE id = ?1", params![id], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            })
            .optional()?;
        if row.is_some() {
            tx.execute("DELETE FROM ai_reservations WHERE id = ?1", params![id])?;
        }
        Ok(row)
    }

    fn refund_in_tx(tx: &rusqlite::Transaction, id: &str) -> Result<bool, LedgerOpError> {
        let Some((account, reserved, free_req, free_secs)) = Self::take_reservation(tx, id)? else {
            return Ok(false);
        };
        tx.execute(
            "UPDATE accounts SET balance = balance + ?1, \
             free_ai_requests_used = MAX(0, free_ai_requests_used - ?2), \
             free_ai_seconds_used = MAX(0, free_ai_seconds_used - ?3) WHERE account = ?4",
            params![reserved, free_req, free_secs, account],
        )?;
        Ok(true)
    }

    /// Shared row fetch for both AI-debit methods: `(balance, blocked, plan, free_ai_requests_used)`.
    fn ai_row(tx: &rusqlite::Transaction, account: &AccountId) -> Result<(i64, bool, Option<String>, u32), LedgerOpError> {
        tx.query_row(
            "SELECT balance, blocked, plan, free_ai_requests_used FROM accounts WHERE account = ?1",
            params![&account.0[..]],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0, r.get(2)?, r.get::<_, i64>(3)?.max(0) as u32)),
        )
        .optional()?
        .ok_or(LedgerOpError::Ledger(LedgerError::UnknownAccount))
    }

    fn check_balance(balance: i64, credits_cost: u64) -> Result<(), LedgerOpError> {
        // A cost above i64::MAX must not wrap negative and pass (the caller then
        // subtracts `credits_cost as i64`, i.e. would ADD to the balance).
        if i64::try_from(credits_cost).map_or(true, |cost| balance < cost) {
            return Err(LedgerOpError::Ledger(LedgerError::InsufficientCredit { balance: balance.max(0) as u64, requested: credits_cost }));
        }
        Ok(())
    }

    /// Readiness probe: can this process actually read its database?
    ///
    /// #541: this used to run `SELECT 1`, which reads no page of the database file at all --
    /// no table, no schema, no disk. SQLite answers it from the expression itself, so it
    /// proved "a connection object exists", never "the database is usable", while `/readyz`
    /// advertised the latter. Demonstrated: with the file's header zeroed (the damage a
    /// failed restore or a bad disk leaves behind), a fresh connection opens fine -- SQLite
    /// opens lazily -- `SELECT 1` still returns Ok, and only a real table read fails with
    /// "file is not a database". The probe reported ready for a database nothing could be
    /// read from.
    ///
    /// Reading from a real table forces at least the schema page off the file, so a
    /// destroyed header, a missing schema and an unreadable file all surface. `LIMIT 1`
    /// keeps it constant-cost: this runs every 15s under the container healthcheck, and a
    /// `count(*)` would be linear in the number of accounts -- a probe that becomes a load
    /// source as the deployment grows.
    ///
    /// What it deliberately does NOT cover: **writability** (a read-only filesystem passes
    /// this), and the reachability of Keycloak. The latter is a decision, not an oversight --
    /// tying readiness to a downstream service turns that service's outage into this one's.
    pub fn ping(&self) -> rusqlite::Result<()> {
        self.conn
            .lock_safe()
            .query_row("SELECT 1 FROM accounts LIMIT 1", [], |_| Ok(()))
            .or_else(|e| match e {
                // An empty `accounts` table is a perfectly ready database -- the read
                // reached the file, which is the whole question. Only a real error is one.
                rusqlite::Error::QueryReturnedNoRows => Ok(()),
                other => Err(other),
            })
    }

    /// Number of open accounts — for the status view (F4.1).
    pub fn account_count(&self) -> rusqlite::Result<i64> {
        self.conn
            .lock_safe()
            .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0))
    }

    /// Whether ANY account is on a paid plan right now -- paid-tier alerting's
    /// qualifier (`StatusResp::has_paid_accounts`). A cheap `EXISTS` rather than
    /// `list_accounts()`, since `/status` reads this on every aggregation.
    pub fn has_paid_accounts(&self) -> rusqlite::Result<bool> {
        self.conn.lock_safe().query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE plan IS NOT NULL)",
            [],
            |r| r.get::<_, i64>(0),
        ).map(|n| n != 0)
    }

    /// Number of confirmed payments — for the status view (F4.1).
    pub fn confirmed_payment_count(&self) -> rusqlite::Result<i64> {
        self.conn
            .lock_safe()
            .query_row("SELECT COUNT(*) FROM payments WHERE confirmed = 1", [], |r| {
                r.get(0)
            })
    }

    /// Current balance, or [`LedgerError::UnknownAccount`].
    pub fn balance(&self, id: &AccountId) -> Result<u64, LedgerOpError> {
        let conn = self.conn.lock_safe();
        Self::balance_of(&conn, id)?
            .map(|b| b as u64)
            .ok_or(LedgerOpError::Ledger(LedgerError::UnknownAccount))
    }

    /// Add prepaid credit (saturating); returns the new balance.
    ///
    /// #442: reads then writes inside a transaction, matching
    /// [`Self::debit_and_record_issuance`]'s established shape -- a second
    /// control-plane process sharing this DB (the self-hostability goal this
    /// crate documents elsewhere) could otherwise interleave its own
    /// read-modify-write between this one's read and write, losing an update.
    /// The app-level `Mutex<Connection>` already excludes that within one
    /// process; this closes the same gap across processes.
    pub fn credit(&self, id: &AccountId, amount: u64) -> Result<u64, LedgerOpError> {
        // #604: same guard as `create_intent`'s own #83 check, mirrored here so this
        // function is self-defending regardless of caller -- see `LedgerError::
        // CreditAmountTooLarge`'s doc for why `amount as i64` below is unsafe unguarded.
        if amount > i64::MAX as u64 {
            return Err(LedgerOpError::Ledger(LedgerError::CreditAmountTooLarge { amount }));
        }
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let bal = Self::balance_of(&tx, id)?.ok_or(LedgerOpError::Ledger(LedgerError::UnknownAccount))?;
        let new = bal.saturating_add(amount as i64);
        tx.execute("UPDATE accounts SET balance = ?1 WHERE account = ?2", params![new, &id.0[..]])?;
        tx.commit()?;
        Ok(new as u64)
    }

    /// Spend credit; fails with [`LedgerError::InsufficientCredit`] and leaves
    /// the balance unchanged when the account cannot cover `amount`. #442: same
    /// transactional shape as [`Self::credit`] -- see its doc for why.
    pub fn debit(&self, id: &AccountId, amount: u64) -> Result<u64, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let (bal, blocked) =
            Self::balance_and_blocked_of(&tx, id)?.ok_or(LedgerOpError::Ledger(LedgerError::UnknownAccount))?;
        // ADR-0025: an admin-blocked account is refused here regardless of
        // balance -- checked before the balance comparison so a blocked-but-funded
        // account gets the same refusal as a blocked-and-broke one, not a
        // misleading InsufficientCredit.
        if blocked {
            return Err(LedgerOpError::Ledger(LedgerError::AccountBlocked));
        }
        let bal_u = bal as u64;
        if bal_u < amount {
            return Err(LedgerOpError::Ledger(LedgerError::InsufficientCredit {
                balance: bal_u,
                requested: amount,
            }));
        }
        let new = bal - amount as i64;
        tx.execute("UPDATE accounts SET balance = ?1 WHERE account = ?2", params![new, &id.0[..]])?;
        tx.commit()?;
        Ok(new as u64)
    }

    /// #272: look up a prior token issuance by its client-supplied idempotency key.
    /// A caller retrying a `/billing/issue` call after a lost response (crash, timeout,
    /// network drop) uses this to get back the SAME already-minted token instead of
    /// [`Self::debit_and_record_issuance`] debiting the account a second time for a
    /// token that was already paid for.
    ///
    /// #440: scoped to `id` -- `idempotency_key` is free-form client input with no
    /// global-uniqueness guarantee (a counter, a copied example value), so without
    /// this check one caller's key colliding with another's would hand back the
    /// OTHER account's already-minted Routing Token, un-debited. A key recorded
    /// under a different account is treated as "no issuance for THIS caller" (the
    /// insert path below then surfaces the real conflict).
    pub fn issuance_for_key(&self, id: &AccountId, idempotency_key: &[u8]) -> rusqlite::Result<Option<[u8; 32]>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT token FROM token_issuances WHERE idempotency_key = ?1 AND account = ?2",
                params![idempotency_key, &id.0[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .and_then(|opt| {
                // #466: was `t.copy_from_slice(&bytes)`, which panics on anything but
                // exactly 32 bytes -- see the identical fix + reasoning on `binding` above.
                opt.map(|bytes| {
                    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Blob,
                            "token_issuances.token is not 32 bytes".into(),
                        )
                    })
                })
                .transpose()
            })
    }

    /// #272: debit `amount` from `id` and durably record the minted `token` against
    /// `idempotency_key` in ONE transaction, so a crash between the two can never
    /// happen -- the debit and the issuance record either both land or neither does.
    /// Pairs with [`Self::issuance_for_key`]: a caller checks that first, and only
    /// calls this when no prior issuance exists for the key.
    pub fn debit_and_record_issuance(
        &self,
        id: &AccountId,
        amount: u64,
        idempotency_key: &[u8],
        token: &[u8; 32],
        now: u64,
    ) -> Result<u64, LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let new = Self::debit_and_record_issuance_in_tx(&tx, id, amount, idempotency_key, token, now)?;
        tx.commit()?;
        Ok(new)
    }

    /// #399: idempotent issuance -- the key lookup, the debit and the issuance record
    /// all happen under ONE connection lock in ONE transaction.
    ///
    /// Callers used to run [`Self::issuance_for_key`] and then
    /// [`Self::debit_and_record_issuance`] as two separately-locked calls. With N
    /// concurrent requests carrying the same key, all N could pass the lookup (nothing
    /// recorded yet) before the first one committed; the first then won the INSERT and
    /// every other one hit the PRIMARY KEY violation, surfacing as
    /// `IdempotencyKeyReused` -> HTTP 409 even though the key belongs to the SAME
    /// account. (No double debit -- the losing transactions rolled back -- but the
    /// contract "a retry gets the same token" was broken.)
    ///
    /// Returns the token to hand back: the already-recorded one (no debit) if THIS
    /// account has an issuance for `idempotency_key`, else `token` after debiting
    /// `amount` and recording it. A key recorded under a DIFFERENT account still
    /// yields `IdempotencyKeyReused` (#440).
    pub fn issue_idempotent(
        &self,
        id: &AccountId,
        amount: u64,
        idempotency_key: &[u8],
        token: &[u8; 32],
        now: u64,
    ) -> Result<[u8; 32], LedgerOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT token FROM token_issuances WHERE idempotency_key = ?1 AND account = ?2",
                params![idempotency_key, &id.0[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(bytes) = existing {
            // Same 32-byte guard as `issuance_for_key` (#466).
            return <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                LedgerOpError::Db(rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    "token_issuances.token is not 32 bytes".into(),
                ))
            });
        }
        Self::debit_and_record_issuance_in_tx(&tx, id, amount, idempotency_key, token, now)?;
        tx.commit()?;
        Ok(*token)
    }

    fn debit_and_record_issuance_in_tx(
        tx: &rusqlite::Transaction<'_>,
        id: &AccountId,
        amount: u64,
        idempotency_key: &[u8],
        token: &[u8; 32],
        now: u64,
    ) -> Result<u64, LedgerOpError> {
        let (bal, blocked) =
            Self::balance_and_blocked_of(tx, id)?.ok_or(LedgerOpError::Ledger(LedgerError::UnknownAccount))?;
        // ADR-0025: same "blocked wins over InsufficientCredit" ordering as `debit`.
        if blocked {
            return Err(LedgerOpError::Ledger(LedgerError::AccountBlocked));
        }
        let bal_u = bal as u64;
        if bal_u < amount {
            return Err(LedgerOpError::Ledger(LedgerError::InsufficientCredit {
                balance: bal_u,
                requested: amount,
            }));
        }
        let new = bal - amount as i64;
        tx.execute("UPDATE accounts SET balance = ?1 WHERE account = ?2", params![new, &id.0[..]])?;
        // #440: idempotency_key is still the table's sole PRIMARY KEY (not
        // (account, idempotency_key) -- that would need a full table rebuild,
        // SQLite has no in-place PK change). issuance_for_key already scopes its
        // lookup to this account, so by the time execution reaches here the
        // caller has confirmed THEIR account has no prior issuance for this key
        // -- a UNIQUE violation now means a DIFFERENT account already used this
        // exact key, a real (if now-caller-visible) conflict rather than a raw
        // DB error.
        tx.execute(
            "INSERT INTO token_issuances (idempotency_key, account, token, price, issued_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![idempotency_key, &id.0[..], &token[..], amount as i64, now as i64],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                LedgerOpError::Ledger(LedgerError::IdempotencyKeyReused)
            }
            _ => LedgerOpError::Db(e),
        })?;
        Ok(new as u64)
    }

    /// Register a payment intent (top-up of `credits` against `account`);
    /// returns an opaque [`PaymentId`]. Unconfirmed until [`Self::confirm_payment`].
    pub fn create_intent(&self, account: &AccountId, credits: u64) -> rusqlite::Result<PaymentId> {
        // #83: SQLite INTEGER is i64. A `credits` above i64::MAX would wrap NEGATIVE
        // via `credits as i64`, and on confirmation add a negative amount and return
        // it `as u64` — turning a balance into ~u64::MAX. Reject the absurd value at
        // creation (a >9.2-quintillion top-up is never legitimate) so no negative
        // credits row can ever exist.
        if credits > i64::MAX as u64 {
            return Err(rusqlite::Error::ToSqlConversionFailure(
                format!("payment credits {credits} exceeds the maximum {}", i64::MAX).into(),
            ));
        }
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        self.conn.lock_safe().execute(
            "INSERT INTO payments (payment, account, credits, confirmed) VALUES (?1, ?2, ?3, 0)",
            params![&bytes[..], &account.0[..], credits as i64],
        )?;
        Ok(PaymentId(bytes))
    }

    /// The owning account and credit amount of a payment intent, `None` if unknown.
    pub fn payment_intent(&self, payment: &PaymentId) -> rusqlite::Result<Option<(AccountId, u64)>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT account, credits FROM payments WHERE payment = ?1",
                params![&payment.0[..]],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
            .map(|(account, credits)| {
                let account = <[u8; 32]>::try_from(account.as_slice()).map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, "payments.account is not 32 bytes".into())
                })?;
                Ok((AccountId(account), credits.max(0) as u64))
            })
            .transpose()
    }

    /// Confirm a payment and credit the account, atomically. Idempotent: a
    /// second confirmation returns [`PaymentError::AlreadyConfirmed`] and does
    /// not credit again. Returns the new balance.
    pub fn confirm_payment(&self, payment: &PaymentId) -> Result<u64, PaymentOpError> {
        let mut guard = self.conn.lock_safe();
        let tx = write_tx(&mut guard)?;
        let row: Option<(Vec<u8>, i64, i64)> = tx
            .query_row(
                "SELECT account, credits, confirmed FROM payments WHERE payment = ?1",
                params![&payment.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (account, credits, confirmed) =
            row.ok_or(PaymentOpError::Payment(PaymentError::UnknownPayment))?;
        if confirmed != 0 {
            return Err(PaymentOpError::Payment(PaymentError::AlreadyConfirmed));
        }
        // #83 defence in depth: never credit a negative amount (create_intent now
        // prevents them, but a legacy/corrupt row must not corrupt a balance).
        if credits < 0 {
            return Err(PaymentOpError::Db(rusqlite::Error::IntegralValueOutOfRange(
                1, credits,
            )));
        }
        let bal: i64 = tx
            .query_row(
                "SELECT balance FROM accounts WHERE account = ?1",
                params![&account[..]],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(PaymentOpError::Payment(PaymentError::Ledger(
                LedgerError::UnknownAccount,
            )))?;
        let new_balance = bal.saturating_add(credits);
        tx.execute(
            "UPDATE accounts SET balance = ?1 WHERE account = ?2",
            params![new_balance, &account[..]],
        )?;
        tx.execute(
            "UPDATE payments SET confirmed = 1 WHERE payment = ?1",
            params![&payment.0[..]],
        )?;
        tx.commit()?;
        Ok(new_balance as u64)
    }
}

/// How a self-service tunnel create resolved (#432 atomic gate + the 15.08.
/// hostname-collision fix): the three answers need three different HTTP shapes
/// (created / quota exceeded / name already taken).
#[derive(Debug)]
pub enum CreateTunnelOutcome {
    Created(SubjectTunnel),
    OverLimit,
    HostnameTaken,
    /// ADR-0030: the hostname, or its key origin, collides with a name of another account, or
    /// a web application host cannot have a key origin. Carries the reason for the caller.
    HostnameRefused(String),
}

/// How [`SqliteTunnelStore::add_key_host`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum AddKeyHost {
    /// The key origin (this name) was claimed now.
    Added(String),
    /// The tunnel already had it (this name); nothing written.
    AlreadyHad(String),
    /// No such tunnel, or not the caller's.
    NotFound,
    /// It cannot have one (the reason).
    Refused(String),
}

/// How [`SqliteTunnelStore::transfer_tunnel`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum TransferTunnelOutcome {
    /// Ownership moved `from_subject` -> `to_subject` in one transaction.
    Transferred(TransferReport),
    /// Idempotent re-run: the tunnel is already owned by `to_subject`. Nothing written.
    AlreadyOwnedByTarget(SubjectTunnel),
    /// No tunnel with that id.
    NotFound,
    /// The tunnel exists but its current owner is not `from_subject` (and not the
    /// target either). Nothing written. The actual owner is deliberately not returned.
    OwnerMismatch,
    /// The `target_exists` check, evaluated inside the transaction, said the target
    /// account does not exist. Nothing written.
    TargetMissing,
    /// ADR-0030: the move would split a web application host from its key origin (or an
    /// ordinary `x` / `x-keys` pair) between two accounts. Nothing written.
    PairConflict,
}

/// What a successful [`SqliteTunnelStore::transfer_tunnel`] changed.
#[derive(Debug, PartialEq, Eq)]
pub struct TransferReport {
    /// The tunnel after the transfer (hostname and routing token unchanged).
    pub tunnel: SubjectTunnel,
    /// The old owner's topology link that was cleared (the topology stays with the old
    /// owner), if the tunnel had one.
    pub cleared_topology_id: Option<String>,
    /// How many tunnels `to_subject` owns after the transfer (the target's limit is
    /// deliberately NOT enforced for an admin transfer; callers may surface this).
    pub target_owned_after: u32,
}

/// How [`SqliteChannelStore::transfer_channel`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum TransferChannelOutcome {
    /// Ownership moved `from_subject` -> `to_subject` in one transaction.
    Transferred(ChannelTransferReport),
    /// Idempotent re-run: the channel is already owned by `to_subject`. Nothing written.
    AlreadyOwnedByTarget,
    /// No channel with that id.
    NotFound,
    /// The channel exists but its current owner is neither `from_subject` nor the
    /// target. Nothing written. The actual owner is deliberately not returned.
    OwnerMismatch,
    /// The `target_exists` check, evaluated inside the transaction, said the target
    /// account does not exist. Nothing written.
    TargetMissing,
}

/// What a successful [`SqliteChannelStore::transfer_channel`] changed.
#[derive(Debug, PartialEq, Eq)]
pub struct ChannelTransferReport {
    /// Members of the channel (unchanged by the transfer; reported as evidence).
    pub member_count: u32,
    /// Channels `to_subject` owns after the transfer (the target's `max_channels` is
    /// deliberately NOT enforced for an admin transfer).
    pub target_owned_after: u32,
}

/// Kinds of [`SqliteTunnelStore::queue_edge_push`] entries.
pub const EDGE_PUSH_REVOKE: &str = "revoke";
pub const EDGE_PUSH_ACCESS: &str = "access";

/// One undelivered edge push (see [`SqliteTunnelStore::due_edge_pushes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEdgePush {
    pub kind: String,
    pub routing_token: String,
    pub tunnel_id: String,
    pub attempts: u32,
}

/// How a `*_capped` list insert resolved (login allow-list, channel allow-list, grants).
#[derive(Debug, PartialEq, Eq)]
pub enum AddOutcome {
    /// Inserted, or already present (re-adding an existing entry never counts against a cap).
    Added,
    /// The tunnel/channel is unknown or not owned by the caller.
    NotOwner,
    /// A NEW entry would exceed a cap; nothing was written.
    OverLimit,
}

/// How [`SqliteTopologyStore::create_topology_capped`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum TopologyCreate {
    Created,
    /// The id or net uuid is taken (retry with fresh ones).
    Clash,
    OverLimit,
}

/// How [`SqliteChannelStore::register_channels_all_or_nothing`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum RoomRegisterOutcome {
    /// Every channel is registered (new ones inserted, existing ones unchanged).
    Registered,
    /// Channel `index` of the request is owned by another subject; nothing was written.
    OwnedByAnother(usize),
    /// Channel `index` exists under this owner with a different operator; nothing was written.
    OperatorMismatch(usize),
    /// The NEW channels of the request would take the owner over the cap; nothing was written.
    OverLimit,
}

/// How [`SqliteChannelStore::register_channel_if_under_owned_limit`] resolved.
#[derive(Debug, PartialEq, Eq)]
pub enum RegisterChannelOutcome {
    /// A genuinely NEW channel row was inserted.
    Registered,
    /// #747: the channel already exists under this owner with the SAME operator --
    /// an idempotent re-run; nothing was written.
    Unchanged,
    /// #747: the channel already existed under this owner with a DIFFERENT operator
    /// and the caller explicitly opted in (`allow_rekey`) -- the operator was rotated.
    /// `previous` is the key it replaced (for the audit row); every grant signed by
    /// it stops verifying from now on.
    Rekeyed { previous: [u8; 32] },
    /// #747: the channel already exists under this owner with a DIFFERENT operator
    /// and the caller did NOT opt in -- refused; nothing was written.
    OperatorMismatch,
    OwnedByAnother,
    OverLimit,
}

impl CreateTunnelOutcome {
    /// The created tunnel, or `None` when the create was refused. Keeps call sites that
    /// legitimately expect success (tests with a known-free hostname) readable without
    /// re-matching the whole enum -- and, unlike a second "just insert it" constructor,
    /// leaves no path that can produce a duplicate (#545).
    pub fn created(self) -> Option<SubjectTunnel> {
        match self {
            Self::Created(t) => Some(t),
            _ => None,
        }
    }
}

/// One tunnel owned by a customer, as shown in the portal listing (#27). Holds
/// **no secret**: the routing token and capability are minted and shown once at
/// creation (a later sub-packet) and never persisted here, so listing a tunnel
/// can never leak credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectTunnel {
    /// Opaque per-tunnel id (not a secret) used to address it for revoke.
    pub id: String,
    /// Customer-chosen display name.
    pub name: String,
    /// Optional Browser-Plane hostname (#23) this tunnel serves.
    pub hostname: Option<String>,
    /// Unix seconds at creation.
    pub created_at: i64,
    /// Hex routing token the tunnel's agent registers under at the edge. Held
    /// **server-side only** — never rendered in a listing — so a revocation can
    /// invalidate the live registration (#27 RB1). It is a routing identifier,
    /// not the Noise capability (which is still never persisted).
    pub routing_token: String,
}

/// One row of `disabled_hostnames` (ADR-0025) -- the admin console's own
/// listing of what it has blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledHostnameRow {
    pub hostname: String,
    pub disabled_by: String,
    pub disabled_at: i64,
}

/// Rot/Gelb/Grün certificate-tier state for one hostname (#233 admission
/// queue broker). See [`SqliteTunnelStore::cert_admission_for_hostname`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertAdmission {
    /// `"rot"` (not yet reachable) | `"gelb"` (live via the shared wildcard
    /// cert, queued for its own) | `"gruen"` (own real cert issued).
    pub status: String,
    /// The CA (`ct_common::acme_ca::CaProfile::name`) this hostname's own
    /// certificate is/will be issued through. Set once, at first claim offer,
    /// and never rewritten afterward — every renewal reuses it.
    pub assigned_ca: Option<String>,
    /// `"none"` | `"offered"` (a 48h claim window is open) | `"lapsed"`
    /// (window expired unclaimed; awaiting an explicit customer re-request).
    pub claim_state: String,
    /// Unix seconds the current claim offer expires, if `claim_state=="offered"`.
    pub claim_deadline: Option<i64>,
    /// Position in the Gelb queue (0 = next), or `None` once a claim has been
    /// offered or the hostname is already `gruen`.
    pub queue_position: Option<i64>,
    /// CADS-Tunnel#758: the owner has opted out of ever being offered a claim
    /// window -- excluded from [`SqliteTunnelStore::gelb_queue_fifo`], and
    /// [`SqliteTunnelStore::lapse_expired_claims`] parks it (no fresh
    /// `queued_at`) instead of auto-requeueing it, on every expiry.
    pub cert_claim_opt_out: bool,
}

impl CertAdmission {
    /// Whether this hostname may have a real certificate issued for it right
    /// now: either it already has one (`gruen`, forever -- renewals must
    /// never be blocked by this), or it currently holds an unexpired claim
    /// offer. Shared by [`crate::acme_broker`]'s admission-poll response AND
    /// [`crate::dns01_challenge`]'s publish gate (#233 follow-up) — the
    /// SAME check must answer both "what does the agent's poll say" and "may
    /// the DNS-01 challenge actually be published", or a customer running
    /// their own ACME client directly against the publish endpoint (proven
    /// ownership of their own hostname, but bypassing `ct-agent`'s admission
    /// poll entirely) could issue a real certificate outside the queue,
    /// consuming the operator's shared rate-limit budget unpaced.
    pub fn may_issue_now(&self, now: i64) -> bool {
        self.status == "gruen" || (self.claim_state == "offered" && self.claim_deadline.is_some_and(|d| now < d))
    }
}

/// Why a tunnel-grant operation failed: the caller is not the tunnel's owner, or
/// the database errored (#29).
#[derive(Debug)]
pub enum GrantError {
    /// The caller does not own the tunnel (or it does not exist) — only the
    /// owner may manage its grants.
    NotOwner,
    /// The underlying database operation failed.
    Db(rusqlite::Error),
}

impl std::fmt::Display for GrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantError::NotOwner => write!(f, "not the tunnel owner"),
            GrantError::Db(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for GrantError {}

impl From<rusqlite::Error> for GrantError {
    fn from(e: rusqlite::Error) -> Self {
        GrantError::Db(e)
    }
}

/// #781: one tunnel's cached last bridge probe (see
/// [`SqliteTunnelStore::record_bridge_probe`]). Either half may be absent -- only the
/// tool that was actually called fills its half -- but `probed_at` is always the newer
/// of the two calls.
#[derive(Debug, Clone, PartialEq)]
pub struct BridgeProbe {
    /// `bridge/status`'s `version` string, as the agent reported it.
    pub agent_version: Option<String>,
    /// `bridge/config`'s readiness flags, restricted to the keys [`probe_from_result`]
    /// allows -- always a JSON object when `Some`.
    pub readiness: Option<serde_json::Value>,
    /// Unix seconds of the newest recorded probe.
    pub probed_at: i64,
}

/// #781: what one successful bridge call contributes to the probe cache.
#[derive(Debug, Clone, PartialEq)]
pub enum ProbeUpdate {
    /// `bridge/status` -> the agent's own version string.
    Version(String),
    /// `bridge/config` -> the readiness flags, already filtered to the allowed keys.
    Readiness(serde_json::Map<String, serde_json::Value>),
}

/// #781: cap on any single cached string (the agent's reply is untrusted output; a
/// version or a readiness value is never legitimately longer than this).
const PROBE_STRING_MAX_CHARS: usize = 64;

/// #781: whether a `bridge/config` key names a readiness flag the fleet page may cache.
/// Deliberately an allow-list by shape (`*_configured`, `*_available`, `*_disabled`) plus
/// the two named keys, so an agent that adds new flags of the same shape is picked up
/// while anything else in the reply (paths, URLs, tool lists, future secrets) never is.
fn is_readiness_key(key: &str) -> bool {
    key.ends_with("_configured")
        || key.ends_with("_available")
        || key.ends_with("_disabled")
        || key == "oidc_credential"
        || key == "role"
}

/// #781: the cacheable part of one successful bridge call's `result`, or `None` when
/// the tool is not one the cache tracks or the reply lacks the expected shape.
/// `bridge/status` needs a string `version`; `bridge/config` needs an object, of which
/// only boolean/string fields under [`is_readiness_key`] survive (strings capped to
/// [`PROBE_STRING_MAX_CHARS`]) -- an object with none of them still records an empty
/// readiness set, which the page reads as "all ok" (nothing reported false).
pub fn probe_from_result(tool: &str, result: &serde_json::Value) -> Option<ProbeUpdate> {
    let cap = |s: &str| s.chars().take(PROBE_STRING_MAX_CHARS).collect::<String>();
    match tool {
        "bridge/status" => {
            let version = result.get("version")?.as_str()?.trim();
            if version.is_empty() {
                return None;
            }
            Some(ProbeUpdate::Version(cap(version)))
        }
        "bridge/config" => {
            let readiness = result
                .as_object()?
                .iter()
                .filter(|(k, _)| is_readiness_key(k))
                .filter_map(|(k, v)| match v {
                    serde_json::Value::Bool(_) => Some((k.clone(), v.clone())),
                    serde_json::Value::String(s) => Some((k.clone(), serde_json::Value::String(cap(s)))),
                    _ => None,
                })
                .collect();
            Some(ProbeUpdate::Readiness(readiness))
        }
        _ => None,
    }
}

/// scimbe/ct-agent#524: one tunnel's bound agent key (see `agent_key_bindings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKeyRow {
    pub tunnel_id: String,
    /// The bound key; `None` for a tunnel that was reset, transferred or quarantined before any key
    /// was bound.
    pub pubkey: Option<[u8; 32]>,
    pub first_bound_at: u64,
    pub last_issued_at: u64,
    pub floor: u64,
    /// The change number at which `floor` was last set.
    pub floor_seq: u64,
    /// The id of the last change of this key state (see `agent_key_changes`).
    pub change_id: Option<[u8; 16]>,
    /// After a reset (or a transfer, or a restore): a new key needs the owner's one-time code, and
    /// the key that was bound before is burned for this tunnel.
    pub needs_code: bool,
    /// Unix seconds until which the code that was issued works; 0 when none is outstanding.
    pub code_expires: u64,
}

/// What an enrolment did ([`SqliteTunnelStore::agent_key_bind`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentKeyBind {
    /// No key was bound: this one is now (the first key wins).
    Created,
    /// The bound key asked again: a fresh binding for it.
    Renewed,
    /// The bound key was replaced, with the owner's one-time code after a reset or with the old
    /// key's consent.
    Rotated { by_owner_reset: bool, replaced: Option<[u8; 32]> },
    /// Not allowed, or no such live tunnel -- the caller must not learn which.
    Refused,
}

/// What [`SqliteTunnelStore::agent_key_reconcile_edge`] did after finding the database behind an edge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentKeyRestore {
    /// Tunnels whose key was reset, rotated or transferred after the restored copy was taken.
    pub changed_after_copy: usize,
    /// Tunnels without a key row that may have been bound after the copy.
    pub unbound_in_copy: usize,
}

/// How long a reset code works.
pub const AGENT_KEY_RESET_CODE_TTL_SECS: u64 = 24 * 3600;

pub use ct_common::agent_binding::normalize_reset_code;

/// What is stored of a reset code: bound to the tunnel, never the code itself.
pub fn reset_code_hash(tunnel_id: &str, code: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ct-agent-reset-code:v1");
    h.update((tunnel_id.len() as u32).to_be_bytes());
    h.update(tunnel_id.as_bytes());
    h.update(normalize_reset_code(code).as_bytes());
    h.finalize().into()
}

fn agent_key_row_in(conn: &Connection, tunnel_id: &str) -> rusqlite::Result<Option<AgentKeyRow>> {
    conn.query_row(
        "SELECT tunnel_id, pubkey, first_bound_at, last_issued_at, floor, needs_code, code_expires, floor_seq, change_id
         FROM agent_key_bindings WHERE tunnel_id = ?1",
        params![tunnel_id],
        |r| {
            let raw: Option<Vec<u8>> = r.get(1)?;
            let pubkey = match raw {
                None => None,
                Some(v) => Some(
                    <[u8; 32]>::try_from(v)
                        .map_err(|_| rusqlite::Error::InvalidColumnType(1, "pubkey".into(), rusqlite::types::Type::Blob))?,
                ),
            };
            Ok(AgentKeyRow {
                tunnel_id: r.get(0)?,
                pubkey,
                first_bound_at: r.get::<_, i64>(2)? as u64,
                last_issued_at: r.get::<_, i64>(3)? as u64,
                floor: r.get::<_, i64>(4)? as u64,
                needs_code: r.get::<_, i64>(5)? != 0,
                code_expires: r.get::<_, i64>(6)? as u64,
                floor_seq: r.get::<_, i64>(7)? as u64,
                change_id: r.get::<_, Option<Vec<u8>>>(8)?.and_then(|v| <[u8; 16]>::try_from(v).ok()),
            })
        },
    )
    .optional()
}

fn agent_key_bump_generation(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO agent_key_meta (k, v) VALUES ('generation', 1) ON CONFLICT(k) DO UPDATE SET v = v + 1",
        [],
    )?;
    Ok(())
}

/// Record a change of the tunnel's key state: stamp the row with the current change number (call
/// right after bumping it) and a fresh random change id, and remember the id.
fn agent_key_stamp_floor_seq(conn: &Connection, tunnel_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE agent_key_bindings
         SET floor_seq = (SELECT v FROM agent_key_meta WHERE k = 'generation'), change_id = randomblob(16)
         WHERE tunnel_id = ?1",
        params![tunnel_id],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO agent_key_changes (change_id, tunnel_id, seq)
         SELECT change_id, tunnel_id, floor_seq FROM agent_key_bindings WHERE tunnel_id = ?1 AND change_id IS NOT NULL",
        params![tunnel_id],
    )?;
    Ok(())
}

fn agent_key_code_valid_in(conn: &Connection, tunnel_id: &str, code: &str, now: u64) -> rusqlite::Result<bool> {
    let row: Option<(Option<Vec<u8>>, i64)> = conn
        .query_row(
            "SELECT code_hash, code_expires FROM agent_key_bindings WHERE tunnel_id = ?1 AND needs_code = 1",
            params![tunnel_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(stored), expires)) = row else {
        return Ok(false);
    };
    let given = reset_code_hash(tunnel_id, code);
    // Compared in constant time and always, so the answer does not depend on how much matched.
    let same = stored.len() == 32 && ct_common::ct::eq(&stored, &given);
    Ok(same && now < expires as u64)
}

/// Burn the bound key of `tunnel_id` (it may never be bound again), raise the floor to `now` and
/// require the owner's code for the next key. `code` is the hash of the code just issued, if any.
/// Creates the row when the tunnel had none (a never-bound tunnel is not left to the first comer
/// after a reset or a transfer). Returns what was bound before.
fn agent_key_burn_in(
    conn: &Connection,
    tunnel_id: &str,
    now: u64,
    code: Option<([u8; 32], u64)>,
) -> rusqlite::Result<Option<AgentKeyRow>> {
    let before = agent_key_row_in(conn, tunnel_id)?;
    if let Some(key) = before.as_ref().and_then(|r| r.pubkey) {
        conn.execute(
            "INSERT OR IGNORE INTO agent_key_burned (tunnel_id, pubkey, burned_at) VALUES (?1, ?2, ?3)",
            params![tunnel_id, &key[..], now as i64],
        )?;
    }
    let (hash, expires): (Option<Vec<u8>>, i64) = match code {
        Some((h, exp)) => (Some(h.to_vec()), exp as i64),
        None => (None, 0),
    };
    if before.is_some() {
        conn.execute(
            "UPDATE agent_key_bindings
             SET floor = MAX(floor, ?2), needs_code = 1, code_hash = ?3, code_expires = ?4
             WHERE tunnel_id = ?1",
            params![tunnel_id, now as i64, hash, expires],
        )?;
    } else {
        conn.execute(
            "INSERT INTO agent_key_bindings
                 (tunnel_id, pubkey, first_bound_at, last_issued_at, floor, needs_code, code_hash, code_expires)
             VALUES (?1, NULL, 0, 0, ?2, 1, ?3, ?4)",
            params![tunnel_id, now as i64, hash, expires],
        )?;
    }
    agent_key_bump_generation(conn)?;
    agent_key_stamp_floor_seq(conn, tunnel_id)?;
    Ok(before)
}

/// SQLite-backed per-subject tunnel store (#27): a customer creates, lists and
/// revokes their **own** tunnels. Every operation is scoped by `subject` (from
/// the verified token), so one customer can never see or revoke another's tunnel.
///
/// It also holds per-tunnel access **grants** (#29): the owner shares a tunnel
/// with other subjects, and [`is_authorized`](Self::is_authorized) answers
/// whether a subject may use it.
///
/// #344: this store is one of two (so far) with a connection **pool**
/// (`readers`) alongside its dedicated single writer connection, instead of
/// every operation sharing one `Mutex<Connection>` like the other Sqlite*
/// stores in this file still do. It was picked as the first slice because its
/// own hottest path (`/portal/tunnels` -> [`list_authorized_for_subject`] +
/// per-row [`cert_admission_for_hostname`], the finding's own cited example)
/// is genuinely read-heavy, and its WAL journal mode ([`open_tuned`]) already
/// supports concurrent readers at the SQLite engine level -- the old
/// `Mutex<Connection>` was the only thing serializing them anyway.
///
/// This store is **not** read-only, though (`create`/`revoke`/`grant`/the
/// Rot-Gelb-Grün admission-queue transitions all write), so pooling every
/// method would let previously-impossible concurrent writers race for
/// SQLite's single engine-level write lock, with only the 5s `busy_timeout`
/// standing between that race and a real `SQLITE_BUSY` surfacing to a caller
/// (see `open_tuned`'s doc: today the app-level `Mutex` makes that timeout
/// decorative, since this process never contends with itself). Rather than
/// prove that's safe under contention, every WRITE method keeps going through
/// `writer` -- the exact same single dedicated connection, same lock, same
/// full serialization as every other store's `conn` field today. Only the
/// READ-only methods (see [`Self::read`]) take a connection from `readers`
/// instead, so this migration changes nothing about write behavior and only
/// parallelizes what WAL already allowed to run concurrently at the engine
/// level. `r2d2`/`r2d2_sqlite` has no separate "pooled reads, one writer"
/// primitive -- `SqliteConnectionManager` just manages homogeneous pooled
/// connections -- so this hybrid is hand-rolled at the store level instead.
pub struct SqliteTunnelStore {
    /// The one connection every WRITE method uses, unchanged from before this
    /// migration (see the struct doc above for why writes stay serialized).
    writer: Mutex<Connection>,
    /// Extra read-only connections for every READ-only method (see
    /// [`Self::read`]). `None` for an in-memory store: a `:memory:` database is
    /// private to the `Connection` that opened it, so a second pooled
    /// connection would see an empty, disconnected database rather than a
    /// shared one (SQLite's shared-cache URI mode could fix this, but
    /// `open_in_memory` is test/stateless-run-only, so it isn't worth the
    /// complexity -- reads there just fall back to `writer`, exactly like
    /// before this migration).
    readers: Option<r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>>,
}

impl SqliteTunnelStore {
    /// Open (creating if needed) a durable store at `path` on a tuned WAL
    /// connection, plus a pool of extra read-only connections to the same file
    /// (#344; see the struct doc). Hand-written rather than
    /// [`sqlite_store_ctors!`] because that macro's `open`/`open_in_memory` pair
    /// is deliberately identical modulo `Connection::open` vs `open_in_memory`
    /// -- this store's `open` does genuinely more (builds the pool too), and
    /// its `open_in_memory` deliberately does NOT (see `readers`' doc), so the
    /// two are no longer simple twins of each other.
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut store = Self::from_connection(open_tuned(path)?)?;
        store.readers = Some(reader_pool(path));
        Ok(store)
    }

    /// Open an ephemeral in-memory store (for tests / stateless runs). No
    /// reader pool (#344; see the struct doc) -- every method, read or write,
    /// goes through `writer`, exactly like before this migration.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// A connection for a READ-only method (#344). Prefers a pooled reader
    /// connection when one exists (a file-backed store, concurrent with other
    /// readers at the SQLite/WAL engine level); falls back to `writer` for an
    /// in-memory store (no pool -- see `readers`' doc) or if the pool is
    /// transiently exhausted/unavailable (never a hard failure: a read simply
    /// degrades to the same serialized-but-correct path every method used
    /// before this migration, rather than surfacing a pool error to the
    /// caller).
    fn read(&self) -> ReadConn<'_> {
        match self.readers.as_ref().and_then(|pool| pool.get().ok()) {
            Some(pooled) => ReadConn::Pooled(pooled),
            None => ReadConn::Direct(self.writer.lock_safe()),
        }
    }

    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS subject_tunnels (
                 id            TEXT PRIMARY KEY,
                 subject       TEXT NOT NULL,
                 name          TEXT NOT NULL,
                 hostname      TEXT,
                 created_at    INTEGER NOT NULL,
                 routing_token TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_subject_tunnels_subject
                 ON subject_tunnels (subject);
             CREATE TABLE IF NOT EXISTS tunnel_grants (
                 tunnel_id TEXT NOT NULL,
                 grantee   TEXT NOT NULL,
                 PRIMARY KEY (tunnel_id, grantee)
             );
             -- #463: PRIMARY KEY (tunnel_id, grantee) only helps queries constraining
             -- the leading column; every /portal/tunnels page load filters on grantee
             -- alone.
             CREATE INDEX IF NOT EXISTS idx_tunnel_grants_grantee
                 ON tunnel_grants (grantee);",
        )?;
        // #44: subject_tunnels gained `hostname` (#23) and `routing_token` (#27)
        // after its first release; add them to any pre-existing DB so schema-adding
        // upgrades don't 500 on a persistent self-host volume.
        ensure_column(&conn, "subject_tunnels", "hostname", "TEXT")?;
        ensure_column(
            &conn,
            "subject_tunnels",
            "routing_token",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        // #233: Rot/Gelb/Grün certificate-tier state (the admission-queue
        // broker). `status` starts `'rot'` for every existing row on upgrade --
        // correct, since a pre-existing hostname already has its own real cert
        // (today's only path); the one-time backfill to `'gruen'` for already-
        // live hostnames is a deliberate manual operator step (see the plan),
        // not automated here, so it is never silently assumed.
        ensure_column(&conn, "subject_tunnels", "status", "TEXT NOT NULL DEFAULT 'rot'")?;
        ensure_column(&conn, "subject_tunnels", "assigned_ca", "TEXT")?;
        ensure_column(&conn, "subject_tunnels", "queued_at", "INTEGER")?;
        ensure_column(&conn, "subject_tunnels", "claim_state", "TEXT NOT NULL DEFAULT 'none'")?;
        ensure_column(&conn, "subject_tunnels", "claim_offered_at", "INTEGER")?;
        ensure_column(&conn, "subject_tunnels", "claim_deadline", "INTEGER")?;
        // #264: set alongside the Gruen transition, cleared once the edge confirms
        // (or is believed to confirm) the channel_tier=gelb=false revert push --
        // see record_issuance_complete / pending_revert_hostnames / clear_pending_revert.
        ensure_column(&conn, "subject_tunnels", "pending_revert", "INTEGER NOT NULL DEFAULT 0")?;
        // Browser-Plane login gate (#382-follow): off by default for every existing
        // tunnel on upgrade -- enabling it is always an explicit owner action
        // (`set_require_login`), never silently turned on by this migration.
        ensure_column(&conn, "subject_tunnels", "require_login", "INTEGER NOT NULL DEFAULT 0")?;
        // #501: self-service complement to the strict allow-list -- when set (and
        // require_login is on), ANY successfully authenticated account passes the gate;
        // the allow-list is ignored while this is on. Off by default for every existing
        // tunnel on upgrade, same explicit-owner-action-only posture as require_login.
        ensure_column(&conn, "subject_tunnels", "allow_any_login", "INTEGER NOT NULL DEFAULT 0")?;
        // CADS-Tunnel#758: an owner-opt-out from the Gelb claim/lapse cycle -- "I'm
        // intentionally staying on the shared wildcard cert, stop offering me a 48h
        // window I was never going to claim." Off by default for every existing tunnel
        // on upgrade, same explicit-owner-action-only posture as require_login above.
        // Available to every plan (not gated the way tunnel-sharing is) -- this is a
        // load-reduction knob for the operator's own queue, not a paid feature.
        ensure_column(&conn, "subject_tunnels", "cert_claim_opt_out", "INTEGER NOT NULL DEFAULT 0")?;
        // #517 V3 (traffic offload, slice 2): direct-serving state per tunnel.
        // `direct_endpoint` is the agent-advertised "ip:port" a reachable Green-tier
        // agent serves browsers on directly; `direct_enabled` is the OWNER's opt-in
        // switch (off by default -- direct serving is never turned on silently);
        // `direct_advertised` + `direct_failures` are the live probe state the
        // `direct_serving::fold_probe` hysteresis machine drives, persisted so a CP
        // restart resumes mid-hysteresis instead of re-flapping a live DNS record;
        // `direct_probed_at` is the last probe's unix seconds. All off/NULL/0 by
        // default for every existing tunnel on upgrade.
        ensure_column(&conn, "subject_tunnels", "direct_endpoint", "TEXT")?;
        ensure_column(&conn, "subject_tunnels", "direct_enabled", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "subject_tunnels", "direct_advertised", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "subject_tunnels", "direct_failures", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "subject_tunnels", "direct_probed_at", "INTEGER")?;
        // Topology link: the owner's own framing (agent channels build a topology,
        // a tunnel gives Browser-Plane access into it) -- an OPTIONAL association
        // to one of the owner's own `topologies` rows, set via `set_topology_link`
        // and cross-checked there against topology ownership (this store has no
        // visibility into `SqliteTopologyStore`). NULL for every existing tunnel
        // on upgrade -- linking is always an explicit owner action.
        ensure_column(&conn, "subject_tunnels", "topology_id", "TEXT")?;
        // Agent bridges (2026-09-01, llm2 proposal Phase 4; redesigned same night after
        // the original `ct-agent channel rest-server` mechanism this column's name still
        // references was removed for a real crash bug -- see the Agent-bridges-v2 plan):
        // whether this tunnel's owner has opted the tunnel's agent into portal-mediated
        // remote control, and if so whether the discovery listing should treat it as a
        // durable directory entry ("permanent" -- listed even while the tunnel is
        // disconnected) or a purely session-scoped one ("ephemeral" -- listed only while
        // [`Self::rest_bridge_mode`]'s caller can also observe the tunnel as currently
        // connected; that liveness check lives in portal_api, this store has no notion of
        // live connection state). `'off'` for every existing tunnel on upgrade -- enabling
        // it is always an explicit owner action, same posture as
        // `require_login`/`allow_any_login` above. Column name kept as-is (not worth a
        // migration for a naming-only concern) even though the mechanism it now enables is
        // `channel/grant` + the bridge tool tranche, not the removed local REST listener.
        ensure_column(&conn, "subject_tunnels", "rest_bridge_mode", "TEXT NOT NULL DEFAULT 'off'")?;
        // The SignedChannelGrant (hex-encoded) admitting the deployment's one shared
        // bridge Noise identity into THIS tunnel's channel -- minted by calling the
        // tunnel's own agent's `channel/grant` tool when the owner enables the bridge
        // (Agent-bridges-v2 plan, Decisions §2: one shared bridge identity, not
        // per-account/per-tunnel -- only the grant admitting it varies per tunnel). NULL
        // until enabled, and cleared back to NULL whenever `rest_bridge_mode` returns to
        // `'off'` or the stored grant expires -- a stale grant left behind after disabling
        // would otherwise silently keep the shared bridge identity admitted to a channel
        // the owner believes they revoked access to.
        ensure_column(&conn, "subject_tunnels", "bridge_grant", "TEXT")?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_subject_tunnels_status_queued
                 ON subject_tunnels (status, queued_at);
             -- #291: routing_token_for_hostname/cert_admission_for_hostname both query
             -- by hostname, but no index covered it -- a full-table scan per lookup,
             -- on the admission sweep's hot per-hostname poll path. Placed here (after
             -- the `hostname` ensure_column above) rather than alongside the table's own
             -- CREATE, so it's safe to add regardless of whether this DB predates #44's
             -- hostname column.
             CREATE INDEX IF NOT EXISTS idx_subject_tunnels_hostname
                 ON subject_tunnels (hostname);
             CREATE TABLE IF NOT EXISTS acme_issuance_log (
                 id        INTEGER PRIMARY KEY AUTOINCREMENT,
                 ca        TEXT NOT NULL,
                 domain    TEXT NOT NULL,
                 hostname  TEXT NOT NULL,
                 issued_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_acme_issuance_log_ca_domain_time
                 ON acme_issuance_log (ca, domain, issued_at);
             CREATE TABLE IF NOT EXISTS revoked_tokens (
                 token      TEXT PRIMARY KEY,
                 revoked_at INTEGER NOT NULL
             );
             -- scimbe/ct-agent#524: the agent key bound to a tunnel's routing token. One row per
             -- tunnel (so deleting the tunnel ends the binding), the first key to enrol wins.
             -- `floor` is the second of the last reset or key change: the edges refuse bindings
             -- issued at or before it. `needs_code` is set by an owner's reset, a transfer or a
             -- restore: the next key needs the one-time code whose hash is `code_hash` (valid until
             -- `code_expires`); a cancelled or expired code does not unset it.
             CREATE TABLE IF NOT EXISTS agent_key_bindings (
                 tunnel_id      TEXT PRIMARY KEY,
                 pubkey         BLOB,
                 first_bound_at INTEGER NOT NULL,
                 last_issued_at INTEGER NOT NULL,
                 floor          INTEGER NOT NULL DEFAULT 0,
                 -- the change number (`generation`) at which `floor` was last set: it is what the
                 -- floor note the edges hold says, and how a replayed older note is told apart
                 floor_seq      INTEGER NOT NULL DEFAULT 0,
                 -- the id of the last change of this row's key state (see `agent_key_changes`)
                 change_id      BLOB,
                 needs_code     INTEGER NOT NULL DEFAULT 0,
                 code_hash      BLOB,
                 code_expires   INTEGER NOT NULL DEFAULT 0
             );
             -- Keys that were bound to a tunnel and replaced or reset away: never again.
             CREATE TABLE IF NOT EXISTS agent_key_burned (
                 tunnel_id TEXT NOT NULL,
                 pubkey    BLOB NOT NULL,
                 burned_at INTEGER NOT NULL,
                 PRIMARY KEY (tunnel_id, pubkey)
             );
             -- `generation` counts every change of the above; an edge that has seen a higher one
             -- than this database holds tells it was restored from an older copy.
             CREATE TABLE IF NOT EXISTS agent_key_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
             -- The random id of this database, kept by every copy of it: an edge that reports a
             -- change number of THIS id above ours proves a restore; another id is another
             -- installation.
             -- `note_seed` is the seed of the key pair that signs the notes the edges hold: it lives
             -- in the database, so a restore brings it back and notes survive a change of the issuer key.
             CREATE TABLE IF NOT EXISTS agent_key_db (id BLOB NOT NULL, note_seed BLOB NOT NULL);
             INSERT INTO agent_key_db (id, note_seed)
                 SELECT randomblob(16), randomblob(32) WHERE NOT EXISTS (SELECT 1 FROM agent_key_db);
             -- Every change of a tunnel's key state this database ever made (a first bind, a rotation, a
             -- reset, a transfer, an operator's floor), by a random id that goes into the signed note
             -- the edges hold. A note whose change is not here was made by a database that is not this
             -- one's past -- a restore -- however the counters stand. One row per change.
             CREATE TABLE IF NOT EXISTS agent_key_changes (
                 change_id BLOB PRIMARY KEY,
                 tunnel_id TEXT NOT NULL,
                 seq       INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_agent_key_changes_tunnel ON agent_key_changes (tunnel_id);
             -- The enrolment endpoint is unauthenticated and looks a tunnel up by its token.
             CREATE INDEX IF NOT EXISTS idx_subject_tunnels_routing_token
                 ON subject_tunnels (routing_token);
             -- Pushes to the edge (a revoke, an access window) that did not get through.
             -- One row per (kind, routing token): a newer failure replaces an older one, and
             -- the retry loop re-derives what to send from the current state, so the edge ends
             -- up with the latest state rather than a replay of every step. Removed once the
             -- edge acknowledged it.
             CREATE TABLE IF NOT EXISTS pending_edge_pushes (
                 kind          TEXT NOT NULL,
                 routing_token TEXT NOT NULL,
                 tunnel_id     TEXT NOT NULL,
                 subject       TEXT NOT NULL,
                 created_at    INTEGER NOT NULL,
                 attempts      INTEGER NOT NULL DEFAULT 0,
                 next_attempt  INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (kind, routing_token)
             );
             CREATE INDEX IF NOT EXISTS idx_pending_edge_pushes_subject ON pending_edge_pushes (subject);
             -- Browser-Plane login gate (#382-follow): same shape as channel_allowlist,
             -- but hostname-keyed -- the gate-check endpoint (GET /gate/check) only ever
             -- knows the visitor's target hostname (from Caddy's forward_auth), never a
             -- tunnel id or its owner.
             CREATE TABLE IF NOT EXISTS tunnel_login_allowlist (
                 hostname  TEXT NOT NULL,
                 email     TEXT NOT NULL,
                 added_by  TEXT NOT NULL,
                 added_at  INTEGER NOT NULL,
                 PRIMARY KEY (hostname, email)
             );
             -- Self-service access requests (#382-follow, issue #18): lets a
             -- visitor who fails the login gate's allow-list check leave a real,
             -- durable request instead of hitting a dead end -- the tunnel owner
             -- reviews these from the same portal page that already manages the
             -- allow-list (login_gate_html). No new notification infrastructure:
             -- this crate has none (Keycloak's own SMTP config is a separate,
             -- account-verification-only concern), so the owner checks the
             -- portal, same as they already do for the allow-list itself.
             -- Idempotent per (hostname, email): resubmitting refreshes the
             -- note/timestamp instead of growing an unbounded duplicate queue.
             CREATE TABLE IF NOT EXISTS gate_access_requests (
                 hostname     TEXT NOT NULL,
                 email        TEXT NOT NULL,
                 note         TEXT NOT NULL DEFAULT '',
                 requested_at INTEGER NOT NULL,
                 PRIMARY KEY (hostname, email)
             );
             -- ADR-0025 (admin console): a hostname an admin has explicitly disabled.
             -- The enforcer lives in `portal_api::authorize_hostname` -- see
             -- `is_hostname_disabled`'s own doc for why the check belongs there rather
             -- than anywhere else (every path that would (re-)authorize a hostname at
             -- the edge funnels through that one function).
             CREATE TABLE IF NOT EXISTS disabled_hostnames (
                 hostname     TEXT PRIMARY KEY,
                 disabled_by  TEXT NOT NULL,
                 disabled_at  INTEGER NOT NULL
             );
             -- #779: access windows / auto-expiring exposure. One optional row per tunnel;
             -- `policy_json` is a `ct_common::access_window::AccessPolicy`. `subject` is
             -- denormalized so every owner-scoped read/write is one predicate, and the
             -- edge-facing lookups join through subject_tunnels on the routing token, so
             -- a row whose tunnel was revoked is inert (never joined) rather than harmful.
             CREATE TABLE IF NOT EXISTS tunnel_access_policies (
                 tunnel_id   TEXT PRIMARY KEY,
                 subject     TEXT NOT NULL,
                 policy_json TEXT NOT NULL,
                 updated_at  INTEGER NOT NULL
             );",
        )?;
        // #778: opt-in public uptime badges. One row per tunnel that has a badge
        // enabled; `public_id` is the unguessable 32-byte hex id the public
        // `GET /badge/:public_id.svg` route is addressed by (never the tunnel id or
        // routing token), `subject` the owner at enable time so the public route can
        // run the owner-scoped `routing_token` lookup server-side. Disabling deletes
        // the row (the old id 404s from then on -- revocable by design, #778);
        // `revoke` deletes it alongside the tunnel so no badge outlives its tunnel.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS tunnel_badges (
                 tunnel_id  TEXT PRIMARY KEY,
                 subject    TEXT NOT NULL,
                 public_id  TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL
             );",
        )?;
        // #406: nothing previously enforced one-tunnel-per-hostname -- `idx_subject_tunnels_
        // hostname` above is a plain, non-unique index. Two reachable collisions: a raised
        // per-account tunnel limit lets `auto_hostname(zone, name, subject)` (deterministic
        // in (name, subject)) produce two rows with the same hostname, and
        // `admin_provision_tunnel` accepts an arbitrary hostname with no availability check
        // at all, so two DIFFERENT subjects can be provisioned the identical hostname --
        // every hostname-keyed lookup (`routing_token_for_hostname`, `cert_admission_for_
        // hostname`, `require_login_for_hostname`, ...) then silently reads whichever row
        // SQLite returns first, including leaking one subject's `require_login`/allow-list
        // state onto a DIFFERENT subject's hostname.
        //
        // A partial UNIQUE index (NULL hostnames -- Mesh-Plane-only tunnels -- excluded)
        // closes this at the DB layer, race-proof regardless of which code path inserts.
        // Migration safety: on a pre-existing, already-duplicated DB, creating a UNIQUE
        // index over duplicate values fails outright -- rather than let that crash boot
        // for every self-hosted deployment (some of which may already be in this state),
        // check for duplicates first and skip the index (loudly) if any exist, so a boot
        // never breaks in place. `create()`/callers already return normal `rusqlite::Error`
        // on any constraint failure, so no caller signature change is needed once the
        // index is live -- a would-be duplicate insert now fails cleanly instead of
        // silently succeeding.
        let dup_hostnames: Vec<String> = conn
            .prepare(
                "SELECT hostname FROM subject_tunnels
                 WHERE hostname IS NOT NULL
                 GROUP BY hostname HAVING COUNT(*) > 1",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if dup_hostnames.is_empty() {
            conn.execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_subject_tunnels_hostname_unique
                     ON subject_tunnels (hostname) WHERE hostname IS NOT NULL;",
            )?;
        } else {
            eprintln!(
                "ct-cp: WARNING -- #406: {} hostname(s) already have duplicate subject_tunnels \
                 rows, skipping the new UNIQUE index this boot so it doesn't fail: {:?}. Every \
                 hostname-keyed lookup for these hostnames may still read the wrong row until \
                 the duplicates are resolved (keep one row, delete/rehome the other(s)) and the \
                 process is restarted so the index can be created.",
                dup_hostnames.len(),
                dup_hostnames
            );
        }
        // ADR-0030: a ct-wrap web application host has a key origin K = `<label>-keys.<zone>`
        // (`ct_common::keyhost`), claimed together with it: same row, so the same owner and
        // routing token, released with the row. NULL = this tunnel has none (every tunnel that
        // is not a ct-wrap web application, and the wrap hosts that predate it; see
        // `add_key_host`). The claim paths check the rule under the writer lock; the unique index
        // and the two triggers are the backstop for anything that writes the table another way: a
        // key host is never the hostname of any row, and no two rows share one.
        ensure_column(&conn, "subject_tunnels", "key_host", "TEXT")?;
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_subject_tunnels_key_host_unique
                 ON subject_tunnels (key_host) WHERE key_host IS NOT NULL;
             CREATE TRIGGER IF NOT EXISTS trg_subject_tunnels_hostname_not_a_key_host
                 BEFORE INSERT ON subject_tunnels
                 WHEN (NEW.hostname IS NOT NULL AND EXISTS (SELECT 1 FROM subject_tunnels WHERE key_host = NEW.hostname))
                   OR (NEW.key_host IS NOT NULL AND EXISTS (SELECT 1 FROM subject_tunnels WHERE hostname = NEW.key_host))
                 BEGIN SELECT RAISE(ABORT, 'ADR-0030: hostname and key host collide'); END;
             CREATE TRIGGER IF NOT EXISTS trg_subject_tunnels_key_host_not_a_hostname
                 BEFORE UPDATE OF key_host ON subject_tunnels
                 WHEN NEW.key_host IS NOT NULL AND EXISTS (SELECT 1 FROM subject_tunnels WHERE hostname = NEW.key_host)
                 BEGIN SELECT RAISE(ABORT, 'ADR-0030: hostname and key host collide'); END;",
        )?;
        // Tunnels whose first label already ends in `-keys` keep working (nothing here changes
        // them); only the report says that the name they sit on is a key origin's. Non-fatal,
        // the same shape as the #406 report above.
        let keys_named: Vec<String> = conn
            .prepare("SELECT hostname FROM subject_tunnels WHERE hostname LIKE '%-keys.%' ORDER BY hostname")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|h| ct_common::keyhost::app_host(h).is_some())
            .collect();
        if !keys_named.is_empty() {
            eprintln!(
                "ct-cp: NOTICE -- ADR-0030: {} tunnel hostname(s) are names of a key origin and keep working, but their \
                 application host cannot be claimed by another account, nor get a key origin of its own: {:?}",
                keys_named.len(),
                keys_named
            );
        }
        // ===== #777 dead-man alerts (begin) =====
        // Owner-configured webhook per tunnel plus a bounded delivery log (the last
        // `ALERT_DELIVERY_KEEP` rows per tunnel, pruned on insert). `secret_hex` is the
        // outbound HMAC key shown to the owner exactly once at creation (`alerts.rs`
        // module doc has the wire contract); `alert_for` never returns it, only the
        // loop/test-delivery path (`alert_row_for`/`all_enabled_alerts`) reads it.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS tunnel_alerts (
                 tunnel_id            TEXT PRIMARY KEY,
                 subject              TEXT NOT NULL,
                 webhook_url          TEXT NOT NULL,
                 secret_hex           TEXT NOT NULL,
                 threshold_secs       INTEGER NOT NULL,
                 enabled              INTEGER NOT NULL DEFAULT 1,
                 state                TEXT NOT NULL DEFAULT 'unknown',
                 state_since          INTEGER NOT NULL,
                 last_seen_hint       INTEGER,
                 last_delivery_at     INTEGER,
                 last_delivery_status TEXT,
                 failures             INTEGER NOT NULL DEFAULT 0,
                 created_at           INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_tunnel_alerts_subject ON tunnel_alerts (subject);
             CREATE TABLE IF NOT EXISTS tunnel_alert_deliveries (
                 id        INTEGER PRIMARY KEY AUTOINCREMENT,
                 tunnel_id TEXT NOT NULL,
                 ts        INTEGER NOT NULL,
                 event     TEXT NOT NULL,
                 status    TEXT NOT NULL,
                 detail    TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_tunnel_alert_deliveries_tunnel_ts
                 ON tunnel_alert_deliveries (tunnel_id, ts);",
        )?;
        // #1023: the pending-redelivery marker of a transition whose delivery failed -- additive,
        // nullable/defaulted columns, so a database file written by an older binary upgrades in
        // place and an older binary keeps working on a newer file (it ignores the columns).
        ensure_column(&conn, "tunnel_alerts", "retry_event", "TEXT")?;
        ensure_column(&conn, "tunnel_alerts", "retry_attempts", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "tunnel_alerts", "retry_next_at", "INTEGER")?;
        // ===== #777 dead-man alerts (end) =====
        // #781 (fleet view): the last successful bridge probe per tunnel -- the agent
        // version `bridge/status` reported and the readiness flags `bridge/config`
        // reported -- so the fleet page can show them WITHOUT dialing any agent on page
        // load. Written only from `portal_api::dial_bridge_tool`'s success path
        // (`record_bridge_probe`), read by `bridge_probe`, deleted with the tunnel
        // (`revoke`). `subject` is denormalized so a read stays owner-scoped without a
        // join, same posture as every other per-tunnel lookup here.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bridge_probe_cache (
                 tunnel_id      TEXT PRIMARY KEY,
                 subject        TEXT NOT NULL,
                 agent_version  TEXT,
                 readiness_json TEXT,
                 probed_at      INTEGER NOT NULL
             );",
        )?;
        // ===== #780 share links (begin) =====
        // Time-boxed share links for a login-gated hostname: one row per minted link.
        // Only the SHA-256 of the token is stored (`token_hash`, like
        // `channel_claim_invites`); `hostname` is the tunnel's hostname at mint time and
        // is re-checked against the tunnel's CURRENT hostname on every redeem, so a link
        // never admits anyone to a hostname the tunnel no longer has. `subject` is the
        // owner at mint time (owner-scoped list/revoke without a join). Deleted with the
        // tunnel (`revoke`); rows expired or revoked for more than
        // `SHARE_LINK_PRUNE_AFTER_SECS` are dropped opportunistically by `mint_share_link`.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS share_links (
                 id         TEXT PRIMARY KEY,
                 tunnel_id  TEXT NOT NULL,
                 subject    TEXT NOT NULL,
                 hostname   TEXT NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 label      TEXT,
                 expires_at INTEGER NOT NULL,
                 single_use INTEGER NOT NULL,
                 used_at    INTEGER,
                 created_at INTEGER NOT NULL,
                 revoked_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_share_links_tunnel ON share_links (tunnel_id);",
        )?;
        // ===== #780 share links (end) =====
        Ok(Self {
            writer: Mutex::new(conn),
            readers: None,
        })
    }

    /// Create a tunnel owned by `subject`; returns its metadata. A fresh routing
    /// token is minted and persisted server-side so a revocation can later find
    /// and invalidate the tunnel's edge registration (#27 RB1). The `id` is a
    /// random hex string; `created_at` is the current Unix time.
    /// #545: answers a taken hostname with a typed [`CreateTunnelOutcome::HostnameTaken`]
    /// instead of letting the insert fail on the unique index.
    ///
    /// Duplicates were never possible: `idx_subject_tunnels_hostname_unique` (partial,
    /// `WHERE hostname IS NOT NULL`) enforces that in the schema and in the deployed
    /// database. What was wrong is only the ANSWER -- the operator path relied on the
    /// constraint error, which surfaced as `500 internal error`, the same poor diagnosis
    /// an operator reported for the self-service path on 15.08. and which was fixed there.
    /// The check here runs under the same writer lock as the insert, so its answer cannot
    /// race a concurrent create; the unique index remains the backstop underneath.
    pub fn create(
        &self,
        subject: &str,
        name: &str,
        hostname: Option<&str>,
    ) -> Result<CreateTunnelOutcome, rusqlite::Error> {
        self.insert_tunnel(subject, name, hostname, None, false)
    }

    /// Like [`Self::create`], but the owned-tunnel-count check and the insert run
    /// under the SAME `writer` lock acquisition as one atomic unit (#432) —
    /// closing the check-then-act race where `create_tunnel`'s handler used to
    /// read `owned_count` via a separate, earlier call to
    /// [`Self::list_authorized_for_subject`] and only insert afterward: two
    /// concurrent requests could both observe `owned_count < max` before either
    /// one's insert committed. Returns `Ok(None)` (no row created) when `subject`
    /// already owns `max` or more tunnels at the moment of the same lock
    /// acquisition that performs the insert.
    pub fn create_if_under_owned_limit(
        &self,
        subject: &str,
        name: &str,
        hostname: Option<&str>,
        max: u32,
    ) -> rusqlite::Result<CreateTunnelOutcome> {
        self.insert_tunnel(subject, name, hostname, Some(max), false)
    }

    /// [`Self::create`] / [`Self::create_if_under_owned_limit`] (`max`: `Some` = the limit,
    /// `None` = the operator's path that bypasses it) for a ct-wrap web application host
    /// (ADR-0030): the row also claims the key origin of `hostname`, in the same insert, so
    /// either both names are claimed or neither. A host that cannot have one is refused with the
    /// reason ([`CreateTunnelOutcome::HostnameRefused`]).
    pub fn create_wrap_host(
        &self,
        subject: &str,
        name: &str,
        hostname: &str,
        max: Option<u32>,
    ) -> rusqlite::Result<CreateTunnelOutcome> {
        self.insert_tunnel(subject, name, Some(hostname), max, true)
    }

    /// The one insert behind every tunnel claim, under the writer lock: the owned-tunnel limit
    /// (when `max` is given), an exact hostname taken, the ADR-0030 pair rule (see
    /// [`host_claim_refusal`]), then the row. `with_key_host` claims the key origin with it.
    fn insert_tunnel(
        &self,
        subject: &str,
        name: &str,
        hostname: Option<&str>,
        max: Option<u32>,
        with_key_host: bool,
    ) -> rusqlite::Result<CreateTunnelOutcome> {
        let conn = self.writer.lock_safe();
        if let Some(max) = max {
            let owned_count: u32 =
                conn.query_row("SELECT COUNT(*) FROM subject_tunnels WHERE subject = ?1", params![subject], |r| r.get(0))?;
            if owned_count >= max {
                return Ok(CreateTunnelOutcome::OverLimit);
            }
        }
        // Operator bug report (15.08.): re-creating a name whose derived hostname already
        // exists surfaced as a 500 "internal error" in the portal. The constraint is
        // `idx_subject_tunnels_hostname_unique` (a partial UNIQUE index, not a column
        // constraint -- easy to miss when reading only the table definition). This check turns
        // that error into a clean answer, not the only thing preventing duplicates (#432, #545):
        // it runs under the same writer lock the insert runs under, so it cannot race a
        // concurrent create.
        let mut key_host = None;
        if let Some(h) = hostname {
            let taken: bool = conn
                .query_row("SELECT 1 FROM subject_tunnels WHERE hostname = ?1 OR key_host = ?1", params![h], |_| Ok(()))
                .optional()?
                .is_some();
            if taken {
                return Ok(CreateTunnelOutcome::HostnameTaken);
            }
            if let Some(why) = host_claim_refusal(&conn, subject, h, with_key_host)? {
                return Ok(CreateTunnelOutcome::HostnameRefused(why));
            }
            if with_key_host {
                key_host = ct_common::keyhost::key_host(h);
            }
        }
        let mut idb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut idb);
        let id: String = idb.iter().map(|b| format!("{b:02x}")).collect();
        let mut tokb = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut tokb);
        let routing_token: String = tokb.iter().map(|b| format!("{b:02x}")).collect();
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        conn.execute(
            "INSERT INTO subject_tunnels (id, subject, name, hostname, created_at, routing_token, key_host)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, subject, name, hostname, created_at, routing_token, key_host],
        )?;
        Ok(CreateTunnelOutcome::Created(SubjectTunnel {
            id,
            name: name.to_string(),
            hostname: hostname.map(str::to_string),
            created_at,
            routing_token,
        }))
    }

    /// ADR-0030: give the tunnel `tunnel_id` the key origin of its hostname, if it has none
    /// (`owner`: `Some(subject)` for the owner's own request, `None` for the operator's). The
    /// way to add it to a web application host that predates the pair. Idempotent: a tunnel that
    /// has one answers [`AddKeyHost::AlreadyHad`] and nothing is written.
    pub fn add_key_host(&self, tunnel_id: &str, owner: Option<&str>) -> rusqlite::Result<AddKeyHost> {
        let conn = self.writer.lock_safe();
        let row: Option<(String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT subject, hostname, key_host FROM subject_tunnels WHERE id = ?1",
                params![tunnel_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((subject, hostname, key_host)) = row.filter(|(subject, _, _)| owner.map_or(true, |o| o == subject)) else {
            return Ok(AddKeyHost::NotFound);
        };
        if let Some(k) = key_host {
            return Ok(AddKeyHost::AlreadyHad(k));
        }
        let Some(hostname) = hostname else {
            return Ok(AddKeyHost::Refused("the tunnel has no hostname".to_string()));
        };
        if let Some(why) = host_claim_refusal(&conn, &subject, &hostname, true)? {
            return Ok(AddKeyHost::Refused(why));
        }
        let Some(key) = ct_common::keyhost::key_host(&hostname) else {
            return Ok(AddKeyHost::Refused(format!("{hostname} has no key origin")));
        };
        conn.execute("UPDATE subject_tunnels SET key_host = ?1 WHERE id = ?2", params![key, tunnel_id])?;
        Ok(AddKeyHost::Added(key))
    }

    /// Take the key origin off a tunnel again (the undo of a [`Self::add_key_host`] whose edge or
    /// DNS half failed). The tunnel and its hostname are untouched.
    pub fn clear_key_host(&self, tunnel_id: &str) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute("UPDATE subject_tunnels SET key_host = NULL WHERE id = ?1", params![tunnel_id])?;
        Ok(())
    }

    /// ADR-0030: why `host` may not be given to anyone but the account that holds the name it
    /// is paired with, or `None`. For a claim that is not a tunnel's, such as a certificate for a
    /// name in a managed zone: no tunnel's key origin (or application host) is theirs to take.
    pub fn pair_refusal(&self, host: &str) -> rusqlite::Result<Option<String>> {
        host_claim_refusal(&self.read(), "", host, false)
    }

    /// The key origin claimed together with tunnel `tunnel_id`'s hostname, if any.
    pub fn key_host_of(&self, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        Ok(self
            .read()
            .query_row("SELECT key_host FROM subject_tunnels WHERE id = ?1", params![tunnel_id], |r| r.get(0))
            .optional()?
            .flatten())
    }

    /// The key origin claimed with the application host `hostname`, if any.
    pub fn key_host_for_hostname(&self, hostname: &str) -> rusqlite::Result<Option<String>> {
        Ok(self
            .read()
            .query_row("SELECT key_host FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE", params![hostname], |r| r.get(0))
            .optional()?
            .flatten())
    }

    /// The application host `key_host` is the claimed key origin of, if it is one.
    pub fn app_host_of_key_host(&self, key_host: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row("SELECT hostname FROM subject_tunnels WHERE key_host = ?1 COLLATE NOCASE", params![key_host], |r| r.get(0))
            .optional()
    }

    /// The application host whose tunnel serves `name`: `name` itself, or the application host
    /// if `name` is its claimed key origin. What the certificate admission and the ACME
    /// ownership checks look a name up under (one tunnel has one certificate slot, ADR-0030).
    pub fn tunnel_host_of_name(&self, name: &str) -> rusqlite::Result<String> {
        Ok(self.app_host_of_key_host(name)?.unwrap_or_else(|| name.to_string()))
    }

    /// `routing token -> key origin` for every tunnel that has one: what a restarting edge is
    /// told in addition to the (token, hostname) pairs of the mesh registry, which holds one
    /// hostname per token.
    pub fn key_hosts_by_token(&self) -> rusqlite::Result<std::collections::HashMap<String, String>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT routing_token, key_host FROM subject_tunnels WHERE key_host IS NOT NULL")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.collect()
    }

    /// The routing token of the tunnel that has `name` as its hostname or as its key origin.
    /// What [`Self::routing_token_for_hostname`] answers for the names a tunnel is served under,
    /// not only the one it is billed under.
    pub fn routing_token_for_name(&self, name: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT routing_token FROM subject_tunnels WHERE hostname = ?1 OR key_host = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()
    }

    /// The web application host and key origin of the tunnel that holds `name` as either, with
    /// its routing token: `(token, hostname, key_host)`; `None` for a tunnel without a key origin.
    pub fn pair_of_name(&self, name: &str) -> rusqlite::Result<Option<(String, String, String)>> {
        self.read()
            .query_row(
                "SELECT routing_token, hostname, key_host FROM subject_tunnels
                 WHERE key_host IS NOT NULL AND hostname IS NOT NULL AND (hostname = ?1 COLLATE NOCASE OR key_host = ?1 COLLATE NOCASE)",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
    }

    /// The routing tokens of the tunnels that hold `name` or its partner (ADR-0030, see
    /// [`host_claim_refusal`]): what the registry's authorize-host proxy compares the caller's
    /// token with, so a token cannot be authorized for a name that is paired with another tunnel's.
    pub fn routing_tokens_pairing(&self, name: &str) -> rusqlite::Result<Vec<String>> {
        use ct_common::keyhost::{app_host, key_host};
        let conn = self.read();
        let by = |n: &str| -> rusqlite::Result<Vec<String>> {
            let mut stmt =
                conn.prepare("SELECT routing_token FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE OR key_host = ?1 COLLATE NOCASE")?;
            let rows = stmt.query_map(params![n], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        };
        // A name with a row of its own is decided by that row alone (an account may hold an
        // ordinary pair `x` / `x-keys` as two tunnels with two tokens, each authorizing its own).
        let own = by(name)?;
        if !own.is_empty() {
            return Ok(own);
        }
        let mut out = Vec::new();
        for n in key_host(name).into_iter().chain(app_host(name)) {
            out.extend(by(&n)?);
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// List `subject`'s own tunnels, newest first.
    pub fn list_for_subject(&self, subject: &str) -> rusqlite::Result<Vec<SubjectTunnel>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, name, hostname, created_at, routing_token FROM subject_tunnels
             WHERE subject = ?1 ORDER BY created_at DESC, id",
        )?;
        let rows = stmt.query_map(params![subject], |r| {
            Ok(SubjectTunnel {
                id: r.get(0)?,
                name: r.get(1)?,
                hostname: r.get(2)?,
                created_at: r.get(3)?,
                routing_token: r.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// Every tunnel across every subject — the edge_mesh backfill's source of truth for
    /// portal-created tunnels (an admin/migration read, not subject-scoped like the rest
    /// of this store's API; deliberately doesn't leak into any customer-facing route).
    pub fn all(&self) -> rusqlite::Result<Vec<SubjectTunnel>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT id, name, hostname, created_at, routing_token FROM subject_tunnels ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(SubjectTunnel {
                id: r.get(0)?,
                name: r.get(1)?,
                hostname: r.get(2)?,
                created_at: r.get(3)?,
                routing_token: r.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// Admin read for the operator agents overview (`/admin-ui/agents`): every tunnel
    /// paired with its owning subject (which [`Self::all`] deliberately omits), same
    /// ordering as `all`. Like `all`, never exposed on a customer-facing route.
    pub fn all_with_subject(&self) -> rusqlite::Result<Vec<(String, SubjectTunnel)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT subject, id, name, hostname, created_at, routing_token FROM subject_tunnels ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                SubjectTunnel {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    hostname: r.get(3)?,
                    created_at: r.get(4)?,
                    routing_token: r.get(5)?,
                },
            ))
        })?;
        rows.collect()
    }

    /// Admin read: `tunnel_id -> agent_version` for every tunnel whose cached bridge probe
    /// (#781) recorded one. Tunnels never probed (or probed without a version) are simply
    /// absent -- the caller shows "unbekannt", it is not an error.
    pub fn bridge_probe_versions(&self) -> rusqlite::Result<std::collections::HashMap<String, String>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT tunnel_id, agent_version FROM bridge_probe_cache WHERE agent_version IS NOT NULL")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.collect()
    }

    /// Revoke a tunnel by id, but only if it belongs to `subject`. Returns the
    /// removed tunnel's **routing token** (so the caller can invalidate its edge
    /// registration — #27 RB3/RB4), or `None` when the id is unknown or owned by
    /// someone else (no cross-subject deletion). Also clears the tunnel's access
    /// grants (#29) so none are orphaned.
    ///
    /// #327: also records the token in the durable `revoked_tokens` table (same
    /// transaction). This is what closes #327's gap — the Edge's own in-memory
    /// revoked set doesn't survive a restart, so without a durable CP-side
    /// record for it to replay from at boot, a still-reconnecting Agent for an
    /// already-revoked tunnel would successfully re-register after any Edge
    /// restart. This table is the CP's half of that fix (see
    /// [`Self::list_revoked_tokens`]); the Edge's boot-time fetch is the other.
    pub fn revoke(&self, subject: &str, id: &str, now: u64) -> rusqlite::Result<Option<String>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT routing_token, hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![id, subject],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (token, hostname) = match row {
            Some((tok, host)) => (Some(tok), host),
            None => (None, None),
        };
        if let Some(tok) = &token {
            tx.execute(
                "DELETE FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![id, subject],
            )?;
            // Hostname-keyed gate state must not outlive the tunnel: the hostname is
            // freed here and can be claimed by another account, whose gate would
            // otherwise inherit this owner's allow-list (and see their visitors'
            // pending requests).
            if let Some(host) = &hostname {
                tx.execute("DELETE FROM tunnel_login_allowlist WHERE hostname = ?1 COLLATE NOCASE", params![host])?;
                tx.execute("DELETE FROM gate_access_requests WHERE hostname = ?1 COLLATE NOCASE", params![host])?;
            }
            tx.execute("DELETE FROM tunnel_access_policies WHERE tunnel_id = ?1", params![id])?;
            // The alert webhook URL + signing secret are the owner's; no reason to keep them.
            tx.execute("DELETE FROM tunnel_alerts WHERE tunnel_id = ?1", params![id])?;
            tx.execute("DELETE FROM tunnel_alert_deliveries WHERE tunnel_id = ?1", params![id])?;
            tx.execute("DELETE FROM tunnel_grants WHERE tunnel_id = ?1", params![id])?;
            // scimbe/ct-agent#524: deleting the tunnel ends its agent-key binding.
            tx.execute("DELETE FROM agent_key_bindings WHERE tunnel_id = ?1", params![id])?;
            tx.execute("DELETE FROM agent_key_burned WHERE tunnel_id = ?1", params![id])?;
            tx.execute("DELETE FROM agent_key_changes WHERE tunnel_id = ?1", params![id])?;
            // #778: a public badge must not outlive its tunnel.
            tx.execute("DELETE FROM tunnel_badges WHERE tunnel_id = ?1", params![id])?;
            tx.execute("DELETE FROM bridge_probe_cache WHERE tunnel_id = ?1", params![id])?;
            // #780: no share link outlives its tunnel.
            tx.execute("DELETE FROM share_links WHERE tunnel_id = ?1", params![id])?;
            tx.execute(
                "INSERT OR REPLACE INTO revoked_tokens (token, revoked_at) VALUES (?1, ?2)",
                params![tok, now as i64],
            )?;
        }
        tx.commit()?;
        Ok(token)
    }

    /// Operator/admin: move ownership of tunnel `tunnel_id` from `from_subject` to
    /// `to_subject` WITHOUT touching anything the data plane keys on -- `id`, `hostname`
    /// and `routing_token` stay as they are, so the edge registration, DNS, certificates
    /// and the running agent are unaffected (the edge keys on the routing token only and
    /// holds no subject).
    ///
    /// One `IMMEDIATE` transaction (the write lock is taken up front, so a concurrent
    /// transfer/revoke on the same file serialises instead of failing at commit). The
    /// owner check (`from_subject`) happens inside it.
    ///
    /// Per-table decisions (all keyed on `tunnel_id`, never on hostname alone):
    /// * `subject_tunnels.subject` -- the transfer itself; `topology_id` is cleared
    ///   (the topology is the old owner's; leaving the link would point the new owner's
    ///   tunnel at someone else's topology and `tunnels_linked_to_topology` is
    ///   subject-scoped anyway). The cleared value is returned for the audit trail.
    /// * `tunnel_alerts.subject`, `tunnel_badges.subject`, `share_links.subject`,
    ///   `tunnel_access_policies.subject`, `bridge_probe_cache.subject` -- follow the
    ///   tunnel (owner-scoped reads/writes would otherwise orphan them: the new owner
    ///   could not see, edit or delete them; the old owner still could). Alert
    ///   deliveries are keyed by tunnel only. Public badge ids and share-link tokens
    ///   keep working.
    /// * `tunnel_grants` -- stay (they belong to the tunnel); only a grant naming the new
    ///   owner is dropped (redundant now). Grants naming the old owner are not added.
    /// * `tunnel_login_allowlist` / `gate_access_requests` -- hostname-keyed gate state
    ///   of the tunnel, stays; `added_by` is history and is NOT rewritten.
    /// * `subject_tunnels` flags (`require_login`, `rest_bridge_mode`, `bridge_grant`,
    ///   status/cert/direct columns) -- unchanged; the bridge grant admits the
    ///   deployment's shared bridge identity, not the owner.
    /// * `mesh_ownership` (edge_mesh) -- keyed by token/hostname/edge, no subject: nothing
    ///   to do. The target's owned-tunnel limit is NOT enforced (admin override, same as
    ///   `admin_provision_tunnel`); the target's existence in the ledger is checked by the
    ///   caller (this store has no ledger).
    ///
    /// `target_exists` is called inside the transaction after the owner checks and
    /// before any write (target-account check; no window between check and move).
    ///
    /// Idempotent: when the tunnel is already owned by `to_subject` the call is a no-op
    /// ([`TransferTunnelOutcome::AlreadyOwnedByTarget`]), so a retried request is safe.
    pub fn transfer_tunnel(
        &self,
        tunnel_id: &str,
        from_subject: &str,
        to_subject: &str,
        target_exists: impl FnOnce() -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<TransferTunnelOutcome> {
        let mut guard = self.writer.lock_safe();
        let tx = guard.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, SubjectTunnel, Option<String>)> = tx
            .query_row(
                "SELECT subject, id, name, hostname, created_at, routing_token, topology_id
                 FROM subject_tunnels WHERE id = ?1",
                params![tunnel_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        SubjectTunnel {
                            id: r.get(1)?,
                            name: r.get(2)?,
                            hostname: r.get(3)?,
                            created_at: r.get(4)?,
                            routing_token: r.get(5)?,
                        },
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((owner, tunnel, topology_id)) = row else {
            return Ok(TransferTunnelOutcome::NotFound);
        };
        if owner == to_subject {
            return Ok(TransferTunnelOutcome::AlreadyOwnedByTarget(tunnel));
        }
        if owner != from_subject {
            return Ok(TransferTunnelOutcome::OwnerMismatch);
        }
        // Evaluated while the IMMEDIATE write lock is held (the ledger is a separate
        // store, so it cannot join the transaction; the check runs inside it instead,
        // right before the write).
        if !target_exists()? {
            return Ok(TransferTunnelOutcome::TargetMissing);
        }
        if let Some(host) = &tunnel.hostname {
            if host_claim_refusal(&tx, to_subject, host, false)?.is_some() {
                return Ok(TransferTunnelOutcome::PairConflict);
            }
        }
        tx.execute(
            "UPDATE subject_tunnels SET subject = ?1, topology_id = NULL WHERE id = ?2 AND subject = ?3",
            params![to_subject, tunnel_id, from_subject],
        )?;
        for sql in [
            "UPDATE tunnel_alerts SET subject = ?1 WHERE tunnel_id = ?2",
            "UPDATE tunnel_badges SET subject = ?1 WHERE tunnel_id = ?2",
            "UPDATE share_links SET subject = ?1 WHERE tunnel_id = ?2",
            "UPDATE tunnel_access_policies SET subject = ?1 WHERE tunnel_id = ?2",
            "UPDATE bridge_probe_cache SET subject = ?1 WHERE tunnel_id = ?2",
            "DELETE FROM tunnel_grants WHERE grantee = ?1 AND tunnel_id = ?2",
        ] {
            tx.execute(sql, params![to_subject, tunnel_id])?;
        }
        // scimbe/ct-agent#524: the previous owner knows the routing token and may hold the agent
        // key: it is burned, the floor rises, and the new owner's reset code is what binds the
        // next key (nothing for the previous owner to race for).
        agent_key_burn_in(
            &tx,
            tunnel_id,
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            None,
        )?;
        let target_owned_after: u32 = tx.query_row(
            "SELECT COUNT(*) FROM subject_tunnels WHERE subject = ?1",
            params![to_subject],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(TransferTunnelOutcome::Transferred(TransferReport {
            tunnel,
            cleared_topology_id: topology_id,
            target_owned_after,
        }))
    }

    /// Every routing token ever revoked (#327): the durable record an Edge
    /// replays at boot so a restart can't silently undo a customer's revoke.
    /// Unbounded like the Edge's own in-memory set would be, but here that's
    /// fine — SQLite scales to this far past what an in-memory `HashSet` on a
    /// resource-capped Edge process should hold, and this table is exactly the
    /// kind of durable, queryable store the growth concern in #280 was about
    /// the Edge NOT having.
    pub fn list_revoked_tokens(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT token FROM revoked_tokens")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Whether `subject` is the owner of `tunnel_id` (not merely a grantee).
    /// Used to gate agent onboarding — only the owner installs an agent for a
    /// tunnel (#28).
    pub fn owns(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        Ok(Self::owner_of(&self.read(), tunnel_id)?.as_deref() == Some(subject))
    }

    /// The Browser-Plane hostname of a tunnel the caller owns, if any (#38 DL2):
    /// used to clear the tunnel's DNS record on revoke. Owner-scoped.
    pub fn tunnel_hostname(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
    }

    /// The routing token of a tunnel the caller owns, or `None` if the id is
    /// unknown or owned by someone else (#27 RB2). Owner-scoped so a non-owner
    /// cannot read another customer's routing token.
    pub fn routing_token(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT routing_token FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()
    }

    /// #779: set (upsert) the access window of a tunnel the caller owns. `Ok(false)`
    /// if the id is unknown or owned by someone else -- "existence leaks nothing",
    /// the same posture as every other owner-scoped tunnel action here. The policy is
    /// stored as its JSON wire form (the exact bytes the edge is pushed), and callers
    /// validate it (`AccessPolicy::validate`) before it gets here.
    pub fn set_access_policy(
        &self,
        subject: &str,
        tunnel_id: &str,
        policy: &ct_common::access_window::AccessPolicy,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let json = serde_json::to_string(policy).map_err(|e| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(e))
        })?;
        let conn = self.writer.lock_safe();
        if Self::owner_of(&conn, tunnel_id)?.as_deref() != Some(subject) {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO tunnel_access_policies (tunnel_id, subject, policy_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tunnel_id) DO UPDATE SET
                 subject = excluded.subject, policy_json = excluded.policy_json, updated_at = excluded.updated_at",
            params![tunnel_id, subject, json, now],
        )?;
        Ok(true)
    }

    /// #779: remove the access window of a tunnel the caller owns (back to
    /// unrestricted). `Ok(true)` whenever the caller owns the tunnel, whether or not a
    /// policy row existed -- "clear" is idempotent; `Ok(false)` for an unknown or
    /// foreign id, same as [`Self::set_access_policy`].
    pub fn clear_access_policy(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        if Self::owner_of(&conn, tunnel_id)?.as_deref() != Some(subject) {
            return Ok(false);
        }
        conn.execute(
            "DELETE FROM tunnel_access_policies WHERE tunnel_id = ?1 AND subject = ?2",
            params![tunnel_id, subject],
        )?;
        Ok(true)
    }

    /// #779: the access window of a tunnel the caller owns, `None` when unrestricted,
    /// unknown, or someone else's. A row whose JSON no longer parses is logged and
    /// read as a CLOSED window (see [`Self::parse_access_policy`]) rather than failing the page.
    pub fn access_policy(
        &self,
        subject: &str,
        tunnel_id: &str,
    ) -> rusqlite::Result<Option<ct_common::access_window::AccessPolicy>> {
        let json: Option<String> = self
            .read()
            .query_row(
                "SELECT policy_json FROM tunnel_access_policies WHERE tunnel_id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?;
        Ok(json.as_deref().and_then(|j| Self::parse_access_policy(tunnel_id, j)))
    }

    /// #779: batched form of [`Self::access_policy`] for the tunnels-page render loop
    /// (same shape as [`Self::require_login_batch`]). Keyed by tunnel id; no entry =
    /// unrestricted.
    pub fn access_policy_batch(
        &self,
        subject: &str,
        tunnel_ids: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, ct_common::access_window::AccessPolicy>> {
        if tunnel_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(tunnel_ids.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT tunnel_id, policy_json FROM tunnel_access_policies
             WHERE subject = ?1 AND tunnel_id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_iter = std::iter::once(subject).chain(tunnel_ids.iter().copied());
        let rows = stmt.query_map(rusqlite::params_from_iter(params_iter), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (id, json) = row?;
            if let Some(p) = Self::parse_access_policy(&id, &json) {
                out.insert(id, p);
            }
        }
        Ok(out)
    }

    /// #779: the access window behind a routing token, for the edge-facing push
    /// (`portal_api::authorize_hostname` re-sends it with a fresh authorization).
    /// Joined through `subject_tunnels`, so a revoked tunnel's leftover row is never
    /// found. Not owner-scoped: the routing token is itself the credential here.
    pub fn access_policy_for_token(
        &self,
        routing_token: &str,
    ) -> rusqlite::Result<Option<ct_common::access_window::AccessPolicy>> {
        let row: Option<(String, String)> = self
            .read()
            .query_row(
                "SELECT t.id, p.policy_json FROM tunnel_access_policies p
                 JOIN subject_tunnels t ON t.id = p.tunnel_id
                 WHERE t.routing_token = ?1",
                params![routing_token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(id, json)| Self::parse_access_policy(&id, &json)))
    }

    /// #779: every (routing token, policy) pair, for the edge rehydrate response
    /// (`edge_mesh::rehydrate` attaches each edge-owned pair's policy). One query
    /// regardless of tunnel count; the table only ever holds tunnels with a real
    /// restriction, so it stays small.
    pub fn access_policies_by_token(
        &self,
    ) -> rusqlite::Result<std::collections::HashMap<String, ct_common::access_window::AccessPolicy>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT t.routing_token, t.id, p.policy_json FROM tunnel_access_policies p
             JOIN subject_tunnels t ON t.id = p.tunnel_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (token, id, json) = row?;
            if let Some(p) = Self::parse_access_policy(&id, &json) {
                out.insert(token, p);
            }
        }
        Ok(out)
    }

    /// #779: parse a stored `policy_json`. A row that no longer parses (a future schema
    /// change, a hand-edited DB) FAILS CLOSED: it reads as a window that expired at the epoch,
    /// so the tunnel is shown as closed (to its owner, who can re-arm or clear it) and pushed to
    /// the edge as closed, with an error line -- a restriction the owner set must never turn into
    /// "open to everyone" because its record is damaged. A row that parses but restricts nothing
    /// is still "no policy".
    fn parse_access_policy(tunnel_id: &str, json: &str) -> Option<ct_common::access_window::AccessPolicy> {
        match serde_json::from_str::<ct_common::access_window::AccessPolicy>(json) {
            Ok(p) if !p.is_unrestricted() => Some(p),
            Ok(_) => None,
            Err(e) => {
                eprintln!(
                    "ct-cp: ERROR tunnel_access_policies row for {tunnel_id} does not parse ({e}) -- \
                     treated as CLOSED until the owner re-arms or clears it (#779)"
                );
                Some(ct_common::access_window::AccessPolicy { expires_at: Some(0), schedule: None })
            }
        }
    }

    /// Remember an edge push that failed (`kind` is [`EDGE_PUSH_REVOKE`] or
    /// [`EDGE_PUSH_ACCESS`]), so the retry loop delivers it. `subject` is the owner; for an
    /// access push it is looked up from the tunnel when not given. Replaces an older entry for
    /// the same (kind, token) and makes it due right away.
    pub fn queue_edge_push(
        &self,
        kind: &str,
        routing_token: &str,
        tunnel_id: &str,
        subject: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<()> {
        let conn = self.writer.lock_safe();
        let subject: String = match subject {
            Some(s) => s.to_string(),
            None => conn
                .query_row("SELECT subject FROM subject_tunnels WHERE routing_token = ?1", params![routing_token], |r| r.get(0))
                .optional()?
                .unwrap_or_default(),
        };
        conn.execute(
            "INSERT INTO pending_edge_pushes (kind, routing_token, tunnel_id, subject, created_at, attempts, next_attempt)
             VALUES (?1, ?2, COALESCE(NULLIF(?3, ''), (SELECT id FROM subject_tunnels WHERE routing_token = ?2), ''), ?4, ?5, 0, 0)
             ON CONFLICT (kind, routing_token) DO UPDATE SET attempts = 0, next_attempt = 0, subject = excluded.subject",
            params![kind, routing_token, tunnel_id, subject, now],
        )?;
        Ok(())
    }

    /// Pushes due at `now`, oldest first, at most `limit`.
    pub fn due_edge_pushes(&self, now: i64, limit: u32) -> rusqlite::Result<Vec<PendingEdgePush>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT kind, routing_token, tunnel_id, attempts FROM pending_edge_pushes
             WHERE next_attempt <= ?1 ORDER BY created_at LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit], |r| {
            Ok(PendingEdgePush { kind: r.get(0)?, routing_token: r.get(1)?, tunnel_id: r.get(2)?, attempts: r.get(3)? })
        })?;
        rows.collect()
    }

    /// scimbe/ct-agent#524: the live tunnel `(id, subject)` that serves `routing_token`
    /// (lowercase hex), if there is one. A token that only exists in the registry has no
    /// owner who could reset its key, so nothing is issued for it.
    pub fn live_tunnel_by_token(&self, routing_token: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.read()
            .query_row(
                "SELECT id, subject FROM subject_tunnels WHERE routing_token = ?1",
                params![routing_token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// scimbe/ct-agent#524: the agent key bound to `tunnel_id`, if any.
    pub fn agent_key_row(&self, tunnel_id: &str) -> rusqlite::Result<Option<AgentKeyRow>> {
        agent_key_row_in(&self.read(), tunnel_id)
    }

    /// Is `pubkey` burned for `tunnel_id` (bound once, replaced or reset away since)?
    pub fn agent_key_is_burned(&self, tunnel_id: &str, pubkey: &[u8; 32]) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM agent_key_burned WHERE tunnel_id = ?1 AND pubkey = ?2",
                params![tunnel_id, &pubkey[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Would `code` unlock `tunnel_id` right now? Does not consume it.
    pub fn agent_key_code_valid(&self, tunnel_id: &str, code: &str, now: u64) -> rusqlite::Result<bool> {
        agent_key_code_valid_in(&self.read(), tunnel_id, code, now)
    }

    /// scimbe/ct-agent#524: decide, atomically, what an enrolment for `new_pubkey` on
    /// `tunnel_id` does. The first key wins; the same key renews; a key that was bound once and
    /// replaced or reset away never comes back; after a reset (or a transfer, or a restore) only
    /// the owner's one-time `reset_code` lets a new key in -- the old key's consent is not
    /// enough; otherwise another key needs the bound key's consent (`old_key_consents` is asked
    /// with the bound key and must have verified a signature by it). Never "newer wins". A key
    /// change raises the floor to `now`, so bindings of the replaced key stop being accepted.
    pub fn agent_key_bind(
        &self,
        tunnel_id: &str,
        new_pubkey: &[u8; 32],
        now: u64,
        old_key_consents: &dyn Fn(&[u8; 32]) -> bool,
        reset_code: Option<&str>,
    ) -> rusqlite::Result<AgentKeyBind> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        // Only for a live tunnel: the row must not outlive (or precede) the tunnel.
        let live: Option<i64> = tx
            .query_row("SELECT 1 FROM subject_tunnels WHERE id = ?1", params![tunnel_id], |r| r.get(0))
            .optional()?;
        if live.is_none() {
            return Ok(AgentKeyBind::Refused);
        }
        let burned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM agent_key_burned WHERE tunnel_id = ?1 AND pubkey = ?2",
                params![tunnel_id, &new_pubkey[..]],
                |r| r.get(0),
            )
            .optional()?;
        if burned.is_some() {
            return Ok(AgentKeyBind::Refused);
        }
        let row = agent_key_row_in(&tx, tunnel_id)?;
        let outcome = match row {
            None => {
                tx.execute(
                    "INSERT INTO agent_key_bindings (tunnel_id, pubkey, first_bound_at, last_issued_at)
                     VALUES (?1, ?2, ?3, ?3)",
                    params![tunnel_id, &new_pubkey[..], now as i64],
                )?;
                agent_key_bump_generation(&tx)?;
                agent_key_stamp_floor_seq(&tx, tunnel_id)?;
                AgentKeyBind::Created
            }
            Some(row) if row.needs_code => {
                if !reset_code.is_some_and(|c| agent_key_code_valid_in(&tx, tunnel_id, c, now).unwrap_or(false)) {
                    return Ok(AgentKeyBind::Refused);
                }
                tx.execute(
                    "UPDATE agent_key_bindings
                     SET pubkey = ?2, first_bound_at = ?3, last_issued_at = ?3, floor = MAX(floor, ?3),
                         needs_code = 0, code_hash = NULL, code_expires = 0
                     WHERE tunnel_id = ?1",
                    params![tunnel_id, &new_pubkey[..], now as i64],
                )?;
                agent_key_bump_generation(&tx)?;
                agent_key_stamp_floor_seq(&tx, tunnel_id)?;
                AgentKeyBind::Rotated { by_owner_reset: true, replaced: row.pubkey }
            }
            Some(row) if row.pubkey.as_ref() == Some(new_pubkey) => {
                tx.execute(
                    "UPDATE agent_key_bindings SET last_issued_at = ?2 WHERE tunnel_id = ?1",
                    params![tunnel_id, now as i64],
                )?;
                AgentKeyBind::Renewed
            }
            Some(row) => match row.pubkey {
                Some(old) if old_key_consents(&old) => {
                    tx.execute(
                        "INSERT OR IGNORE INTO agent_key_burned (tunnel_id, pubkey, burned_at) VALUES (?1, ?2, ?3)",
                        params![tunnel_id, &old[..], now as i64],
                    )?;
                    tx.execute(
                        "UPDATE agent_key_bindings
                         SET pubkey = ?2, first_bound_at = ?3, last_issued_at = ?3, floor = MAX(floor, ?3)
                         WHERE tunnel_id = ?1",
                        params![tunnel_id, &new_pubkey[..], now as i64],
                    )?;
                    agent_key_bump_generation(&tx)?;
                    agent_key_stamp_floor_seq(&tx, tunnel_id)?;
                    AgentKeyBind::Rotated { by_owner_reset: false, replaced: Some(old) }
                }
                _ => AgentKeyBind::Refused,
            },
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// scimbe/ct-agent#524: the owner resets the agent key of a tunnel they own. At once: the key
    /// that was bound is burned for this tunnel (no renewal, no rotation by it, ever), the floor
    /// rises to `now` (every binding issued so far stops being accepted by the edges), and the next
    /// key needs `code_hash`'s code (valid for `ttl_secs`). A tunnel that never had a key gets the
    /// same protection. Returns what was bound before (`Some(None)` when nothing was), or `None`
    /// when the tunnel is unknown or not the caller's.
    pub fn agent_key_reset(
        &self,
        subject: &str,
        tunnel_id: &str,
        now: u64,
        code_hash: [u8; 32],
        ttl_secs: u64,
    ) -> rusqlite::Result<Option<Option<AgentKeyRow>>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let owned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?;
        if owned.is_none() {
            return Ok(None);
        }
        let before = agent_key_burn_in(&tx, tunnel_id, now, Some((code_hash, now + ttl_secs)))?;
        tx.commit()?;
        Ok(Some(before))
    }

    /// The owner withdraws the outstanding reset code. The key that was reset away stays burned and
    /// a new key still needs a (new) code. `false` when the tunnel is not the caller's.
    pub fn agent_key_cancel_code(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let n = tx.execute(
            "UPDATE agent_key_bindings SET code_hash = NULL, code_expires = 0
             WHERE tunnel_id = ?1 AND tunnel_id IN (SELECT id FROM subject_tunnels WHERE id = ?1 AND subject = ?2)",
            params![tunnel_id, subject],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// `(sha256(routing token), floor, seq, change)` of every live tunnel with a key state -- what
    /// the edges are told (signed, see `ct_common::agent_binding::floor_note_bytes`) so a reset also
    /// holds after they restart and a restore is provable. Every bind, the first included, makes a
    /// note. The token itself is not sent. A floor further in the future than the clock skew allows
    /// is never handed out (it can only come from a clock that jumped; an operator lowers it with
    /// `agent-key-lower-floor`).
    pub fn agent_key_floors(&self, now: u64) -> rusqlite::Result<Vec<([u8; 32], u64, u64, [u8; 16])>> {
        use sha2::{Digest, Sha256};
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT t.routing_token, b.floor, b.floor_seq, b.change_id FROM agent_key_bindings b
             JOIN subject_tunnels t ON t.id = b.tunnel_id WHERE b.floor_seq > 0 AND b.change_id IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64, r.get::<_, Vec<u8>>(3)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (token, floor, seq, change) = row?;
            if floor > now.saturating_add(ct_common::agent_binding::CLOCK_SKEW_SECS) {
                eprintln!("ct-cp: WARNING -- agent-key: a tunnel's floor is in the future and is not handed out (clock jump? see agent-key-lower-floor)");
                continue;
            }
            if let (Some(raw), Ok(change)) = (ct_common::hex::decode_32(&token), <[u8; 16]>::try_from(change)) {
                out.push((Sha256::digest(raw).into(), floor, seq, change));
            }
        }
        Ok(out)
    }

    /// How many agent-key changes this database has seen (see `agent_key_meta`).
    pub fn agent_key_generation(&self) -> rusqlite::Result<u64> {
        Ok(self
            .read()
            .query_row("SELECT v FROM agent_key_meta WHERE k = 'generation'", [], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64)
    }

    /// A consistent copy of the whole database at this moment (what a backup restores).
    #[cfg(test)]
    pub fn snapshot_for_test(&self, path: &str) {
        self.writer.lock_safe().execute(&format!("VACUUM INTO '{}'", path.replace('\'', "''")), []).expect("vacuum into");
    }

    /// The random id of this database (made once, kept by every copy).
    pub fn agent_key_db_id(&self) -> rusqlite::Result<[u8; 16]> {
        let raw: Vec<u8> = self.read().query_row("SELECT id FROM agent_key_db LIMIT 1", [], |r| r.get(0))?;
        <[u8; 16]>::try_from(raw).map_err(|_| rusqlite::Error::InvalidColumnType(0, "id".into(), rusqlite::types::Type::Blob))
    }

    /// The seed of the key pair that signs this database's notes (made once, kept by every copy).
    pub fn agent_key_note_seed(&self) -> rusqlite::Result<[u8; 32]> {
        let raw: Vec<u8> = self.read().query_row("SELECT note_seed FROM agent_key_db LIMIT 1", [], |r| r.get(0))?;
        <[u8; 32]>::try_from(raw).map_err(|_| rusqlite::Error::InvalidColumnType(0, "note_seed".into(), rusqlite::types::Type::Blob))
    }

    /// Operator command (on the control-plane host): set a tunnel's floor to `floor`, lower or
    /// higher, under a new change number, so the edges take it over the note they hold. For a
    /// floor that a clock jump pushed into the future. Refuses a floor beyond the clock skew, and a lowering of a floor that is not in the future unless `force`.
    /// Returns the floor it replaced, `None` when the tunnel has no key row.
    pub fn agent_key_set_floor(&self, tunnel_id: &str, floor: u64, now: u64, force: bool) -> Result<Option<u64>, String> {
        let skew = ct_common::agent_binding::CLOCK_SKEW_SECS;
        if floor > now.saturating_add(skew) {
            return Err("that floor is in the future".to_string());
        }
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard).map_err(|e| e.to_string())?;
        let Some(row) = agent_key_row_in(&tx, tunnel_id).map_err(|e| e.to_string())? else { return Ok(None) };
        // Lowering a floor lets bindings through that an owner's reset had cut off: only for a floor
        // that is in the future (a clock jump), or when the operator says so.
        if floor < row.floor && row.floor <= now.saturating_add(skew) && !force {
            return Err(format!(
                "the current floor {} is not in the future: lowering it to {floor} re-admits bindings a reset cut off (--force to do it anyway)",
                row.floor
            ));
        }
        tx.execute("UPDATE agent_key_bindings SET floor = ?2 WHERE tunnel_id = ?1", params![tunnel_id, floor as i64])
            .map_err(|e| e.to_string())?;
        agent_key_bump_generation(&tx).map_err(|e| e.to_string())?;
        agent_key_stamp_floor_seq(&tx, tunnel_id).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(row.floor))
    }

    /// What an edge proved it holds: values THIS database signed (the caller has verified the
    /// signatures, the database id and that no floor is further in the future than the clock skew
    /// allows). `edge_counter`: the change number of the edge's database note; `edge_floors`:
    /// `(sha256(token), floor, seq)` of its floor notes.
    ///
    /// Something this database signed but does not know of means it was restored from an older
    /// copy and what happened after that copy is unknown here:
    ///
    /// * a floor note of a change this database never made (it is not in `agent_key_changes`): the
    ///   tunnel was bound, reset, rotated or transferred after the copy, whatever the counters say:
    ///   its key is burned and the next key needs the owner's code (an older note of a change that
    ///   IS known is just an edge that has not polled yet);
    /// * a database note above our change number, or any such floor note: every live tunnel
    ///   without a key row may have been bound after the copy and is put under the same rule, so
    ///   the first comer does not get it.
    ///
    /// The change number moves past everything proven, so this happens once. Nothing takes a
    /// working tunnel down by itself: bindings that are out keep verifying until they expire.
    /// Returns what it did (`None` when the database is not behind anything).
    pub fn agent_key_reconcile_edge(
        &self,
        edge_counter: Option<u64>,
        edge_floors: &[([u8; 32], u64, u64, [u8; 16])],
        now: u64,
    ) -> rusqlite::Result<Option<AgentKeyRestore>> {
        use sha2::{Digest, Sha256};
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let own_counter: u64 = tx
            .query_row("SELECT v FROM agent_key_meta WHERE k = 'generation'", [], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64;
        let live: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, routing_token FROM subject_tunnels")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let note_of: std::collections::HashMap<[u8; 32], (u64, [u8; 16])> =
            edge_floors.iter().map(|(h, f, _, c)| (*h, (*f, *c))).collect();
        // Which tunnels the edge knows a newer floor of than this database does.
        let mut ahead: Vec<(String, u64)> = Vec::new();
        let mut foreign: Vec<(String, [u8; 16], u64)> = Vec::new();
        for (id, token_hex) in &live {
            let Some(raw) = ct_common::hex::decode_32(token_hex) else { continue };
            let hash: [u8; 32] = Sha256::digest(raw).into();
            if let Some(&(floor, change)) = note_of.get(&hash) {
                // A change this database never made: the note is from a future it does not have.
                let known: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM agent_key_changes WHERE tunnel_id = ?1 AND change_id = ?2",
                        params![id, &change[..]],
                        |r| r.get(0),
                    )
                    .optional()?;
                if known.is_none() {
                    ahead.push((id.clone(), floor));
                    foreign.push((id.clone(), change, edge_floors.iter().find(|n| n.3 == change).map_or(0, |n| n.2)));
                }
            }
        }
        let counter_behind = edge_counter.is_some_and(|c| c > own_counter);
        if ahead.is_empty() && !counter_behind {
            return Ok(None);
        }
        // Past everything proven, before anything is stamped with the next number.
        let proven = edge_floors.iter().map(|(_, _, q, _)| *q).chain(edge_counter).max().unwrap_or(0);
        tx.execute(
            "INSERT INTO agent_key_meta (k, v) VALUES ('generation', ?1) ON CONFLICT(k) DO UPDATE SET v = MAX(v, ?1)",
            params![proven as i64],
        )?;
        let mut report = AgentKeyRestore::default();
        // What was proven is part of this database's history from now on (signed by its own key, so
        // authentic): the same report again is an edge that has not caught up, not a second restore.
        for (id, change, seq) in &foreign {
            tx.execute(
                "INSERT OR IGNORE INTO agent_key_changes (change_id, tunnel_id, seq) VALUES (?1, ?2, ?3)",
                params![&change[..], id, *seq as i64],
            )?;
        }
        for (id, floor) in &ahead {
            // Burned as of NOW, not as of the edge's floor: what the thief bound in the window since
            // the backup was issued before now, and a floor at the edge's (old) value would leave
            // that binding valid for up to its whole lifetime.
            agent_key_burn_in(&tx, id, (*floor).max(now), None)?;
            report.changed_after_copy += 1;
        }
        for (id, _) in &live {
            if agent_key_row_in(&tx, id)?.is_none() {
                tx.execute(
                    "INSERT INTO agent_key_bindings (tunnel_id, pubkey, first_bound_at, last_issued_at, floor, needs_code)
                     VALUES (?1, NULL, 0, 0, 0, 1)",
                    params![id],
                )?;
                report.unbound_in_copy += 1;
            }
        }
        agent_key_bump_generation(&tx)?;
        tx.commit()?;
        Ok(Some(report))
    }

    /// Does a tunnel with this routing token still exist (a revoked one is gone)?
    pub fn routing_token_is_live(&self, routing_token: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row("SELECT 1 FROM subject_tunnels WHERE routing_token = ?1", params![routing_token], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// The edge acknowledged (or the push became moot): forget it.
    pub fn complete_edge_push(&self, kind: &str, routing_token: &str) -> rusqlite::Result<()> {
        self.writer
            .lock_safe()
            .execute("DELETE FROM pending_edge_pushes WHERE kind = ?1 AND routing_token = ?2", params![kind, routing_token])?;
        Ok(())
    }

    /// The push failed again: count it and push the next attempt out (exponential, capped).
    pub fn defer_edge_push(&self, kind: &str, routing_token: &str, now: i64) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "UPDATE pending_edge_pushes
             SET attempts = attempts + 1,
                 next_attempt = ?3 + MIN(900, 30 * (1 << MIN(attempts, 5)))
             WHERE kind = ?1 AND routing_token = ?2",
            params![kind, routing_token, now],
        )?;
        Ok(())
    }

    /// How many pushes of this owner's tunnels the edge has not confirmed yet, for the portal's
    /// honest "enforcement pending" notice.
    pub fn pending_edge_push_count(&self, subject: &str) -> rusqlite::Result<u32> {
        self.read().query_row("SELECT COUNT(*) FROM pending_edge_pushes WHERE subject = ?1", params![subject], |r| r.get(0))
    }

    /// Enable/disable the Browser-Plane login gate for a tunnel the caller owns
    /// (#382-follow). `false` if the id is unknown or owned by someone else.
    pub fn set_require_login(&self, subject: &str, tunnel_id: &str, enabled: bool) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET require_login = ?1 WHERE id = ?2 AND subject = ?3",
            params![enabled as i64, tunnel_id, subject],
        )?;
        Ok(n > 0)
    }

    /// CADS-Tunnel#758: owner-scoped toggle for [`CertAdmission::cert_claim_opt_out`].
    /// Turning it ON doesn't retroactively clear an already-open `offered` window --
    /// it only takes effect the next time [`Self::lapse_expired_claims`] or
    /// [`Self::gelb_queue_fifo`] looks at this hostname, same "no surprise mid-flight
    /// state change" posture as `set_require_login` above.
    pub fn set_cert_claim_opt_out(&self, subject: &str, tunnel_id: &str, enabled: bool) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET cert_claim_opt_out = ?1 WHERE id = ?2 AND subject = ?3",
            params![enabled as i64, tunnel_id, subject],
        )?;
        Ok(n > 0)
    }

    /// Whether a tunnel the caller owns currently has the login gate enabled, or
    /// `None` if the id is unknown or owned by someone else. Owner-scoped, for
    /// rendering the portal checkbox's current state.
    pub fn require_login(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<bool>> {
        self.read()
            .query_row(
                "SELECT require_login FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.map(|n| n != 0))
    }

    /// Link (or, with `topology_id: None`, unlink) a tunnel the caller owns to one
    /// of their own Agent-Fabric topologies -- the caller's own framing: channels
    /// build the topology, this tunnel gives Browser-Plane access into it. `false`
    /// if the tunnel id is unknown or owned by someone else. Ownership of the
    /// TARGET topology is the caller's responsibility to verify before calling this
    /// -- this store has no visibility into `SqliteTopologyStore` (see
    /// `link_topology_route`, which checks it first).
    pub fn set_topology_link(&self, subject: &str, tunnel_id: &str, topology_id: Option<&str>) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET topology_id = ?1 WHERE id = ?2 AND subject = ?3",
            params![topology_id, tunnel_id, subject],
        )?;
        Ok(n > 0)
    }

    /// Unlink every tunnel of `subject` from a topology that is gone.
    pub fn clear_topology_links(&self, subject: &str, topology_id: &str) -> rusqlite::Result<usize> {
        self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET topology_id = NULL WHERE subject = ?1 AND topology_id = ?2",
            params![subject, topology_id],
        )
    }

    /// The topology id a tunnel the caller owns is linked to, if any. `None` also
    /// for an unknown/foreign tunnel id -- same "existence leaks nothing" posture
    /// as `require_login`.
    pub fn topology_link(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT topology_id FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(|v| v.flatten())
    }

    /// Set (or clear) a tunnel's REST-bridge discovery mode (2026-09-01, llm2 proposal
    /// Phase 4). `mode` must be `"off"`, `"ephemeral"`, or `"permanent"` -- anything
    /// else is rejected rather than silently stored as garbage the discovery page
    /// would then have to guess how to render. Turning the bridge ON (`mode != "off"`)
    /// ALSO force-enables [`Self::set_require_login`] in the SAME update, atomically --
    /// a REST endpoint that can mint channel grants must never be reachable without an
    /// authenticated session, and this must not depend on the owner remembering to
    /// tick a separate checkbox. Turning it back OFF deliberately does NOT revert
    /// `require_login` -- the owner may have wanted the login gate for unrelated
    /// reasons, and silently removing it on disable would be a surprising, unrelated
    /// side effect. `Ok(false)` for an unknown tunnel id or one owned by someone else
    /// -- same "existence leaks nothing" posture as `rename`/`set_topology_link`.
    pub fn set_rest_bridge_mode(&self, subject: &str, tunnel_id: &str, mode: &str) -> Result<bool, String> {
        if !matches!(mode, "off" | "ephemeral" | "permanent") {
            return Err(format!("mode must be \"off\", \"ephemeral\", or \"permanent\", got {mode:?}"));
        }
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard).map_err(|e| e.to_string())?;
        let n = tx
            .execute(
                "UPDATE subject_tunnels SET rest_bridge_mode = ?1 WHERE id = ?2 AND subject = ?3",
                params![mode, tunnel_id, subject],
            )
            .map_err(|e| e.to_string())?;
        if n > 0 && mode != "off" {
            tx.execute(
                "UPDATE subject_tunnels SET require_login = 1 WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
            )
            .map_err(|e| e.to_string())?;
        }
        // Turning the bridge OFF also clears any stored `bridge_grant` -- a stale grant
        // left behind would otherwise silently keep the shared bridge identity admitted
        // to this channel even after the owner believes they revoked access (see
        // `bridge_grant`'s own ensure_column doc comment).
        if n > 0 && mode == "off" {
            tx.execute(
                "UPDATE subject_tunnels SET bridge_grant = NULL WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// The REST-bridge discovery mode of a tunnel the caller owns (`"off"` for every
    /// tunnel that never opted in), or `None` for an unknown/foreign tunnel id --
    /// same "existence leaks nothing" posture as `topology_link`.
    pub fn rest_bridge_mode(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT rest_bridge_mode FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, String>(0),
            )
            .optional()
    }

    /// Store the `SignedChannelGrant` (hex-encoded) admitting the deployment's shared
    /// bridge Noise identity into this tunnel's channel -- called once the "enable
    /// bridge" flow has actually minted the grant via the tunnel's own agent's
    /// `channel/grant` tool (Agent-bridges-v2 plan; the mint-and-store call itself is
    /// not built yet, this is the storage half). Owner-scoped, `Ok(false)` for an
    /// unknown/foreign tunnel id, same posture as `set_rest_bridge_mode`. Does NOT
    /// validate the grant's signature/expiry itself -- that happens at actual call time,
    /// same "store what was given, verify at use" posture the edge's own broker follows.
    pub fn set_bridge_grant(&self, subject: &str, tunnel_id: &str, grant_hex: &str) -> Result<bool, String> {
        let n = self
            .writer
            .lock_safe()
            .execute(
                "UPDATE subject_tunnels SET bridge_grant = ?1 WHERE id = ?2 AND subject = ?3",
                params![grant_hex, tunnel_id, subject],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// The stored bridge grant for a tunnel the caller owns, or `None` if none is stored
    /// (bridge never enabled, or turned off since -- `set_rest_bridge_mode` clears it on
    /// `"off"`) or the tunnel id is unknown/foreign -- same "existence leaks nothing"
    /// posture as `rest_bridge_mode`.
    pub fn bridge_grant(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT bridge_grant FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
    }

    // ----- #778: per-tunnel uptime page + opt-in public uptime badge -------------------

    /// One tunnel the caller OWNS (not merely a grantee of), or `None` for an
    /// unknown/foreign id -- same "existence leaks nothing" posture as
    /// [`Self::routing_token`], which this generalises: the uptime page (#778) needs the
    /// name and hostname for its heading as well as the routing token for the edge
    /// history lookup, in one round trip.
    pub fn owned_tunnel(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<SubjectTunnel>> {
        self.read()
            .query_row(
                "SELECT id, name, hostname, created_at, routing_token FROM subject_tunnels
                 WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| {
                    Ok(SubjectTunnel {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        hostname: r.get(2)?,
                        created_at: r.get(3)?,
                        routing_token: r.get(4)?,
                    })
                },
            )
            .optional()
    }

    // ---- #781 fleet view: bridge probe cache ------------------------------------------

    /// #781: record what a successful `tool` call against `tunnel_id`'s agent revealed
    /// (see [`probe_from_result`] for exactly which part of `result` is kept -- the
    /// reply is untrusted agent output and only an allow-listed subset is ever stored).
    /// `bridge/status` refreshes the agent version, `bridge/config` the readiness flags;
    /// both stamp `probed_at = now`; every other tool is ignored (`Ok(false)`). Owner-
    /// scoped like every write here: `Ok(false)` for an unknown/foreign tunnel id,
    /// nothing stored.
    pub fn record_bridge_probe(
        &self,
        subject: &str,
        tunnel_id: &str,
        tool: &str,
        result: &serde_json::Value,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let Some(update) = probe_from_result(tool, result) else {
            return Ok(false);
        };
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let owned: i64 = tx.query_row(
            "SELECT COUNT(*) FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
            params![tunnel_id, subject],
            |r| r.get(0),
        )?;
        if owned == 0 {
            return Ok(false);
        }
        match update {
            ProbeUpdate::Version(version) => tx.execute(
                "INSERT INTO bridge_probe_cache (tunnel_id, subject, agent_version, readiness_json, probed_at)
                 VALUES (?1, ?2, ?3, NULL, ?4)
                 ON CONFLICT(tunnel_id) DO UPDATE SET
                     subject = excluded.subject,
                     agent_version = excluded.agent_version,
                     probed_at = excluded.probed_at",
                params![tunnel_id, subject, version, now],
            )?,
            ProbeUpdate::Readiness(readiness) => tx.execute(
                "INSERT INTO bridge_probe_cache (tunnel_id, subject, agent_version, readiness_json, probed_at)
                 VALUES (?1, ?2, NULL, ?3, ?4)
                 ON CONFLICT(tunnel_id) DO UPDATE SET
                     subject = excluded.subject,
                     readiness_json = excluded.readiness_json,
                     probed_at = excluded.probed_at",
                params![tunnel_id, subject, serde_json::Value::Object(readiness).to_string(), now],
            )?,
        };
        tx.commit()?;
        Ok(true)
    }

    /// #781: the cached last probe of a tunnel the caller owns -- `None` when no
    /// successful `bridge/status`/`bridge/config` call has been recorded yet, or the
    /// tunnel id is unknown/foreign (same "existence leaks nothing" posture as
    /// [`Self::bridge_grant`]).
    pub fn bridge_probe(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<BridgeProbe>> {
        self.read()
            .query_row(
                "SELECT agent_version, readiness_json, probed_at FROM bridge_probe_cache
                 WHERE tunnel_id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| {
                    Ok(BridgeProbe {
                        agent_version: r.get::<_, Option<String>>(0)?,
                        readiness: r
                            .get::<_, Option<String>>(1)?
                            .and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok())
                            .filter(serde_json::Value::is_object),
                        probed_at: r.get(2)?,
                    })
                },
            )
            .optional()
    }

    /// Enable the public uptime badge for a tunnel the caller owns (#778): mints a fresh
    /// 32-byte random hex `public_id` (same `OsRng` minting as `create`'s routing token)
    /// and stores it, or -- idempotently -- returns the id already stored, so a double
    /// submit never rotates a badge URL the owner has already pasted into a README.
    /// `Ok(None)` for an unknown/foreign tunnel id (nothing is written), same
    /// "existence leaks nothing" posture as `set_bridge_grant`. Owner check, existing-row
    /// lookup and insert run in one transaction under the writer lock.
    pub fn enable_badge(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let owns: bool = tx
            .query_row(
                "SELECT 1 FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !owns {
            return Ok(None);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT public_id FROM tunnel_badges WHERE tunnel_id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(Some(id));
        }
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let public_id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO tunnel_badges (tunnel_id, subject, public_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![tunnel_id, subject, public_id, created_at],
        )?;
        tx.commit()?;
        Ok(Some(public_id))
    }

    /// Disable (revoke) the public uptime badge of a tunnel the caller owns (#778):
    /// deletes the row, so the old `public_id` 404s from the next request on. `Ok(false)`
    /// when nothing was deleted -- no badge was enabled, or the id is unknown/foreign;
    /// callers that must tell those two apart check ownership separately
    /// ([`Self::owns`]), this method itself never confirms a foreign tunnel's existence.
    pub fn disable_badge(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "DELETE FROM tunnel_badges WHERE tunnel_id = ?1 AND subject = ?2",
            params![tunnel_id, subject],
        )?;
        Ok(n > 0)
    }

    /// The current badge `public_id` of a tunnel the caller owns (#778), `None` when no
    /// badge is enabled or the id is unknown/foreign -- the uptime page's "badge state".
    pub fn badge_public_id(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT public_id FROM tunnel_badges WHERE tunnel_id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()
    }

    /// Resolve a public badge id to `(subject, tunnel_id)` (#778) -- the ONE unscoped
    /// read the public `GET /badge/:public_id.svg` route needs, mirroring
    /// [`Self::routing_token_for_hostname`]'s "not acting for a logged-in customer"
    /// precedent. The caller then runs the owner-scoped [`Self::routing_token`] with
    /// the returned pair, so a badge whose tunnel was since revoked (or rehomed)
    /// resolves to nothing rather than to a stale token.
    pub fn badge_lookup(&self, public_id: &str) -> rusqlite::Result<Option<(String, String)>> {
        self.read()
            .query_row(
                "SELECT subject, tunnel_id FROM tunnel_badges WHERE public_id = ?1",
                params![public_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    // ----- end #778 ---------------------------------------------------------------------

    // ===== #780 share links (begin) =====

    /// Mint a share link for a tunnel the caller owns (#780). Returns the plaintext
    /// token exactly once -- only its SHA-256 is stored -- together with the new row's
    /// id. [`ShareLinkMint::NotEligible`] for an unknown or foreign tunnel, or one
    /// without a hostname (there is nothing to share); [`ShareLinkMint::TooMany`] once
    /// the tunnel already has [`MAX_ACTIVE_SHARE_LINKS_PER_TUNNEL`] active links
    /// (unexpired, unrevoked, and -- for single-use -- unused), counted under the same
    /// writer lock as the insert so two concurrent mints cannot both squeeze under the
    /// cap. Whether the login gate is currently ON is deliberately NOT checked here:
    /// the portal refuses to mint while it is off (a link only works while the gate is
    /// on), the gate re-checks at redeem time.
    ///
    /// Opportunistically prunes long-dead rows first ([`Self::prune_share_links`]).
    pub fn mint_share_link(
        &self,
        subject: &str,
        tunnel_id: &str,
        label: Option<&str>,
        ttl_secs: u64,
        single_use: bool,
        now: u64,
    ) -> rusqlite::Result<ShareLinkMint> {
        use base64::Engine;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        tx.execute(
            "DELETE FROM share_links WHERE expires_at < ?1 OR revoked_at < ?1",
            params![now.saturating_sub(SHARE_LINK_PRUNE_AFTER_SECS) as i64],
        )?;
        let hostname: Option<String> = tx
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else {
            return Ok(ShareLinkMint::NotEligible);
        };
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM share_links
             WHERE tunnel_id = ?1 AND revoked_at IS NULL AND expires_at > ?2
               AND (single_use = 0 OR used_at IS NULL)",
            params![tunnel_id, now as i64],
            |r| r.get(0),
        )?;
        if active >= MAX_ACTIVE_SHARE_LINKS_PER_TUNNEL {
            return Ok(ShareLinkMint::TooMany);
        }
        let mut idb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut idb);
        let link_id: String = idb.iter().map(|b| format!("{b:02x}")).collect();
        let mut tokb = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut tokb);
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tokb);
        let expires_at = now.saturating_add(ttl_secs.max(1));
        tx.execute(
            "INSERT INTO share_links
             (id, tunnel_id, subject, hostname, token_hash, label, expires_at, single_use, used_at, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, NULL)",
            params![
                link_id,
                tunnel_id,
                subject,
                hostname,
                share_link_token_hash(&token),
                label.map(str::trim).filter(|l| !l.is_empty()),
                expires_at as i64,
                single_use as i64,
                now as i64
            ],
        )?;
        tx.commit()?;
        Ok(ShareLinkMint::Minted { link_id, token, hostname })
    }

    /// Every share link of a tunnel the caller owns (#780), newest first, revoked and
    /// expired ones included until pruned (the card shows their state). Never the
    /// token -- the store only has its hash anyway. Empty for a foreign/unknown tunnel.
    pub fn share_links_for(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Vec<ShareLinkRow>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, tunnel_id, hostname, label, expires_at, single_use, used_at, created_at, revoked_at
             FROM share_links WHERE tunnel_id = ?1 AND subject = ?2 ORDER BY created_at DESC, id",
        )?;
        let rows = stmt.query_map(params![tunnel_id, subject], |r| {
            Ok(ShareLinkRow {
                id: r.get(0)?,
                tunnel_id: r.get(1)?,
                hostname: r.get(2)?,
                label: r.get(3)?,
                expires_at: r.get(4)?,
                single_use: r.get::<_, i64>(5)? != 0,
                used_at: r.get(6)?,
                created_at: r.get(7)?,
                revoked_at: r.get(8)?,
            })
        })?;
        rows.collect()
    }

    /// Revoke one share link of the caller's (#780): stamps `revoked_at`, after which
    /// `redeem_share_link` refuses the token AND `share_link_active` refuses every gate
    /// session already minted from it. `false` if the link id is unknown, belongs to
    /// another tunnel or owner, or is already revoked.
    pub fn revoke_share_link(&self, subject: &str, tunnel_id: &str, link_id: &str, now: u64) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE share_links SET revoked_at = ?1
             WHERE id = ?2 AND subject = ?3 AND tunnel_id = ?4 AND revoked_at IS NULL",
            params![now as i64, link_id, subject, tunnel_id],
        )?;
        Ok(n > 0)
    }

    /// Redeem a share-link token presented to the gate for `hostname` (#780). Valid iff
    /// the token's hash matches a row, that row was minted for `hostname`, the tunnel
    /// still exists under the same owner and STILL has that hostname (a rehomed hostname
    /// never inherits an old link), the link is neither revoked nor expired, and -- for
    /// single-use -- was never used. A single-use success stamps `used_at` in the same
    /// transaction, so a second presentation of the same token fails. Not owner-scoped:
    /// the caller is the anonymous visitor. `hostname` is matched case-insensitively
    /// (#393).
    pub fn redeem_share_link(&self, hostname: &str, token: &str, now: u64) -> rusqlite::Result<Option<RedeemedLink>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let row: Option<(String, String, i64, Option<i64>, i64, Option<i64>)> = tx
            .query_row(
                "SELECT s.id, s.tunnel_id, s.single_use, s.used_at, s.expires_at, s.revoked_at
                 FROM share_links s
                 JOIN subject_tunnels t ON t.id = s.tunnel_id AND t.subject = s.subject
                 WHERE s.token_hash = ?1 AND s.hostname = ?2 COLLATE NOCASE
                   AND t.hostname = s.hostname COLLATE NOCASE",
                params![share_link_token_hash(token), hostname],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((link_id, tunnel_id, single_use, used_at, expires_at, revoked_at)) = row else {
            return Ok(None);
        };
        let single_use = single_use != 0;
        if revoked_at.is_some() || expires_at <= now as i64 || (single_use && used_at.is_some()) {
            return Ok(None);
        }
        if single_use {
            let n = tx.execute(
                "UPDATE share_links SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
                params![now as i64, link_id],
            )?;
            if n != 1 {
                return Ok(None);
            }
        }
        tx.commit()?;
        Ok(Some(RedeemedLink {
            link_id,
            tunnel_id,
            single_use,
            expires_at: expires_at as u64,
        }))
    }

    /// Whether a gate session minted from share link `link_id` for `hostname` is still
    /// honored (#780): the link exists for that hostname (tunnel still owns it), is not
    /// revoked, and has not expired. `used_at` is deliberately NOT consulted -- a
    /// single-use link's one session lives on until the link's expiry; only a revoke
    /// cuts it short. One primary-key lookup per gate check of a share session.
    pub fn share_link_active(&self, link_id: &str, hostname: &str, now: u64) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM share_links s
                 JOIN subject_tunnels t ON t.id = s.tunnel_id AND t.subject = s.subject
                 WHERE s.id = ?1 AND s.hostname = ?2 COLLATE NOCASE AND t.hostname = s.hostname COLLATE NOCASE
                   AND s.revoked_at IS NULL AND s.expires_at > ?3",
                params![link_id, hostname, now as i64],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Drop share links that expired, or were revoked, more than
    /// [`SHARE_LINK_PRUNE_AFTER_SECS`] ago (#780); returns how many. Also run
    /// opportunistically by [`Self::mint_share_link`].
    pub fn prune_share_links(&self, now: u64) -> rusqlite::Result<usize> {
        self.writer.lock_safe().execute(
            "DELETE FROM share_links WHERE expires_at < ?1 OR revoked_at < ?1",
            params![now.saturating_sub(SHARE_LINK_PRUNE_AFTER_SECS) as i64],
        )
    }

    // ===== #780 share links (end) =====

    /// Every tunnel the caller owns with the REST bridge turned on (`mode != "off"`),
    /// paired with that mode -- the portal discovery page's (`/portal/rest-bridges`)
    /// source list. Whether an "ephemeral" entry is actually SHOWN (only while its
    /// tunnel is observed as currently connected) is the caller's job, same division
    /// of responsibility as `set_rest_bridge_mode`'s doc comment: this store holds no
    /// live connection state.
    pub fn rest_bridges_for_subject(&self, subject: &str) -> rusqlite::Result<Vec<(SubjectTunnel, String)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, name, hostname, created_at, routing_token, rest_bridge_mode FROM subject_tunnels
             WHERE subject = ?1 AND rest_bridge_mode != 'off' ORDER BY name",
        )?;
        let rows = stmt.query_map(params![subject], |r| {
            Ok((
                SubjectTunnel {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    hostname: r.get(2)?,
                    created_at: r.get(3)?,
                    routing_token: r.get(4)?,
                },
                r.get::<_, String>(5)?,
            ))
        })?;
        rows.collect()
    }

    /// Owner-scoped rename of a tunnel's display name (2026-09-01, operator ask:
    /// `name` was previously settable only at creation, with no way to relabel
    /// an existing tunnel to keep a growing list distinguishable/filterable).
    /// `Ok(false)` for an unknown tunnel id or one owned by someone else --
    /// same "existence leaks nothing" posture as `set_topology_link`. Trimmed
    /// and capped at 60 chars (same order of magnitude as `set_agent_label`'s
    /// 40-char topology-agent label cap); empty-after-trim is rejected rather
    /// than silently clearing, since `name` is `NOT NULL` in the schema and a
    /// blank tunnel title would be worse than the rename failing outright.
    pub fn rename(&self, subject: &str, tunnel_id: &str, name: &str) -> Result<bool, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("name must not be empty".to_string());
        }
        if trimmed.chars().count() > 60 {
            return Err("name must be 60 characters or fewer".to_string());
        }
        let n = self
            .writer
            .lock_safe()
            .execute(
                "UPDATE subject_tunnels SET name = ?1 WHERE id = ?2 AND subject = ?3",
                params![trimmed, tunnel_id, subject],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Every tunnel the caller owns that is linked to `topology_id`, sorted by
    /// name -- for the Topology Editor's own "linked tunnels" panel. Grant
    /// management itself stays on each tunnel's existing `/portal/tunnels/:id/grants`
    /// page; this only makes those tunnels discoverable from inside the editor.
    pub fn tunnels_linked_to_topology(&self, subject: &str, topology_id: &str) -> rusqlite::Result<Vec<SubjectTunnel>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, name, hostname, created_at, routing_token FROM subject_tunnels
             WHERE subject = ?1 AND topology_id = ?2 ORDER BY name",
        )?;
        let rows = stmt.query_map(params![subject, topology_id], |r| {
            Ok(SubjectTunnel {
                id: r.get(0)?,
                name: r.get(1)?,
                hostname: r.get(2)?,
                created_at: r.get(3)?,
                routing_token: r.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// Whether the login gate is enabled for `hostname` (#382-follow). Unscoped
    /// by design: [`GET /gate/check`] only ever knows the visitor's target
    /// hostname (from Caddy's `forward_auth`), never a tunnel id or its owner --
    /// this is the one lookup the gate-check path needs, mirroring
    /// [`routing_token_for_hostname`](Self::routing_token_for_hostname)'s same
    /// hostname-only shape.
    /// #393: `hostname` here is caller-supplied (the gate derives it from
    /// `X-Forwarded-Host`/`?host=`), matched against whatever casing this
    /// tunnel's hostname happened to be stored with -- `COLLATE NOCASE`
    /// (DNS hostnames are case-insensitive, RFC 4343, the same reasoning
    /// `email`'s own `.to_ascii_lowercase()` normalization already applies
    /// elsewhere in this file) so a casing mismatch can never make this
    /// return a false `false` -- which `gate_check` reads as "gate not
    /// required", admitting the request with **no authentication at all**.
    pub fn require_login_for_hostname(&self, hostname: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT require_login FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE",
                params![hostname],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|n| n != 0)
            .unwrap_or(false))
    }

    /// ADR-0025 (admin console): mark `hostname` disabled -- the enforcer,
    /// [`Self::is_hostname_disabled`], is consulted by `portal_api::
    /// authorize_hostname` (every path that would (re-)authorize a hostname at
    /// the edge funnels through that one function), so once this returns, no
    /// future authorize-host push for `hostname` succeeds until
    /// [`Self::enable_hostname`] reverses it. Idempotent: disabling an
    /// already-disabled hostname just refreshes who/when.
    pub fn disable_hostname(&self, hostname: &str, disabled_by: &str, at: i64) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "INSERT INTO disabled_hostnames (hostname, disabled_by, disabled_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(hostname) DO UPDATE SET disabled_by = excluded.disabled_by, disabled_at = excluded.disabled_at",
            params![hostname, disabled_by, at],
        )?;
        Ok(())
    }

    /// Reverse [`Self::disable_hostname`]. Returns whether a row was actually
    /// removed (`false` if `hostname` wasn't disabled). Deliberately does NOT
    /// re-push the edge authorize-host call itself -- disabling one revoked the
    /// tunnel's live routing-token registration (see the `/admin-ui/hostnames/
    /// :host/disable` handler), so simply lifting the block here only permits
    /// the NEXT ordinary authorize_hostname call (e.g. the owner recreating the
    /// tunnel) to succeed again.
    pub fn enable_hostname(&self, hostname: &str) -> rusqlite::Result<bool> {
        let n = self
            .writer
            .lock_safe()
            .execute("DELETE FROM disabled_hostnames WHERE hostname = ?1", params![hostname])?;
        Ok(n > 0)
    }

    /// Whether `hostname` is currently admin-disabled -- the one check
    /// [`crate::portal_api::authorize_hostname`] makes before ever pushing an
    /// authorize-host call to the edge (ADR-0025's "flag needs an enforcer"
    /// discipline, same shape as [`crate::accounts::AccountId`]'s block flag).
    pub fn is_hostname_disabled(&self, hostname: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM disabled_hostnames WHERE hostname = ?1",
                params![hostname],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Every disabled hostname, most-recently-disabled first -- the admin
    /// console's own visibility into what it has blocked.
    pub fn list_disabled_hostnames(&self) -> rusqlite::Result<Vec<DisabledHostnameRow>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT hostname, disabled_by, disabled_at FROM disabled_hostnames ORDER BY disabled_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DisabledHostnameRow {
                    hostname: r.get(0)?,
                    disabled_by: r.get(1)?,
                    disabled_at: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// #501: enable/disable the "any authenticated account may enter" mode for a
    /// tunnel the caller owns. Only meaningful while `require_login` is on; the
    /// allow-list is ignored while this is set. `false` if the id is unknown or
    /// owned by someone else.
    pub fn set_allow_any_login(&self, subject: &str, tunnel_id: &str, enabled: bool) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET allow_any_login = ?1 WHERE id = ?2 AND subject = ?3",
            params![enabled as i64, tunnel_id, subject],
        )?;
        Ok(n > 0)
    }

    /// #517 V3: the OWNER opts a tunnel into (or out of) direct serving, supplying
    /// the endpoint (`ip:port`) their agent is reachable on. Owner-scoped (`false`
    /// if unknown/foreign). Enabling only ARMS the feature -- the direct DNS record
    /// is published later, and only after an external reachability probe actually
    /// succeeds (the `fold_probe` hysteresis, slice 3+). Disabling clears the probe
    /// state so a re-enable starts fresh.
    pub fn set_direct_serving(
        &self,
        subject: &str,
        tunnel_id: &str,
        enabled: bool,
        endpoint: Option<&str>,
    ) -> rusqlite::Result<bool> {
        // #970: this endpoint is later dialed FROM the control plane by
        // probe_reachable, and -- once probed reachable -- published as the
        // tunnel's advertised direct-serving record. Reject anything that
        // isn't global-unicast before it's ever persisted, same check (and
        // same reasoning) as upgrade.rs's offered_endpoint_is_safe: an owner
        // could otherwise point this at an internal address and use the
        // probe as a port-scan oracle, or get it published as a public
        // record pointing at a private address once DNS wiring lands.
        if enabled {
            if let Some(ep) = endpoint {
                let safe = ep.parse::<std::net::SocketAddr>().is_ok_and(ct_common::channel::is_global_unicast);
                if !safe {
                    eprintln!(
                        "ct-cp: storage: set_direct_serving refused a non-global-unicast endpoint \
                         {ep:?} (#970) for tunnel {tunnel_id}"
                    );
                    return Ok(false);
                }
            }
        }
        let conn = self.writer.lock_safe();
        let n = if enabled {
            conn.execute(
                "UPDATE subject_tunnels SET direct_enabled = 1, direct_endpoint = ?1 \
                 WHERE id = ?2 AND subject = ?3",
                params![endpoint, tunnel_id, subject],
            )?
        } else {
            // Disabling resets the whole probe state -- a later re-enable must not
            // resume a stale hysteresis streak or a lingering advertised flag.
            conn.execute(
                "UPDATE subject_tunnels SET direct_enabled = 0, direct_advertised = 0, \
                 direct_failures = 0, direct_probed_at = NULL WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
            )?
        };
        Ok(n > 0)
    }

    /// #517 V3: a tunnel's direct-serving config as the portal renders it --
    /// `(enabled, endpoint, advertised)`; `None` for an unknown/foreign tunnel.
    pub fn direct_serving(
        &self,
        subject: &str,
        tunnel_id: &str,
    ) -> rusqlite::Result<Option<(bool, Option<String>, bool)>> {
        self.read()
            .query_row(
                "SELECT direct_enabled, direct_endpoint, direct_advertised \
                 FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)? != 0)),
            )
            .optional()
    }

    /// #970 (test-only): [`set_direct_serving`](Self::set_direct_serving)'s global-unicast
    /// guard means a loopback endpoint -- the only kind of "genuinely reachable" address a
    /// test sandbox can actually bind to -- can no longer reach storage through the real
    /// API. Tests of [`crate::direct_serving::sweep_probes`]'s own wiring (reachable ->
    /// Publish, persisted correctly) that need a real live listener bypass the guard
    /// through here instead, same pattern as other `_for_test` escape hatches in this
    /// codebase (e.g. `AcmeDnsStore::hold_read_lock_for_test`) -- never compiled into a
    /// release build.
    #[cfg(test)]
    pub(crate) fn set_direct_serving_endpoint_unchecked_for_test(&self, tunnel_id: &str, endpoint: &str) -> rusqlite::Result<()> {
        self.writer
            .lock_safe()
            .execute("UPDATE subject_tunnels SET direct_enabled = 1, direct_endpoint = ?1 WHERE id = ?2", params![endpoint, tunnel_id])?;
        Ok(())
    }

    /// #517 V3: every direct-serving-ENABLED tunnel with an endpoint, as
    /// `(tunnel_id, hostname, endpoint, DirectServingState)` -- the probe loop's
    /// work list. Not owner-scoped (this is the CP's own background sweep, not a
    /// user request). A row with no hostname is skipped (nothing to publish a
    /// record for).
    pub fn direct_serving_candidates(
        &self,
    ) -> rusqlite::Result<Vec<(String, String, String, crate::direct_serving::DirectServingState)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, hostname, direct_endpoint, direct_advertised, direct_failures \
             FROM subject_tunnels \
             WHERE direct_enabled = 1 AND direct_endpoint IS NOT NULL AND hostname IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                crate::direct_serving::DirectServingState {
                    advertised: r.get::<_, i64>(3)? != 0,
                    consecutive_failures: r.get::<_, i64>(4)? as u32,
                },
            ))
        })?;
        rows.collect()
    }

    /// #517 V3: persist the post-probe hysteresis state for one tunnel (the CP
    /// loop calls this after `fold_probe`), stamping the probe time. Not
    /// owner-scoped -- same background-sweep rationale as
    /// [`direct_serving_candidates`](Self::direct_serving_candidates).
    pub fn record_direct_probe(
        &self,
        tunnel_id: &str,
        state: crate::direct_serving::DirectServingState,
        now: u64,
    ) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET direct_advertised = ?1, direct_failures = ?2, \
             direct_probed_at = ?3 WHERE id = ?4",
            params![state.advertised as i64, state.consecutive_failures as i64, now as i64, tunnel_id],
        )?;
        Ok(())
    }

    /// #501: whether "any authenticated account" mode is on for a tunnel the caller
    /// owns (`None` if unknown/foreign) -- for rendering the portal checkbox.
    pub fn allow_any_login(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<bool>> {
        self.read()
            .query_row(
                "SELECT allow_any_login FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.map(|n| n != 0))
    }

    /// #501: the gate-path lookup, hostname-keyed like
    /// [`require_login_for_hostname`](Self::require_login_for_hostname) and with the
    /// same #393 `COLLATE NOCASE` reasoning. A false `false` here only ever makes the
    /// gate STRICTER (falls back to the allow-list), never more permissive.
    pub fn allow_any_login_for_hostname(&self, hostname: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT allow_any_login FROM subject_tunnels WHERE hostname = ?1 COLLATE NOCASE",
                params![hostname],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|n| n != 0)
            .unwrap_or(false))
    }

    /// Add `email` to the login gate's allow-list for a tunnel the caller owns
    /// (#382-follow), keyed by the tunnel's current hostname. `false` if the id
    /// is unknown, owned by someone else, or has no hostname yet.
    /// [`login_allowlist_add`](Self::login_allowlist_add) with two caps on NEW entries: per
    /// tunnel (hostname) and per owner (all of the caller's tunnels together). An address that
    /// is already listed is refreshed without counting, and lists above a cap lowered later
    /// stay as they are.
    pub fn login_allowlist_add_capped(
        &self,
        subject: &str,
        tunnel_id: &str,
        email: &str,
        now: u64,
        max_per_tunnel: u32,
        max_per_owner: u32,
    ) -> rusqlite::Result<AddOutcome> {
        let conn = self.writer.lock_safe();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(AddOutcome::NotOwner) };
        let email = email.to_ascii_lowercase();
        let present = conn
            .query_row(
                "SELECT 1 FROM tunnel_login_allowlist WHERE hostname = ?1 AND email = ?2",
                params![hostname, email],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !present {
            let per_tunnel: u32 = conn.query_row(
                "SELECT COUNT(*) FROM tunnel_login_allowlist WHERE hostname = ?1",
                params![hostname],
                |r| r.get(0),
            )?;
            let per_owner: u32 = conn.query_row(
                "SELECT COUNT(*) FROM tunnel_login_allowlist a
                 WHERE a.hostname IN (SELECT hostname FROM subject_tunnels WHERE subject = ?1 AND hostname IS NOT NULL)",
                params![subject],
                |r| r.get(0),
            )?;
            if per_tunnel >= max_per_tunnel || per_owner >= max_per_owner {
                return Ok(AddOutcome::OverLimit);
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO tunnel_login_allowlist (hostname, email, added_by, added_at) VALUES (?1, ?2, ?3, ?4)",
            params![hostname, email, subject, now as i64],
        )?;
        Ok(AddOutcome::Added)
    }

    pub fn login_allowlist_add(
        &self,
        subject: &str,
        tunnel_id: &str,
        email: &str,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(false) };
        conn.execute(
            "INSERT OR REPLACE INTO tunnel_login_allowlist (hostname, email, added_by, added_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![hostname, email.to_ascii_lowercase(), subject, now as i64],
        )?;
        Ok(true)
    }

    /// Remove `email` from a tunnel's login-gate allow-list (#382-follow),
    /// owner-scoped like [`login_allowlist_add`](Self::login_allowlist_add).
    pub fn login_allowlist_remove(&self, subject: &str, tunnel_id: &str, email: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(false) };
        conn.execute(
            "DELETE FROM tunnel_login_allowlist WHERE hostname = ?1 AND email = ?2",
            params![hostname, email.to_ascii_lowercase()],
        )?;
        Ok(true)
    }

    /// List a tunnel's login-gate allow-listed emails (#382-follow), owner-scoped:
    /// `None` if the id is unknown, owned by someone else, or has no hostname yet.
    pub fn login_allowlist_list(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<Vec<String>>> {
        let conn = self.read();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(None) };
        let mut stmt =
            conn.prepare("SELECT email FROM tunnel_login_allowlist WHERE hostname = ?1 ORDER BY added_at ASC")?;
        let rows = stmt.query_map(params![hostname], |r| r.get::<_, String>(0))?;
        Ok(Some(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }

    /// Whether `email` is allow-listed for `hostname`'s login gate (#382-follow).
    /// Unscoped like [`require_login_for_hostname`](Self::require_login_for_hostname)
    /// -- the one check `GET /portal/callback` needs after a successful gate login.
    /// #393: same reasoning as [`require_login_for_hostname`](Self::require_login_for_hostname)
    /// -- `hostname` is caller-supplied, matched case-insensitively against
    /// whichever casing `login_allowlist_add` originally stored (it always
    /// mirrors `subject_tunnels.hostname`'s own casing at add-time, which may
    /// predate this fix).
    pub fn email_allowed_for_hostname(&self, hostname: &str, email: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM tunnel_login_allowlist WHERE hostname = ?1 COLLATE NOCASE AND email = ?2",
                params![hostname, email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Record a self-service access-request for a gated hostname (#382-follow,
    /// issue #18): a visitor who fails `GET /gate/callback`'s allow-list check
    /// otherwise had no real next step. Only accepted for a hostname that
    /// currently has the login gate enabled -- rejects everything else so this
    /// can't be used to leave requests against an arbitrary, non-gated
    /// hostname (or a typo'd/nonexistent one). Idempotent per (hostname,
    /// email): resubmitting refreshes the note/timestamp, never grows an
    /// unbounded duplicate queue.
    /// #431: bound on distinct pending access requests per hostname -- resubmits
    /// under the same email are idempotent and never count against this, only
    /// genuinely distinct emails do.
    const MAX_PENDING_ACCESS_REQUESTS_PER_HOSTNAME: i64 = 500;

    pub fn record_access_request(&self, hostname: &str, email: &str, note: &str, now: u64) -> rusqlite::Result<bool> {
        // Canonical form before storing: the gate check matches NOCASE, but the key and
        // the per-hostname cap below are exact, so case variants of one host would each
        // get their own 500-row budget.
        let Some(hostname) = ct_common::normalize_hostname(hostname) else {
            return Ok(false);
        };
        let hostname = hostname.as_str();
        if !self.require_login_for_hostname(hostname)? {
            return Ok(false);
        }
        let conn = self.writer.lock_safe();
        conn.execute(
            "INSERT INTO gate_access_requests (hostname, email, note, requested_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(hostname, email) DO UPDATE SET note = excluded.note, requested_at = excluded.requested_at",
            params![hostname, email.to_ascii_lowercase(), note, now as i64],
        )?;
        conn.execute(
            "DELETE FROM gate_access_requests WHERE hostname = ?1 AND email NOT IN (
                 SELECT email FROM gate_access_requests WHERE hostname = ?1
                 ORDER BY requested_at DESC LIMIT ?2
             )",
            params![hostname, Self::MAX_PENDING_ACCESS_REQUESTS_PER_HOSTNAME],
        )?;
        Ok(true)
    }

    /// Pending self-service access requests for a tunnel the caller owns
    /// (#382-follow), owner-scoped like
    /// [`login_allowlist_list`](Self::login_allowlist_list): `None` if the id is
    /// unknown, owned by someone else, or has no hostname yet. Oldest first, so
    /// the owner reviews in the order requests actually arrived.
    pub fn pending_access_requests(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<Vec<(String, String, i64)>>> {
        let conn = self.read();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(None) };
        // #393: gate_access_requests rows were written under the GATE's own caller-
        // supplied hostname casing (record_access_request), which may not match
        // subject_tunnels' canonical casing fetched above -- COLLATE NOCASE so a
        // request never silently goes missing from the owner's own pending-requests
        // view over a casing mismatch.
        let mut stmt = conn.prepare(
            "SELECT email, note, requested_at FROM gate_access_requests WHERE hostname = ?1 COLLATE NOCASE ORDER BY requested_at ASC",
        )?;
        let rows = stmt.query_map(params![hostname], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
        })?;
        Ok(Some(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }

    /// #437: batched form of [`Self::require_login`] for the tunnels-page render
    /// loop -- one query for every row instead of one query per row. Keyed by
    /// tunnel id; a row with no entry means "off" (matching the original's
    /// `unwrap_or(false)` caller-side default).
    /// #501: returns `(require_login, allow_any_login)` per tunnel in one query --
    /// the tunnels-page render needs both checkboxes' state anyway.
    pub fn require_login_batch(
        &self,
        subject: &str,
        tunnel_ids: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, (bool, bool)>> {
        if tunnel_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(tunnel_ids.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT id, require_login, allow_any_login FROM subject_tunnels WHERE subject = ?1 AND id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_iter = std::iter::once(subject).chain(tunnel_ids.iter().copied());
        let rows = stmt.query_map(rusqlite::params_from_iter(params_iter), |r| {
            Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0)))
        })?;
        rows.collect()
    }

    /// Batched form of [`Self::topology_link`] for the tunnels-page render loop
    /// (same shape/rationale as [`Self::require_login_batch`] above). Keyed by
    /// tunnel id; a row with no entry, or a `NULL topology_id`, both mean "not
    /// linked" -- narrowed to that at the call site same as the other batched
    /// lookups here.
    pub fn topology_link_batch(
        &self,
        subject: &str,
        tunnel_ids: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, String>> {
        if tunnel_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(tunnel_ids.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT id, topology_id FROM subject_tunnels WHERE subject = ?1 AND id IN ({placeholders}) AND topology_id IS NOT NULL"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_iter = std::iter::once(subject).chain(tunnel_ids.iter().copied());
        let rows = stmt.query_map(rusqlite::params_from_iter(params_iter), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.collect()
    }

    /// Batch [`Self::rest_bridge_mode`] for the tunnels page's card list -- one query
    /// instead of one per row, same shape and reason as [`Self::topology_link_batch`].
    /// Unlike that one, this INCLUDES `"off"` rows (every tunnel has SOME mode, never
    /// `NULL`) so the caller can tell "no row returned" apart from "explicitly off"
    /// with a plain `.get(id).cloned().unwrap_or_else(|| "off".to_string())` default.
    pub fn rest_bridge_mode_batch(
        &self,
        subject: &str,
        tunnel_ids: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, String>> {
        if tunnel_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(tunnel_ids.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT id, rest_bridge_mode FROM subject_tunnels WHERE subject = ?1 AND id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_iter = std::iter::once(subject).chain(tunnel_ids.iter().copied());
        let rows = stmt.query_map(rusqlite::params_from_iter(params_iter), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.collect()
    }

    /// #437: batched form of [`Self::login_allowlist_list`] +
    /// [`Self::pending_access_requests`] together for the tunnels-page render loop
    /// -- both derive from the same owned-tunnel id->hostname mapping, so one pass
    /// resolves it and two `IN (...)` queries (instead of one query per tunnel per
    /// concern) fetch the allowlist and pending requests for every hostname at
    /// once. Keyed by tunnel id, matching the per-row lookup callers already do;
    /// a row with no entry means "no hostname yet" (same as the originals'
    /// `Option` return narrowing to empty-default at the call site).
    pub fn allowlist_and_pending_batch(
        &self,
        subject: &str,
        tunnel_ids: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, (Vec<String>, Vec<(String, String, i64)>)>> {
        if tunnel_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(tunnel_ids.len()).collect::<Vec<_>>().join(",");
        let id_hostname_sql =
            format!("SELECT id, hostname FROM subject_tunnels WHERE subject = ?1 AND id IN ({placeholders})");
        let mut stmt = conn.prepare(&id_hostname_sql)?;
        let params_iter = std::iter::once(subject).chain(tunnel_ids.iter().copied());
        let id_to_hostname: Vec<(String, Option<String>)> = stmt
            .query_map(rusqlite::params_from_iter(params_iter), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let hostnames: Vec<&str> = id_to_hostname.iter().filter_map(|(_, h)| h.as_deref()).collect();
        let mut out = std::collections::HashMap::with_capacity(id_to_hostname.len());
        if hostnames.is_empty() {
            for (id, _) in id_to_hostname {
                out.insert(id, (Vec::new(), Vec::new()));
            }
            return Ok(out);
        }

        let host_placeholders = std::iter::repeat("?").take(hostnames.len()).collect::<Vec<_>>().join(",");
        let allow_sql = format!(
            "SELECT hostname, email FROM tunnel_login_allowlist WHERE hostname IN ({host_placeholders}) ORDER BY added_at ASC"
        );
        let mut allow_by_host: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        {
            let mut stmt = conn.prepare(&allow_sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(hostnames.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (hostname, email) = row?;
                allow_by_host.entry(hostname.to_ascii_lowercase()).or_default().push(email);
            }
        }

        let pending_sql = format!(
            "SELECT hostname, email, note, requested_at FROM gate_access_requests
             WHERE hostname IN ({host_placeholders}) COLLATE NOCASE ORDER BY requested_at ASC"
        );
        let mut pending_by_host: std::collections::HashMap<String, Vec<(String, String, i64)>> =
            std::collections::HashMap::new();
        {
            let mut stmt = conn.prepare(&pending_sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(hostnames.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
            })?;
            for row in rows {
                let (hostname, email, note, requested_at) = row?;
                pending_by_host.entry(hostname.to_ascii_lowercase()).or_default().push((email, note, requested_at));
            }
        }

        for (id, hostname) in id_to_hostname {
            let key = hostname.map(|h| h.to_ascii_lowercase());
            let allow = key.as_ref().and_then(|k| allow_by_host.get(k)).cloned().unwrap_or_default();
            let pending = key.as_ref().and_then(|k| pending_by_host.get(k)).cloned().unwrap_or_default();
            out.insert(id, (allow, pending));
        }
        Ok(out)
    }

    /// Dismiss a pending access request (#382-follow), owner-scoped like
    /// [`pending_access_requests`](Self::pending_access_requests). Used both
    /// when the owner explicitly declines a request and, from
    /// `login_allowlist_add_route`, to clear a request once its email has
    /// actually been granted access so it doesn't linger as "pending" after
    /// being satisfied.
    pub fn dismiss_access_request(&self, subject: &str, tunnel_id: &str, email: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let hostname: Option<String> = conn
            .query_row(
                "SELECT hostname FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(hostname) = hostname else { return Ok(false) };
        // #393: same reasoning as pending_access_requests just above.
        let n = conn.execute(
            "DELETE FROM gate_access_requests WHERE hostname = ?1 COLLATE NOCASE AND email = ?2",
            params![hostname, email.to_ascii_lowercase()],
        )?;
        Ok(n > 0)
    }

    /// The routing token of a tunnel `subject` is **authorized** to use — as its
    /// owner or via a grant (#29) — or `None` otherwise. This is what lets a
    /// grantee obtain the shared tunnel's install/connection material, giving a
    /// grant real effect rather than only bookkeeping.
    pub fn routing_token_if_authorized(
        &self,
        subject: &str,
        tunnel_id: &str,
    ) -> rusqlite::Result<Option<String>> {
        let conn = self.read();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT subject, routing_token FROM subject_tunnels WHERE id = ?1",
                params![tunnel_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((owner, token)) = row else {
            return Ok(None);
        };
        if owner == subject {
            return Ok(Some(token));
        }
        let granted = Self::has_grant(&conn, tunnel_id, subject)?.then_some(1i64);
        Ok(granted.map(|_| token))
    }

    /// The public hostname of a tunnel `subject` is **authorized** to use — same
    /// owner-or-grantee rule as [`Self::routing_token_if_authorized`] — or `None`
    /// if unauthorized, unknown, or the tunnel simply has no hostname assigned
    /// (a Mesh-Plane-only tunnel). Lets the install page hand the agent its own
    /// already-assigned hostname instead of the agent copying it by hand from
    /// the tunnels list.
    pub fn hostname_if_authorized(
        &self,
        subject: &str,
        tunnel_id: &str,
    ) -> rusqlite::Result<Option<String>> {
        let conn = self.read();
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT subject, hostname FROM subject_tunnels WHERE id = ?1",
                params![tunnel_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((owner, hostname)) = row else {
            return Ok(None);
        };
        if owner == subject {
            return Ok(hostname);
        }
        let granted = Self::has_grant(&conn, tunnel_id, subject)?.then_some(1i64);
        Ok(granted.and(hostname))
    }

    /// List every tunnel `subject` is authorized to use — the ones they own plus
    /// the ones shared with them (#29) — each flagged with whether they own it
    /// (owned tunnels get the management actions; shared ones are read-only).
    pub fn list_authorized_for_subject(
        &self,
        subject: &str,
    ) -> rusqlite::Result<Vec<(SubjectTunnel, bool)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT id, name, hostname, created_at, routing_token, subject = ?1
             FROM subject_tunnels
             WHERE subject = ?1
                OR id IN (SELECT tunnel_id FROM tunnel_grants WHERE grantee = ?1)
             ORDER BY created_at DESC, id",
        )?;
        let rows = stmt.query_map(params![subject], |r| {
            Ok((
                SubjectTunnel {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    hostname: r.get(2)?,
                    created_at: r.get(3)?,
                    routing_token: r.get(4)?,
                },
                r.get::<_, i64>(5)? != 0,
            ))
        })?;
        rows.collect()
    }

    /// The routing token bound to `hostname`, unscoped by subject (#233): the
    /// admission broker/loop operates on hostnames directly (it isn't acting
    /// on behalf of any particular logged-in customer), so it needs the
    /// token to push a channel-tier update to the edge the same way
    /// [`crate::portal_api`]'s `authorize_hostname` already does. Mirrors
    /// [`Self::all`]'s "admin/migration read, deliberately not customer-facing"
    /// precedent rather than reusing the owner-scoped lookups above.
    pub fn routing_token_for_hostname(&self, hostname: &str) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT routing_token FROM subject_tunnels WHERE hostname = ?1",
                params![hostname],
                |r| r.get(0),
            )
            .optional()
    }

    /// Rot/Gelb/Grün certificate-tier state for `hostname` (#233), or `None`
    /// if no tunnel has this hostname. `queue_position` counts only rows
    /// genuinely ahead in line (status='gelb', claim_state='none', earlier
    /// `queued_at`) and is `None` once a claim has been offered or the
    /// hostname is already `gruen` -- a queue position stops meaning anything
    /// the moment a hostname leaves the "waiting" sub-state.
    pub fn cert_admission_for_hostname(&self, hostname: &str) -> rusqlite::Result<Option<CertAdmission>> {
        let conn = self.read();
        let row: Option<(String, Option<String>, String, Option<i64>, Option<i64>, bool)> = conn
            .query_row(
                "SELECT status, assigned_ca, claim_state, claim_deadline, queued_at, cert_claim_opt_out
                 FROM subject_tunnels WHERE hostname = ?1",
                params![hostname],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((status, assigned_ca, claim_state, claim_deadline, queued_at, cert_claim_opt_out)) = row else {
            return Ok(None);
        };
        let queue_position = if status == "gelb" && claim_state == "none" && !cert_claim_opt_out {
            match queued_at {
                Some(qa) => Some(conn.query_row(
                    "SELECT COUNT(*) FROM subject_tunnels
                     WHERE status = 'gelb' AND claim_state = 'none' AND queued_at < ?1 AND cert_claim_opt_out = 0",
                    params![qa],
                    |r| r.get(0),
                )?),
                None => None,
            }
        } else {
            None
        };
        Ok(Some(CertAdmission { status, assigned_ca, claim_state, claim_deadline, queue_position, cert_claim_opt_out }))
    }

    /// Batched form of [`Self::cert_admission_for_hostname`] (#351): a page rendering N
    /// tunnel rows was calling the single-hostname lookup once per row (up to 2N queries
    /// once the `queue_position` sub-query is counted) -- N sequential round trips that
    /// grow with the number of tunnels a page shows, instead of one. Fetches every
    /// requested hostname's row in a single `WHERE hostname IN (...)`, and computes
    /// `queue_position` for the whole batch from one sorted list of queued timestamps
    /// (`partition_point` on a sorted-ascending list is the same count a per-row
    /// `COUNT(*) WHERE queued_at < ?` would produce) instead of one `COUNT(*)` per row.
    /// Two queries total, regardless of how many hostnames are asked for.
    pub fn cert_admission_for_hostnames(
        &self,
        hostnames: &[&str],
    ) -> rusqlite::Result<std::collections::HashMap<String, CertAdmission>> {
        if hostnames.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.read();
        let placeholders = std::iter::repeat("?").take(hostnames.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT hostname, status, assigned_ca, claim_state, claim_deadline, queued_at, cert_claim_opt_out
             FROM subject_tunnels WHERE hostname IN ({placeholders})"
        );
        let rows: Vec<(String, String, Option<String>, String, Option<i64>, Option<i64>, bool)> = conn
            .prepare(&sql)?
            .query_map(rusqlite::params_from_iter(hostnames.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut queued_ats: Vec<i64> = conn
            .prepare(
                "SELECT queued_at FROM subject_tunnels
                 WHERE status = 'gelb' AND claim_state = 'none' AND queued_at IS NOT NULL AND cert_claim_opt_out = 0",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        queued_ats.sort_unstable();

        let mut out = std::collections::HashMap::with_capacity(rows.len());
        for (hostname, status, assigned_ca, claim_state, claim_deadline, queued_at, cert_claim_opt_out) in rows {
            let queue_position = if status == "gelb" && claim_state == "none" && !cert_claim_opt_out {
                queued_at.map(|qa| queued_ats.partition_point(|&x| x < qa) as i64)
            } else {
                None
            };
            out.insert(
                hostname,
                CertAdmission { status, assigned_ca, claim_state, claim_deadline, queue_position, cert_claim_opt_out },
            );
        }
        Ok(out)
    }

    /// Flip a hostname from Rot to Gelb, entering the admission queue for the
    /// first time (`queued_at = now`). No-op (`Ok(false)`) unless the
    /// hostname is currently `rot` -- callers must not clobber later state.
    pub fn enter_gelb_queue(&self, hostname: &str, now: i64) -> rusqlite::Result<bool> {
        let affected = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET status = 'gelb', queued_at = ?2
             WHERE hostname = ?1 AND status = 'rot'",
            params![hostname, now],
        )?;
        Ok(affected > 0)
    }

    /// Every hostname still `rot` -- candidates for the admission loop's
    /// Rot->Gelb safety-net sweep. The caller cross-checks each against the
    /// edge_mesh/edge-authorization side effects that actually make a
    /// hostname reachable before calling [`Self::enter_gelb_queue`]; this
    /// store has no visibility into that, deliberately (edge_mesh is a
    /// separate database with a separate concern).
    pub fn rot_hostnames(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT hostname FROM subject_tunnels WHERE status = 'rot' AND hostname IS NOT NULL")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Every hostname currently in the Gelb tier, any `claim_state` (#229
    /// follow-up: `EdgeState::gelb_hosts` is edge-local, in-memory, and has no
    /// rehydration on restart, unlike the host-authorization map -- an edge
    /// restart silently drops every host back to ordinary SNI passthrough,
    /// which forwards raw TLS bytes to a Gelb-tier's plain-HTTP origin. The
    /// admission sweep re-affirms `channel_tier=gelb` for every row here on each tick
    /// so that gap self-heals within one tick of any edge restart, current or
    /// future, without a new edge-side rehydration protocol.
    pub fn gelb_hostnames(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT hostname FROM subject_tunnels WHERE status = 'gelb' AND hostname IS NOT NULL")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Hostnames queued (Gelb, unclaimed, unassigned) in strict FIFO order --
    /// the admission sweep's candidate list, oldest `queued_at` first.
    pub fn gelb_queue_fifo(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        // CADS-Tunnel#758: `cert_claim_opt_out` rows never surface here -- they stay
        // parked at claim_state='none' forever, by design (the owner said not to
        // bother offering).
        let mut stmt = conn.prepare(
            "SELECT hostname FROM subject_tunnels
             WHERE status = 'gelb' AND claim_state = 'none' AND assigned_ca IS NULL
               AND cert_claim_opt_out = 0
             ORDER BY queued_at ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Offer a claim slot: assign `ca` permanently (nothing else in this store
    /// ever rewrites `assigned_ca` once set -- enforced here by only applying
    /// to a row where it is still `NULL`), open the caller-supplied 48h
    /// window. Returns `false` if the hostname already had a CA assigned
    /// (already offered or already `gruen`) -- a race-safe no-op, not an error.
    pub fn offer_claim(&self, hostname: &str, ca: &str, now: i64, deadline: i64) -> rusqlite::Result<bool> {
        let affected = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels
             SET assigned_ca = ?2, claim_state = 'offered', claim_offered_at = ?3, claim_deadline = ?4
             WHERE hostname = ?1 AND assigned_ca IS NULL",
            params![hostname, ca, now, deadline],
        )?;
        Ok(affected > 0)
    }

    /// Expire every offer whose deadline has passed: clears `assigned_ca` (an
    /// unclaimed offer never consumed real CA capacity, so it must not count
    /// against the "CA assignment is permanent" invariant, which only applies
    /// once a hostname actually completes an issuance) and marks the row
    /// `lapsed`, awaiting an explicit customer re-request. Returns the number
    /// of rows lapsed this sweep.
    pub fn lapse_expired_claims(&self, now: i64) -> rusqlite::Result<usize> {
        // CADS-Tunnel#758: an expired-and-unclaimed offer used to dead-end at
        // `claim_state='lapsed'`, silently sitting there forever until the owner
        // noticed and clicked "reclaim" -- found live affecting 12/17 tunnels on one
        // account at once, including a hostname that had a real multi-hour outage
        // earlier from the same underlying pattern. Now auto-requeues (fresh
        // `queued_at`, same "back of the FIFO queue" semantics `reclaim_cert_slot`
        // already had) instead of dead-ending -- UNLESS the owner has explicitly
        // opted out (`cert_claim_opt_out`), in which case it parks at `claim_state
        // = 'none'` with `queued_at = NULL` and is never reconsidered
        // ([`Self::gelb_queue_fifo`] excludes opted-out rows entirely).
        self.writer.lock_safe().execute(
            "UPDATE subject_tunnels
             SET claim_state = 'none', assigned_ca = NULL, claim_offered_at = NULL, claim_deadline = NULL,
                 queued_at = CASE WHEN cert_claim_opt_out = 0 THEN ?1 ELSE NULL END
             WHERE claim_state = 'offered' AND claim_deadline < ?1",
            params![now],
        )
    }

    /// CADS-Tunnel#797: requeue any row that dead-ended at `claim_state='lapsed'`
    /// *before* [`Self::lapse_expired_claims`]'s auto-requeue existed (#758) --
    /// that fix only fires on a fresh expiry transition, so a row already sitting
    /// at `lapsed` when the fix deployed is never touched again automatically.
    /// Found live twice on the same account (2026-09-03, then again 2026-09-08)
    /// as the "found by accident when a user complains" cycle this closes.
    /// Same semantics as the auto-requeue: back of the FIFO queue, fresh
    /// `queued_at`, skips anything the owner opted out of
    /// (`cert_claim_opt_out`) exactly like [`Self::gelb_queue_fifo`] already
    /// does. Idempotent and safe to call every sweep tick -- a steady state
    /// with no legacy rows left is just a `0`-row update. Returns the number
    /// of rows requeued.
    pub fn requeue_legacy_lapsed_claims(&self, now: i64) -> rusqlite::Result<usize> {
        self.writer.lock_safe().execute(
            "UPDATE subject_tunnels
             SET claim_state = 'none', queued_at = ?1
             WHERE claim_state = 'lapsed' AND cert_claim_opt_out = 0",
            params![now],
        )
    }

    /// Explicit customer re-request after a lapse (#233): back of the queue,
    /// fresh `queued_at`. Deliberately never preserves the old position --
    /// otherwise a customer who simply never claims could keep a permanent
    /// front-of-queue slot for free. No-op (`Ok(false)`) unless the hostname
    /// is both owned by `subject` and actually `lapsed` -- can't be used to
    /// jump a still-waiting, already-offered, or already-`gruen` hostname.
    pub fn reclaim_cert_slot(&self, subject: &str, hostname: &str, now: i64) -> rusqlite::Result<bool> {
        let affected = self.writer.lock_safe().execute(
            "UPDATE subject_tunnels
             SET claim_state = 'none', queued_at = ?3
             WHERE hostname = ?1 AND subject = ?2 AND claim_state = 'lapsed'",
            params![hostname, subject, now],
        )?;
        Ok(affected > 0)
    }

    /// Test-only: simulate a legacy `claim_state='lapsed'` row -- nothing in this
    /// crate's own code produces that state anymore after #758's auto-requeue, but
    /// [`Self::reclaim_cert_slot`] must still recover one correctly (a pre-existing
    /// row from before this migration, or a database that hasn't run a fresh sweep
    /// tick yet). Exposed beyond `storage::tests` (`pub`, not just `#[cfg(test)]` on a
    /// private fn) so `portal_api::tests` can drive the same scenario through the
    /// real HTTP route instead of only unit-testing the store method directly.
    #[cfg(test)]
    pub fn set_lapsed_for_test(&self, hostname: &str) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "UPDATE subject_tunnels SET claim_state = 'lapsed', assigned_ca = NULL, queued_at = NULL \
             WHERE hostname = ?1",
            params![hostname],
        )?;
        Ok(())
    }

    /// Record a completed issuance (#233): flips the hostname to `gruen`
    /// permanently and appends one row to the rate-limit ledger, using
    /// whichever CA this store itself had assigned -- **never** trusting a
    /// CA name the caller (the agent) might supply, so a compromised or
    /// buggy agent cannot misattribute its issuance to a different CA's
    /// budget. Renewals call this again too; that is a harmless idempotent
    /// re-affirmation of `status`/claim fields plus one more (correct) ledger
    /// row, since a renewal *does* consume real CA capacity again. Returns
    /// the CA the ledger entry was recorded against, or `None` if this
    /// hostname somehow had no `assigned_ca` (defensive; should not happen
    /// for a hostname that reached `gelb`+`offered`).
    /// #293: the status flip and the ledger insert run in one transaction --
    /// previously two separate auto-committed statements, so a crash between
    /// them left a hostname permanently `gruen` with no matching
    /// `acme_issuance_log` row. That silently undercounted the CA's real
    /// usage in [`Self::ca_budget_usage`], letting the admission sweep
    /// over-issue against that CA's actual rate limit. Now either both land
    /// or neither does.
    /// #261: only actually flips a hostname to `gruen` if it was in a state where
    /// completing issuance makes sense -- already `gruen` (a renewal's harmless
    /// idempotent re-affirmation, per this fn's own doc above) or `gelb` with a
    /// live `offered` claim (a real admission window this hostname was actually
    /// given). Without this guard, `issuance_complete`'s only real authorization is
    /// "caller holds this hostname's routing token" -- the same token an agent
    /// uses for every other tunnel operation -- so a buggy or malicious agent
    /// could flip straight from `rot` (never even offered a CA) to `gruen`,
    /// which reverts the edge to origin-passthrough for a hostname with no real
    /// certificate: a self-inflicted TLS-handshake outage the DB would then
    /// falsely report as a successful issuance. Returns `Ok(None)` (no ledger
    /// row, no state change) when the precondition isn't met, distinct from the
    /// pre-existing `Ok(None)` for "no assigned_ca on an otherwise-valid row" --
    /// callers that need to tell those apart should check current state first,
    /// same as the guard here does.
    pub fn record_issuance_complete(
        &self,
        hostname: &str,
        domain: &str,
        now: i64,
    ) -> rusqlite::Result<Option<String>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let ca: Option<String> = tx
            .query_row(
                "SELECT assigned_ca FROM subject_tunnels WHERE hostname = ?1",
                params![hostname],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let rows = tx.execute(
            "UPDATE subject_tunnels
             SET status = 'gruen', claim_state = 'none', claim_offered_at = NULL, claim_deadline = NULL,
                 pending_revert = 1
             WHERE hostname = ?1 AND (status = 'gruen' OR (status = 'gelb' AND claim_state = 'offered'))",
            params![hostname],
        )?;
        if rows == 0 {
            tx.commit()?;
            return Ok(None);
        }
        if let Some(ca) = &ca {
            // #407: this endpoint can't distinguish a genuine renewal from a replay/retry —
            // the caller is a customer-controlled agent, not the operator, and nothing
            // previously de-duplicated or rate-limited the ledger insert. Once a hostname is
            // gruen, this guard passes forever, so an unbounded flood of "complete" calls
            // for the SAME hostname could exhaust the whole registered domain's shared CA
            // budget bucket, locking out every other tenant for the rest of the window.
            // Real renewals are ~60 days apart, so a same-hostname floor of
            // MIN_ISSUANCE_LOG_INTERVAL_SECS costs nothing legitimate while bounding the
            // worst case to one ledger entry per hostname per floor window regardless of
            // how many times the endpoint is hit.
            let recent: Option<i64> = tx
                .query_row(
                    "SELECT issued_at FROM acme_issuance_log WHERE hostname = ?1 ORDER BY issued_at DESC LIMIT 1",
                    params![hostname],
                    |r| r.get(0),
                )
                .optional()?;
            let already_logged_recently =
                recent.is_some_and(|last| now.saturating_sub(last) < MIN_ISSUANCE_LOG_INTERVAL_SECS);
            if !already_logged_recently {
                tx.execute(
                    "INSERT INTO acme_issuance_log (ca, domain, hostname, issued_at) VALUES (?1, ?2, ?3, ?4)",
                    params![ca, domain, hostname, now],
                )?;
            }
        }
        tx.commit()?;
        Ok(ca)
    }

    #[cfg(test)]
    pub(crate) fn insert_acme_issuance_log_for_test(&self, ca: &str, domain: &str, hostname: &str, issued_at: i64) {
        self.writer
            .lock_safe()
            .execute(
                "INSERT INTO acme_issuance_log (ca, domain, hostname, issued_at) VALUES (?1, ?2, ?3, ?4)",
                params![ca, domain, hostname, issued_at],
            )
            .unwrap();
    }

    /// #775 item 2: delete `acme_issuance_log` rows issued before `cutoff`. Only safe
    /// while `cutoff` lies further back than both readers' windows -- the CA budget
    /// window ([`Self::ca_budget_usage`]) and the per-hostname replay floor in
    /// [`Self::record_issuance_complete`]; the retention loop enforces that.
    pub fn prune_acme_issuance_log(&self, cutoff: i64) -> rusqlite::Result<usize> {
        self.writer
            .lock_safe()
            .execute("DELETE FROM acme_issuance_log WHERE issued_at < ?1", params![cutoff])
    }

    /// Every Gruen hostname whose `channel_tier=gelb=false` revert push to the edge
    /// hasn't been confirmed successful yet (#264): `issuance_complete`'s push is
    /// best-effort, and a failure (network blip, edge 5xx) used to just get logged
    /// and forgotten -- the DB said Gruen while the edge kept terminating with the
    /// shared wildcard cert forever, since the sweep only ever re-affirmed Gelb
    /// hosts, never reconciled a stuck-Gelb-on-the-edge Gruen host. The admission
    /// sweep retries every row here each tick until [`Self::clear_pending_revert`]
    /// confirms one actually landed.
    pub fn pending_revert_hostnames(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT hostname FROM subject_tunnels WHERE status = 'gruen' AND pending_revert = 1 AND hostname IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// Mark `hostname`'s edge revert push as confirmed (#264) -- called once
    /// [`crate::acme_broker::push_channel_tier`] reports success, so
    /// [`Self::pending_revert_hostnames`] stops retrying it.
    pub fn clear_pending_revert(&self, hostname: &str) -> rusqlite::Result<()> {
        self.writer
            .lock_safe()
            .execute("UPDATE subject_tunnels SET pending_revert = 0 WHERE hostname = ?1", params![hostname])?;
        Ok(())
    }

    /// How many certificates `ca` has issued for `domain` in the trailing
    /// window starting at `since` (completed issuances only, per
    /// [`Self::record_issuance_complete`]'s status as the sole ledger-write
    /// path), plus how many currently-`offered` reservations exist for that
    /// CA -- an offer is a real, if not-yet-consumed, claim on that CA's
    /// budget, and must count against headroom just as much as a completed
    /// issuance so the admission sweep never over-commits a CA's real limit.
    pub fn ca_budget_usage(&self, ca: &str, domain: &str, since: i64) -> rusqlite::Result<(i64, i64)> {
        let conn = self.read();
        let used: i64 = conn.query_row(
            "SELECT COUNT(*) FROM acme_issuance_log WHERE ca = ?1 AND domain = ?2 AND issued_at >= ?3",
            params![ca, domain, since],
            |r| r.get(0),
        )?;
        // #469: `used` is scoped by `domain`, but this was not -- both this function's
        // own doc and its caller treat the two halves as equally per-domain, so they
        // agreed by coincidence in a single-zone deployment. `subject_tunnels` has no
        // `domain` column to filter by directly (only `hostname`), so -- mirroring this
        // crate's own established pattern of a small pure helper duplicated per module
        // rather than shared across one (`acme_broker::registered_domain`,
        // `dns01_challenge::dns01_record_name`) -- fetch the hostnames of in-flight
        // offers and filter in application code, same idea as #405/#464's approach for
        // an unindexable predicate.
        let mut stmt = conn.prepare(
            "SELECT hostname FROM subject_tunnels WHERE assigned_ca = ?1 AND claim_state = 'offered'",
        )?;
        let reserved = stmt
            .query_map(params![ca], |r| r.get::<_, Option<String>>(0))?
            .filter_map(|h| h.ok().flatten())
            .filter(|h| registered_domain(h) == domain)
            .count() as i64;
        Ok((used, reserved))
    }

    /// The owner subject of a tunnel, or `None` if the id is unknown.
    fn owner_of(conn: &Connection, tunnel_id: &str) -> rusqlite::Result<Option<String>> {
        conn.query_row(
            "SELECT subject FROM subject_tunnels WHERE id = ?1",
            params![tunnel_id],
            |r| r.get(0),
        )
        .optional()
    }

    /// Grant `grantee` access to a tunnel the caller owns (#29). Idempotent —
    /// re-granting the same subject is a no-op. Fails with
    /// [`GrantError::NotOwner`] unless `owner` actually owns `tunnel_id`.
    /// [`grant`](Self::grant) with a cap on the number of grantees per tunnel. Re-granting an
    /// existing grantee always passes; grants above a cap that was lowered later stay valid.
    pub fn grant_capped(&self, owner: &str, tunnel_id: &str, grantee: &str, max: u32) -> Result<AddOutcome, GrantError> {
        let conn = self.writer.lock_safe();
        match Self::owner_of(&conn, tunnel_id)? {
            Some(s) if s == owner => {}
            _ => return Ok(AddOutcome::NotOwner),
        }
        let present = conn
            .query_row("SELECT 1 FROM tunnel_grants WHERE tunnel_id = ?1 AND grantee = ?2", params![tunnel_id, grantee], |_| Ok(()))
            .optional()?
            .is_some();
        if !present {
            let n: u32 = conn.query_row("SELECT COUNT(*) FROM tunnel_grants WHERE tunnel_id = ?1", params![tunnel_id], |r| r.get(0))?;
            if n >= max {
                return Ok(AddOutcome::OverLimit);
            }
            conn.execute("INSERT OR IGNORE INTO tunnel_grants (tunnel_id, grantee) VALUES (?1, ?2)", params![tunnel_id, grantee])?;
        }
        Ok(AddOutcome::Added)
    }

    pub fn grant(&self, owner: &str, tunnel_id: &str, grantee: &str) -> Result<(), GrantError> {
        let conn = self.writer.lock_safe();
        match Self::owner_of(&conn, tunnel_id)? {
            Some(s) if s == owner => {}
            _ => return Err(GrantError::NotOwner),
        }
        conn.execute(
            "INSERT OR IGNORE INTO tunnel_grants (tunnel_id, grantee) VALUES (?1, ?2)",
            params![tunnel_id, grantee],
        )?;
        Ok(())
    }

    /// Revoke a subject's grant on a tunnel the caller owns. Returns `true` if a
    /// grant was removed. Fails with [`GrantError::NotOwner`] for non-owners.
    pub fn revoke_grant(
        &self,
        owner: &str,
        tunnel_id: &str,
        grantee: &str,
    ) -> Result<bool, GrantError> {
        let conn = self.writer.lock_safe();
        match Self::owner_of(&conn, tunnel_id)? {
            Some(s) if s == owner => {}
            _ => return Err(GrantError::NotOwner),
        }
        let affected = conn.execute(
            "DELETE FROM tunnel_grants WHERE tunnel_id = ?1 AND grantee = ?2",
            params![tunnel_id, grantee],
        )?;
        Ok(affected > 0)
    }

    /// List the subjects granted access to a tunnel the caller owns, sorted.
    /// Fails with [`GrantError::NotOwner`] for non-owners (so a non-owner cannot
    /// even enumerate who a tunnel is shared with).
    pub fn list_grants(&self, owner: &str, tunnel_id: &str) -> Result<Vec<String>, GrantError> {
        let conn = self.read();
        match Self::owner_of(&conn, tunnel_id)? {
            Some(s) if s == owner => {}
            _ => return Err(GrantError::NotOwner),
        }
        let mut stmt = conn.prepare(
            "SELECT grantee FROM tunnel_grants WHERE tunnel_id = ?1 ORDER BY grantee",
        )?;
        let rows = stmt.query_map(params![tunnel_id], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<Vec<String>>>().map_err(GrantError::Db)
    }

    /// Does `subject` hold a grant on `tunnel_id` (#578)?
    ///
    /// The owner-or-grantee rule existed as three byte-identical `SELECT 1 FROM
    /// tunnel_grants` copies plus a fourth, set-shaped one in
    /// [`Self::list_authorized_for_subject`]. Three of them are now this helper. The
    /// fourth cannot be (it filters a list rather than answering about one subject), so
    /// `every_tunnel_authorization_path_agrees_578` pins all four against each other --
    /// a rule spread across copies diverges silently, and the copy that reads like the
    /// canonical one ([`Self::is_authorized`]) is the one no production path calls.
    fn has_grant(
        conn: &rusqlite::Connection,
        tunnel_id: &str,
        subject: &str,
    ) -> rusqlite::Result<bool> {
        let row: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM tunnel_grants WHERE tunnel_id = ?1 AND grantee = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.is_some())
    }

    /// Whether `subject` may use `tunnel_id`: `true` if it is the owner or holds
    /// a grant (#29) — `false` for an unknown tunnel.
    ///
    /// **Not the live gate, despite reading like it (#578).** This said "the authorization
    /// gate for capability access to a shared tunnel" while having no production caller
    /// anywhere in the workspace; the paths that actually gate access are
    /// [`Self::routing_token_if_authorized`] and [`Self::hostname_if_authorized`], and
    /// [`Self::list_authorized_for_subject`] expresses the same rule set-shaped. Tightening
    /// the rule here alone would change nothing in production, which is exactly the mistake
    /// the old wording invited. `every_tunnel_authorization_path_agrees_578` holds all four
    /// to the same answer.
    pub fn is_authorized(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        let conn = self.read();
        if Self::owner_of(&conn, tunnel_id)?.as_deref() == Some(subject) {
            return Ok(true);
        }
        let granted = Self::has_grant(&conn, tunnel_id, subject)?.then_some(1i64);
        Ok(granted.is_some())
    }
}

// ===== #777 dead-man alerts (begin) =====

/// How many `tunnel_alert_deliveries` rows [`SqliteTunnelStore::record_delivery`] keeps
/// per tunnel -- a card shows the last five, an owner debugging a broken receiver
/// wants a bit more, nobody needs an unbounded log of a flapping tunnel.
pub const ALERT_DELIVERY_KEEP: i64 = 50;

/// One owner-facing `tunnel_alerts` row (#777). Holds **no secret**: the outbound
/// signing key is shown once at creation and only ever read again by the delivery
/// path ([`AlertRow`]), never by a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAlert {
    pub tunnel_id: String,
    pub subject: String,
    pub webhook_url: String,
    pub threshold_secs: i64,
    pub enabled: bool,
    /// `"unknown"` (never evaluated) | `"up"` | `"down"`.
    pub state: String,
    /// Unix seconds the current `state` began -- for `"down"` that is the moment the
    /// tunnel was last known up (the outage start), not when the alert fired.
    pub state_since: i64,
    /// Unix seconds the loop last observed the tunnel up, if ever.
    pub last_seen_hint: Option<i64>,
    pub last_delivery_at: Option<i64>,
    pub last_delivery_status: Option<String>,
    /// Consecutive failed deliveries; reset by the next successful one.
    pub failures: i64,
    pub created_at: i64,
}

/// A [`TunnelAlert`] plus what the delivery path additionally needs: the signing
/// secret and the tunnel's own name + routing token (joined from `subject_tunnels`, so
/// an alert whose tunnel has since been revoked simply never appears here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRow {
    pub alert: TunnelAlert,
    pub secret_hex: String,
    pub name: String,
    pub routing_token: String,
    /// #1023: a state-transition delivery that failed and is waiting to be redelivered on a
    /// later tick; `None` when nothing is pending.
    pub retry: Option<AlertRetry>,
}

/// #1023: the pending redelivery of an alert's last transition event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRetry {
    /// `"tunnel.down"` | `"tunnel.up"` -- the event to send again (the same one that failed).
    pub event: String,
    /// Redeliveries already attempted on later ticks (0 right after the initial failure).
    pub attempts: i64,
    /// Unix seconds before which it is not tried again.
    pub next_at: i64,
}

/// One `tunnel_alert_deliveries` row: what was sent (or refused) when, and how it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDelivery {
    pub id: i64,
    pub tunnel_id: String,
    pub ts: i64,
    /// `"tunnel.down"` | `"tunnel.up"` | `"tunnel.test"`.
    pub event: String,
    /// `"ok"` | `"failed"` | `"skipped"` (rate limit).
    pub status: String,
    pub detail: Option<String>,
}

/// How [`SqliteTunnelStore::upsert_alert`] resolved for an owned tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertUpsert {
    /// A brand-new alert; `secret_hex` is the freshly minted signing secret -- the ONLY
    /// time the store hands it to an owner-facing caller.
    Created { secret_hex: String },
    /// An existing alert had its URL/threshold replaced; the secret is unchanged and
    /// deliberately not returned.
    Updated,
}

/// The `tunnel_alerts` column list every alert read below selects, in
/// `SqliteTunnelStore::alert_from_row`'s index order (alias `a`).
const ALERT_COLUMNS: &str = "a.tunnel_id, a.subject, a.webhook_url, a.threshold_secs, a.enabled, a.state, \
     a.state_since, a.last_seen_hint, a.last_delivery_at, a.last_delivery_status, a.failures, a.created_at";

impl SqliteTunnelStore {
    /// Create or replace the dead-man alert for a tunnel the caller owns (#777). Mints a
    /// 32-byte hex secret on create and KEEPS the existing one on update (rotating it
    /// silently would break the owner's receiver without telling them -- delete and
    /// re-create is the explicit way to rotate). `Ok(None)` for an unknown/foreign
    /// tunnel id, same "existence leaks nothing" posture as `set_bridge_grant`. Does
    /// not validate `webhook_url` -- the portal handler does, before this is called.
    /// An update also resets the observed state to `unknown`, so a changed threshold is
    /// evaluated fresh on the next tick instead of against a stale outage start.
    pub fn upsert_alert(
        &self,
        subject: &str,
        tunnel_id: &str,
        webhook_url: &str,
        threshold_secs: i64,
        now: i64,
    ) -> rusqlite::Result<Option<AlertUpsert>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let owned: bool = tx
            .query_row(
                "SELECT 1 FROM subject_tunnels WHERE id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !owned {
            return Ok(None);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT secret_hex FROM tunnel_alerts WHERE tunnel_id = ?1 AND subject = ?2",
                params![tunnel_id, subject],
                |r| r.get(0),
            )
            .optional()?;
        let outcome = match existing {
            Some(_) => {
                tx.execute(
                    "UPDATE tunnel_alerts
                     SET webhook_url = ?1, threshold_secs = ?2, enabled = 1, state = 'unknown', state_since = ?3,
                         retry_event = NULL, retry_attempts = 0, retry_next_at = NULL
                     WHERE tunnel_id = ?4 AND subject = ?5",
                    params![webhook_url, threshold_secs, now, tunnel_id, subject],
                )?;
                AlertUpsert::Updated
            }
            None => {
                let mut bytes = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                let secret_hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                tx.execute(
                    "INSERT INTO tunnel_alerts
                     (tunnel_id, subject, webhook_url, secret_hex, threshold_secs, enabled, state, state_since, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 1, 'unknown', ?6, ?6)",
                    params![tunnel_id, subject, webhook_url, secret_hex, threshold_secs, now],
                )?;
                AlertUpsert::Created { secret_hex }
            }
        };
        tx.commit()?;
        Ok(Some(outcome))
    }

    /// Remove a tunnel's alert and its delivery log, owner-scoped: `Ok(false)` when
    /// there is no alert, the id is unknown, or the tunnel is someone else's.
    pub fn delete_alert(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<bool> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let n = tx.execute(
            "DELETE FROM tunnel_alerts WHERE tunnel_id = ?1 AND subject = ?2",
            params![tunnel_id, subject],
        )?;
        if n > 0 {
            tx.execute("DELETE FROM tunnel_alert_deliveries WHERE tunnel_id = ?1", params![tunnel_id])?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    fn alert_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TunnelAlert> {
        Ok(TunnelAlert {
            tunnel_id: r.get(0)?,
            subject: r.get(1)?,
            webhook_url: r.get(2)?,
            threshold_secs: r.get(3)?,
            enabled: r.get::<_, i64>(4)? != 0,
            state: r.get(5)?,
            state_since: r.get(6)?,
            last_seen_hint: r.get(7)?,
            last_delivery_at: r.get(8)?,
            last_delivery_status: r.get(9)?,
            failures: r.get(10)?,
            created_at: r.get(11)?,
        })
    }

    /// The owner-facing alert for a tunnel the caller owns, without its secret. `None`
    /// when none is configured or the tunnel is unknown/foreign.
    pub fn alert_for(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<TunnelAlert>> {
        self.read()
            .query_row(
                &format!("SELECT {ALERT_COLUMNS} FROM tunnel_alerts a WHERE a.tunnel_id = ?1 AND a.subject = ?2"),
                params![tunnel_id, subject],
                Self::alert_from_row,
            )
            .optional()
    }

    fn alert_row_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AlertRow> {
        let retry_event: Option<String> = r.get(15)?;
        let retry_attempts: i64 = r.get(16)?;
        let retry_next_at: Option<i64> = r.get(17)?;
        Ok(AlertRow {
            alert: Self::alert_from_row(r)?,
            secret_hex: r.get(12)?,
            name: r.get(13)?,
            routing_token: r.get(14)?,
            retry: retry_event
                .zip(retry_next_at)
                .map(|(event, next_at)| AlertRetry { event, attempts: retry_attempts, next_at }),
        })
    }

    /// The delivery-path view (secret + tunnel name/token) of one owned tunnel's alert
    /// -- the portal's "Test" button. Same owner scoping as [`Self::alert_for`].
    pub fn alert_row_for(&self, subject: &str, tunnel_id: &str) -> rusqlite::Result<Option<AlertRow>> {
        self.read()
            .query_row(
                &format!(
                    "SELECT {ALERT_COLUMNS}, a.secret_hex, t.name, t.routing_token, a.retry_event, a.retry_attempts, a.retry_next_at
                     FROM tunnel_alerts a JOIN subject_tunnels t ON t.id = a.tunnel_id AND t.subject = a.subject
                     WHERE a.tunnel_id = ?1 AND a.subject = ?2"
                ),
                params![tunnel_id, subject],
                Self::alert_row_from_row,
            )
            .optional()
    }

    /// Every enabled alert whose tunnel still exists under the same owner -- the loop's
    /// per-tick work list. Not owner-scoped by design (it IS the cross-owner sweep).
    pub fn all_enabled_alerts(&self) -> rusqlite::Result<Vec<AlertRow>> {
        let conn = self.read();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ALERT_COLUMNS}, a.secret_hex, t.name, t.routing_token, a.retry_event, a.retry_attempts, a.retry_next_at
             FROM tunnel_alerts a JOIN subject_tunnels t ON t.id = a.tunnel_id AND t.subject = a.subject
             WHERE a.enabled = 1 ORDER BY a.tunnel_id"
        ))?;
        let rows = stmt.query_map([], Self::alert_row_from_row)?;
        rows.collect()
    }

    /// The current delivery-path view of one enabled alert, looked up by tunnel id only --
    /// the loop's re-read right before it decides and delivers (#980), because the owner
    /// may have edited or removed the alert since the tick listed it. `None` when the alert
    /// is gone, disabled, or its tunnel was revoked.
    pub fn enabled_alert_row(&self, tunnel_id: &str) -> rusqlite::Result<Option<AlertRow>> {
        self.read()
            .query_row(
                &format!(
                    "SELECT {ALERT_COLUMNS}, a.secret_hex, t.name, t.routing_token, a.retry_event, a.retry_attempts, a.retry_next_at
                     FROM tunnel_alerts a JOIN subject_tunnels t ON t.id = a.tunnel_id AND t.subject = a.subject
                     WHERE a.tunnel_id = ?1 AND a.enabled = 1"
                ),
                params![tunnel_id],
                Self::alert_row_from_row,
            )
            .optional()
    }

    /// Compare-and-set variant of [`Self::set_alert_state`] (#980): writes only while the
    /// alert is still exactly what `seen` describes (same URL, secret, state and state
    /// start, still enabled). An owner's edit resets the state to `unknown`, a delete+create
    /// changes the secret/creation time -- either makes this a no-op, so a decision taken
    /// against the old configuration can never overwrite the new one. `Ok(false)` = lost.
    pub fn set_alert_state_if_unchanged(&self, seen: &AlertRow, state: &str, since: i64) -> rusqlite::Result<bool> {
        self.set_alert_state_and_retry_if_unchanged(seen, state, since, None)
    }

    /// [`set_alert_state_if_unchanged`](Self::set_alert_state_if_unchanged) that also writes the
    /// pending-redelivery marker in the same statement (#1023): `retry = Some((event, attempts,
    /// next_at))` marks `event` for redelivery, `None` clears any marker -- a state change always
    /// retires what was pending for the old state.
    pub fn set_alert_state_and_retry_if_unchanged(
        &self,
        seen: &AlertRow,
        state: &str,
        since: i64,
        retry: Option<(&str, i64, i64)>,
    ) -> rusqlite::Result<bool> {
        let a = &seen.alert;
        let (ev, attempts, next_at) = match retry {
            Some((e, n, t)) => (Some(e), n, Some(t)),
            None => (None, 0, None),
        };
        let n = self.writer.lock_safe().execute(
            "UPDATE tunnel_alerts SET state = ?1, state_since = ?2,
                 retry_event = ?9, retry_attempts = ?10, retry_next_at = ?11
             WHERE tunnel_id = ?3 AND enabled = 1 AND webhook_url = ?4 AND secret_hex = ?5
               AND state = ?6 AND state_since = ?7 AND created_at = ?8",
            params![state, since, a.tunnel_id, a.webhook_url, seen.secret_hex, a.state, a.state_since, a.created_at, ev, attempts, next_at],
        )?;
        Ok(n > 0)
    }

    /// Update only the pending-redelivery marker (state untouched) of the alert `seen` describes,
    /// with the same compare-and-set guard as above (#1023). `None` clears it. `Ok(false)` = the
    /// alert was edited or removed meanwhile; the marker is then left to whoever changed it.
    pub fn set_alert_retry_if_unchanged(
        &self,
        seen: &AlertRow,
        retry: Option<(&str, i64, i64)>,
    ) -> rusqlite::Result<bool> {
        let a = &seen.alert;
        let (ev, attempts, next_at) = match retry {
            Some((e, n, t)) => (Some(e), n, Some(t)),
            None => (None, 0, None),
        };
        let n = self.writer.lock_safe().execute(
            "UPDATE tunnel_alerts SET retry_event = ?1, retry_attempts = ?2, retry_next_at = ?3
             WHERE tunnel_id = ?4 AND enabled = 1 AND webhook_url = ?5 AND secret_hex = ?6
               AND state = ?7 AND state_since = ?8 AND created_at = ?9",
            params![ev, attempts, next_at, a.tunnel_id, a.webhook_url, seen.secret_hex, a.state, a.state_since, a.created_at],
        )?;
        Ok(n > 0)
    }

    /// Record an observed state transition (`"up"` / `"down"` / `"unknown"`) and when
    /// that state began. Not owner-scoped: only the loop calls it, on rows it read from
    /// [`Self::all_enabled_alerts`].
    pub fn set_alert_state(&self, tunnel_id: &str, state: &str, since: i64) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "UPDATE tunnel_alerts SET state = ?1, state_since = ?2 WHERE tunnel_id = ?3",
            params![state, since, tunnel_id],
        )?;
        Ok(())
    }

    /// Note that the loop just observed the tunnel up at `seen_at` -- the reference
    /// point a later outage's threshold is measured from.
    pub fn touch_alert_seen(&self, tunnel_id: &str, seen_at: i64) -> rusqlite::Result<()> {
        self.writer.lock_safe().execute(
            "UPDATE tunnel_alerts SET last_seen_hint = ?1 WHERE tunnel_id = ?2",
            params![seen_at, tunnel_id],
        )?;
        Ok(())
    }

    /// Append one delivery-log row, prune the tunnel's log to [`ALERT_DELIVERY_KEEP`]
    /// rows, and fold the outcome into the alert row's own `last_delivery_*`/`failures`
    /// columns (`ok` resets the failure streak, `failed` extends it, anything else --
    /// a rate-limit `skipped` -- leaves it alone). `detail` must never carry the secret
    /// or the webhook URL's query string; callers sanitize before this point.
    pub fn record_delivery(
        &self,
        tunnel_id: &str,
        ts: i64,
        event: &str,
        status: &str,
        detail: Option<&str>,
    ) -> rusqlite::Result<()> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        tx.execute(
            "INSERT INTO tunnel_alert_deliveries (tunnel_id, ts, event, status, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![tunnel_id, ts, event, status, detail],
        )?;
        prune_deliveries(&tx, tunnel_id)?;
        tx.execute(
            "UPDATE tunnel_alerts
             SET last_delivery_at = ?1,
                 last_delivery_status = ?2,
                 failures = CASE ?2 WHEN 'ok' THEN 0 WHEN 'failed' THEN failures + 1 ELSE failures END
             WHERE tunnel_id = ?3",
            params![ts, status, tunnel_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// #945: spend one slot of `subject`'s hourly delivery budget **before** sending, as one
    /// atomic step. Inside a single immediate write transaction it counts the owner's
    /// deliveries since `ts - 3600` -- finished (`ok`/`failed`) and still-in-flight
    /// (`pending`) alike -- and, only if that is below `limit`, inserts a `pending` row and
    /// returns its id. `Ok(None)` means the budget is spent and nothing was written.
    /// The caller must then call [`finish_delivery`](Self::finish_delivery) with the outcome.
    /// A crash in between leaves a `pending` row that keeps counting for that hour: the
    /// budget fails closed, it never leaks.
    pub fn reserve_delivery(
        &self,
        subject: &str,
        tunnel_id: &str,
        ts: i64,
        event: &str,
        limit: i64,
    ) -> rusqlite::Result<Option<i64>> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let spent: i64 = tx.query_row(
            "SELECT COUNT(*)
             FROM tunnel_alert_deliveries d JOIN tunnel_alerts a ON a.tunnel_id = d.tunnel_id
             WHERE a.subject = ?1 AND d.ts >= ?2 AND d.status IN ('ok', 'failed', 'pending')",
            params![subject, ts - 3600],
            |r| r.get(0),
        )?;
        if spent >= limit {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO tunnel_alert_deliveries (tunnel_id, ts, event, status, detail)
             VALUES (?1, ?2, ?3, 'pending', NULL)",
            params![tunnel_id, ts, event],
        )?;
        let id = tx.last_insert_rowid();
        prune_deliveries(&tx, tunnel_id)?;
        tx.commit()?;
        Ok(Some(id))
    }

    /// Settle a [`reserve_delivery`](Self::reserve_delivery) row with the real outcome
    /// (`ok` / `failed`) and fold it into the alert row's `last_delivery_*`/`failures`
    /// exactly like [`record_delivery`](Self::record_delivery). Only a row that is still
    /// `pending` is touched, so a double finish cannot rewrite history.
    pub fn finish_delivery(
        &self,
        id: i64,
        tunnel_id: &str,
        ts: i64,
        status: &str,
        detail: Option<&str>,
    ) -> rusqlite::Result<()> {
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let settled = tx.execute(
            "UPDATE tunnel_alert_deliveries SET status = ?1, detail = ?2
             WHERE id = ?3 AND tunnel_id = ?4 AND status = 'pending'",
            params![status, detail, id, tunnel_id],
        )?;
        if settled == 1 {
            tx.execute(
                "UPDATE tunnel_alerts
                 SET last_delivery_at = ?1,
                     last_delivery_status = ?2,
                     failures = CASE ?2 WHEN 'ok' THEN 0 WHEN 'failed' THEN failures + 1 ELSE failures END
                 WHERE tunnel_id = ?3",
                params![ts, status, tunnel_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The newest `limit` delivery-log rows of a tunnel the caller owns, newest first.
    /// Empty (not an error) for a foreign/unknown tunnel or one without an alert.
    pub fn deliveries_for(&self, subject: &str, tunnel_id: &str, limit: u32) -> rusqlite::Result<Vec<AlertDelivery>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT d.id, d.tunnel_id, d.ts, d.event, d.status, d.detail
             FROM tunnel_alert_deliveries d JOIN tunnel_alerts a ON a.tunnel_id = d.tunnel_id
             WHERE d.tunnel_id = ?1 AND a.subject = ?2
             ORDER BY d.id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![tunnel_id, subject, limit], |r| {
            Ok(AlertDelivery {
                id: r.get(0)?,
                tunnel_id: r.get(1)?,
                ts: r.get(2)?,
                event: r.get(3)?,
                status: r.get(4)?,
                detail: r.get(5)?,
            })
        })?;
        rows.collect()
    }

    /// How many deliveries went out or are in flight (`ok`, `failed` or `pending` -- a
    /// rate-limit `skipped` row does not count, or the limit would extend itself) for ALL of `subject`'s
    /// alerts since `since` -- the per-owner rate limit's input.
    pub fn delivery_count_since(&self, subject: &str, since: i64) -> rusqlite::Result<i64> {
        self.read().query_row(
            "SELECT COUNT(*)
             FROM tunnel_alert_deliveries d JOIN tunnel_alerts a ON a.tunnel_id = d.tunnel_id
             WHERE a.subject = ?1 AND d.ts >= ?2 AND d.status IN ('ok', 'failed', 'pending')",
            params![subject, since],
            |r| r.get(0),
        )
    }
}

/// Keep a tunnel's delivery log to [`ALERT_DELIVERY_KEEP`] rows (newest by id).
fn prune_deliveries(tx: &rusqlite::Transaction<'_>, tunnel_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM tunnel_alert_deliveries
         WHERE tunnel_id = ?1
           AND id NOT IN (
               SELECT id FROM tunnel_alert_deliveries WHERE tunnel_id = ?1 ORDER BY id DESC LIMIT ?2
           )",
        params![tunnel_id, ALERT_DELIVERY_KEEP],
    )?;
    Ok(())
}

// ===== #777 dead-man alerts (end) =====

/// Agent Fabric channel registry (ADR-0020, #72 AF2d). Under **agent-held** key
/// custody the operator agent holds its channel signing key and signs grants; the
/// control plane stores only the operator **public** key + membership, and hands
/// the edge the operator pubkey for a channel (the same role host-auth plays for
/// hostnames). Never stores a channel signing key. Owner-scoped: only the subject
/// that registered a channel may re-key it or manage its members.
///
/// #398: hybrid pooled-reads-single-writer store (#344 pattern; see [`SqliteTunnelStore`]'s
/// struct doc for the full read/write-contention reasoning). [`authorize_holder`]/
/// [`operator_pubkey`] back `POST /internal/channel/authorize` (already wrapped in its own
/// `spawn_blocking`, #140/#231, after a real lock-wait-stall incident under concurrent load) --
/// the per-connection channel-admission gate every Agent-Fabric WS/A2A join hits. Pooling this
/// store's reads attacks the root cause that earlier fix only mitigated (it moved the blocking
/// work off the async worker but didn't stop the store's own `Mutex<Connection>` from
/// serializing every concurrent admission check). Write volume (register/add/remove
/// member/consume invitation/challenge) is comparatively rare -- admin/redemption events, not
/// per-connection -- so every WRITE method still keeps going through `writer`, unchanged.
///
/// [`authorize_holder`]: Self::authorize_holder
/// [`operator_pubkey`]: Self::operator_pubkey
pub struct SqliteChannelStore {
    /// The one connection every WRITE method uses, unchanged in shape from every other
    /// non-migrated store's `conn` field (see the struct doc for why writes stay serialized).
    writer: Mutex<Connection>,
    /// Extra read-only connections for every READ-only method (see [`Self::read`]). `None` for
    /// an in-memory store (see [`SqliteTunnelStore::readers`]'s doc for why).
    readers: Option<r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>>,
}

/// #859: one portal-claimed channel identity of a subject -- public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedIdentity {
    pub channel: ChannelId,
    pub holder: [u8; 32],
    pub claimed_at: u64,
    pub noise_pubkey: Option<[u8; 32]>,
    pub grant_hex: Option<String>,
}

/// #514: how a grant deposit attempt resolved -- the two refusals need different
/// HTTP answers (403 vs. 404), so a bare bool won't do.
#[derive(Debug, PartialEq, Eq)]
pub enum GrantDepositOutcome {
    Deposited,
    NotOwner,
    NotAMember,
}

/// #514 claim-invite: how long a freshly minted invitation stays redeemable
/// (the "Vorschlag 15 min" from the 2026-09-06 decision on the issue).
pub const CLAIM_INVITE_TTL_SECS: u64 = 15 * 60;

/// #514 claim-invite: one minted invitation, as the portal confirm page needs it --
/// exactly the three public values `POST /portal/channels/:channel/claim` takes
/// (holder, Noise key, holder-signed attestation), plus what the page shows (label,
/// expiry) and who minted it (the channel owner's subject, recorded as the
/// allow-list `added_by` when the invitee confirms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimInvite {
    pub channel: ChannelId,
    pub holder: [u8; 32],
    pub noise_pubkey: [u8; 32],
    pub noise_attestation: [u8; 64],
    pub label: Option<String>,
    pub minted_by: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// #514 claim-invite: what a token lookup found. The three refusals map to
/// different pages (404 vs. 410), so a bare `Option` won't do -- and "consumed" is
/// checked before "expired" so a replay of a used invitation is always reported as
/// used, never as merely stale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimInviteLookup {
    Valid(ClaimInvite),
    Consumed,
    Expired,
    Unknown,
}

/// Hex SHA-256 of an invite token -- the only form the store ever keeps.
fn claim_invite_token_hash(token: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

// ===== #780 share links (begin) =====

/// Hex SHA-256 of a share-link token (#780) -- the only form `share_links` keeps, same
/// construction as [`claim_invite_token_hash`].
fn share_link_token_hash(token: &str) -> String {
    claim_invite_token_hash(token)
}

/// Active (unexpired, unrevoked, not-yet-used-if-single-use) share links a tunnel may
/// hold at once (#780) -- a per-tunnel bound, not a rate limit; enforced by
/// [`SqliteTunnelStore::mint_share_link`].
pub const MAX_ACTIVE_SHARE_LINKS_PER_TUNNEL: i64 = 50;

/// How long an expired or revoked share link stays listed (so the owner can still see
/// "expired"/"revoked" on the card) before [`SqliteTunnelStore::prune_share_links`]
/// drops it: 7 days.
pub const SHARE_LINK_PRUNE_AFTER_SECS: u64 = 7 * 24 * 60 * 60;

/// One owner-facing `share_links` row (#780). Never carries the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLinkRow {
    pub id: String,
    pub tunnel_id: String,
    /// The tunnel's hostname at mint time; a link is only ever honored while the
    /// tunnel still has exactly this hostname.
    pub hostname: String,
    pub label: Option<String>,
    pub expires_at: i64,
    pub single_use: bool,
    /// Unix seconds of the first (and, for single-use, only) redemption.
    pub used_at: Option<i64>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl ShareLinkRow {
    /// Whether a token for this row would still be accepted by
    /// [`SqliteTunnelStore::redeem_share_link`] as of `now`.
    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at > now && !(self.single_use && self.used_at.is_some())
    }
}

/// How [`SqliteTunnelStore::mint_share_link`] resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareLinkMint {
    /// The new row's id, the plaintext token -- the ONLY time the token exists
    /// outside the caller's response -- and the hostname the link is for (what the
    /// share URL names).
    Minted { link_id: String, token: String, hostname: String },
    /// Unknown or foreign tunnel, or a tunnel without a hostname.
    NotEligible,
    /// The tunnel already has [`MAX_ACTIVE_SHARE_LINKS_PER_TUNNEL`] active links.
    TooMany,
}

/// A successfully redeemed share link (#780): what the gate needs to mint the
/// visitor's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedLink {
    pub link_id: String,
    pub tunnel_id: String,
    pub single_use: bool,
    /// Unix seconds; the gate session minted from this link expires no later than this.
    pub expires_at: u64,
}

// ===== #780 share links (end) =====

/// Why a self-service claim did or did not land (#577).
///
/// Was a bare `bool` whose `false` the route reported as "this email is not allow-listed".
/// Once a second, unrelated refusal existed, that single word would have named the wrong
/// cause for it -- the caller would be told to ask for an invitation when the real answer is
/// that the holder belongs to someone else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// Membership written (first claim, or the same subject rotating its own key).
    Claimed,
    /// The owner removed this holder, this account or this e-mail from the channel and has not
    /// taken them back (add the member or the e-mail again).
    RemovedByOwner,
    /// This email is not on the channel's allow-list (covers an unknown channel).
    NotAllowlisted,
    /// This `(channel, holder)` was already claimed by a DIFFERENT portal subject.
    HolderClaimedByAnother,
}

impl ClaimOutcome {
    /// True only for [`ClaimOutcome::Claimed`] -- for call sites that genuinely need the
    /// yes/no and have nothing to say about the reason.
    pub fn claimed(self) -> bool {
        matches!(self, ClaimOutcome::Claimed)
    }
}

/// Every table keyed by `channel` that must not outlive its channel row. Constant
/// names, so interpolating them into SQL carries no injection surface.
const CHANNEL_DEPENDENT_TABLES: [&str; 7] = [
    "channel_removed_members",
    "channel_grant_revocations",
    "channel_members",
    "channel_allowlist",
    "channel_member_subjects",
    "channel_grant_deposits",
    "channel_claim_invites",
];

impl SqliteChannelStore {
    /// Open (creating if needed) a durable store at `path`, plus a pool of extra read-only
    /// connections (#398; see the struct doc).
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut store = Self::from_connection(open_tuned(path)?)?;
        store.readers = Some(reader_pool(path));
        Ok(store)
    }

    /// Open an ephemeral in-memory store (tests / stateless runs). No reader pool (#398) --
    /// every method, read or write, goes through `writer`, exactly like before this migration.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// A connection for a READ-only method (#398; same shape as [`SqliteTunnelStore::read`]).
    fn read(&self) -> ReadConn<'_> {
        match self.readers.as_ref().and_then(|pool| pool.get().ok()) {
            Some(pooled) => ReadConn::Pooled(pooled),
            None => ReadConn::Direct(self.writer.lock_safe()),
        }
    }

    /// The writer connection, for the methods of the `legacy-forward` profile that live in
    /// `src/wrap.rs` (an `impl` block of this type in its own module). Every method there
    /// that writes also reads through it: it decides on what it just read, in one transaction.
    #[cfg(feature = "ct-wrap")]
    pub(crate) fn wrap_writer(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock_safe()
    }

    /// A reader connection for the read-only methods in `src/wrap.rs`: [`Self::read`], so a
    /// burst of manifest or status lookups does not queue behind the writer.
    #[cfg(feature = "ct-wrap")]
    pub(crate) fn wrap_reader(&self) -> ReadConn<'_> {
        self.read()
    }

    /// A reader for the signed-topology module that never turns into the writer: when no pooled
    /// reader is free within the pool's short wait the answer is `DatabaseBusy` (the module
    /// turns it into 503), so a burst of reads cannot queue behind a write transaction of the
    /// writer every other route shares. A store without a pool (in memory) has one connection.
    #[cfg(feature = "ct-wrap")]
    pub(crate) fn wrap_reader_strict(&self) -> rusqlite::Result<ReadConn<'_>> {
        match self.readers.as_ref() {
            None => Ok(ReadConn::Direct(self.writer.lock_safe())),
            Some(pool) => pool.get().map(ReadConn::Pooled).map_err(|_| {
                rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), Some("no reader free".into()))
            }),
        }
    }

    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        // ct-wrap: the tables of the `legacy-forward` profile (additive). A build without
        // the feature creates none and never reads one.
        #[cfg(feature = "ct-wrap")]
        crate::wrap::ensure_schema(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS channels (
                 channel   BLOB PRIMARY KEY,
                 operator  BLOB NOT NULL,
                 owner     TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS channel_members (
                 channel BLOB NOT NULL,
                 holder  BLOB NOT NULL,
                 PRIMARY KEY (channel, holder)
             );
             -- Holders the owner (or the holder itself, on leave) explicitly took out of a channel.
             -- A declared topology edge must not authorize them again behind that decision: see
             -- `is_removed_member`. Cleared when the holder is admitted again.
             CREATE TABLE IF NOT EXISTS channel_removed_members (
                 channel    BLOB NOT NULL,
                 holder     BLOB NOT NULL,
                 removed_at INTEGER NOT NULL,
                 -- Who held it, where known (channel_member_subjects): a claim by the same
                 -- account or e-mail with a NEW holder key is refused as well.
                 subject    TEXT,
                 email      TEXT,
                 PRIMARY KEY (channel, holder)
             );
             CREATE TABLE IF NOT EXISTS consumed_invitations (
                 signature  BLOB PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS channel_challenges (
                 nonce      BLOB PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             );
             -- #462: consume_invitation/consume_challenge each prune with
             -- `WHERE expires_at <= ?1` on every call -- unindexed, that's a full
             -- table scan (plus a write lock) growing linearly with accumulated rows.
             CREATE INDEX IF NOT EXISTS idx_consumed_invitations_expires
                 ON consumed_invitations (expires_at);
             CREATE INDEX IF NOT EXISTS idx_channel_challenges_expires
                 ON channel_challenges (expires_at);
             -- #775 item 8: register_channel's quota check (`WHERE owner = ?1`, every
             -- new-channel registration) and channels_owned_by (account-deletion
             -- cascade's discovery step) both filter on owner -- unindexed, a full
             -- scan of every channel on the platform for either call.
             CREATE INDEX IF NOT EXISTS idx_channels_owner ON channels (owner);",
        )?;
        // #72 AF4 (registry carries the key): each member's X25519 Noise static key,
        // which the peer pins for the direct-path Noise_IK handshake. Additive,
        // nullable migration so an already-deployed channel_members upgrades in place (#44).
        ensure_column(&conn, "channel_members", "noise_pubkey", "BLOB")?;
        // #101 SEC101b: the member's attestation over its Noise key (holder-signed),
        // stored so the edge can relay it and the peer can verify the key is genuine.
        ensure_column(&conn, "channel_members", "noise_attestation", "BLOB")?;
        // #248-follow: additive migration so an already-deployed channel store gains
        // the self-service allow-list table in place, same pattern as #44's `ensure_column`.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS channel_allowlist (
                 channel   BLOB NOT NULL,
                 email     TEXT NOT NULL,
                 added_by  TEXT NOT NULL,
                 added_at  INTEGER NOT NULL,
                 PRIMARY KEY (channel, email)
             );
             -- #463: PRIMARY KEY (channel, email) only helps queries constraining the
             -- leading column; several queries filter on email alone.
             CREATE INDEX IF NOT EXISTS idx_channel_allowlist_email
                 ON channel_allowlist (email);",
        )?;
        // Self-service discoverability follow-up (2026-08-01): an allow-listed
        // person previously had no way to find out *which* channel they'd been
        // granted access to short of being told the raw channel id out of band --
        // the exact gap that kept surfacing as a manual, repeated chat hand-off
        // for real participants. Recording when a claim actually landed lets
        // `channels_for_email` report status (pending / claimed) without needing
        // to guess a not-yet-known holder key. Additive, nullable -- #44 pattern.
        ensure_column(&conn, "channel_allowlist", "claimed_at", "INTEGER")?;
        // #514: persisted, re-fetchable grant delivery -- the structural fix for the
        // sort#26 class (a demo's one-shot in-memory delivery stranding a grant when a
        // redeploy raced the pickup). The channel OWNER (who alone holds the operator
        // private key -- this server never does, it only stores the already-signed
        // grant bytes) deposits a member's signed grant here; the member re-fetches it
        // through its portal session any number of times. A stored grant is useless
        // without the member's private holder key (#81 possession challenge), so this
        // adds no bearer surface.
        conn.execute_batch(
            // Per-grant revocation list, keyed by the SHA-256 digest of the signed grant.
            // Additive: rows are only written by the revoke endpoint and may be deleted
            // once `expires_at` has passed (the grant no longer verifies anyway).
            "CREATE TABLE IF NOT EXISTS channel_grant_revocations (
                 channel      BLOB NOT NULL,
                 grant_digest BLOB NOT NULL,
                 revoked_at   INTEGER NOT NULL,
                 expires_at   INTEGER NOT NULL,
                 PRIMARY KEY (channel, grant_digest)
             );
             CREATE TABLE IF NOT EXISTS channel_grant_deposits (
                 channel      BLOB NOT NULL,
                 holder       BLOB NOT NULL,
                 grant_hex    TEXT NOT NULL,
                 deposited_at INTEGER NOT NULL,
                 PRIMARY KEY (channel, holder)
             );
             -- #514: which portal SUBJECT claimed which holder on which channel --
             -- written at self-service claim time, so a member's portal session can
             -- find its own holders (and their deposited grants) without ever
             -- retyping key material.
             CREATE TABLE IF NOT EXISTS channel_member_subjects (
                 channel    BLOB NOT NULL,
                 holder     BLOB NOT NULL,
                 subject    TEXT NOT NULL,
                 claimed_at INTEGER NOT NULL,
                 PRIMARY KEY (channel, holder)
             );
             CREATE INDEX IF NOT EXISTS idx_channel_member_subjects_subject
                 ON channel_member_subjects (subject);",
        )?;
        // The e-mail the allow-list claim came through, so a removal can take that allow-list
        // entry with it. Rows from before stay NULL.
        ensure_column(&conn, "channel_member_subjects", "email", "TEXT")?;
        // #514 (claim-invite decision, 2026-09-06): a channel OWNER's automation (a
        // demo bridge, over its service-account token) mints a short-lived, single-use
        // invitation bound to one (channel, holder, Noise key, label); the participant
        // opens the portal URL it yields and confirms the claim in THEIR OWN portal
        // session. The claim itself never runs under a bridge identity -- consent stays
        // with the human. Only the SHA-256 of the token is stored (a leaked DB row is not
        // an open invitation); `consumed_at` makes it single-use; expired and consumed rows
        // are inert until `retention.rs` prunes them after a grace period (#775).
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS channel_claim_invites (
                 token_hash        TEXT PRIMARY KEY,
                 channel           BLOB NOT NULL,
                 holder            BLOB NOT NULL,
                 noise_pubkey      BLOB NOT NULL,
                 noise_attestation BLOB NOT NULL,
                 label             TEXT,
                 minted_by         TEXT NOT NULL,
                 created_at        INTEGER NOT NULL,
                 expires_at        INTEGER NOT NULL,
                 consumed_at       INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_channel_claim_invites_expires
                 ON channel_claim_invites (expires_at);",
        )?;
        Ok(Self {
            writer: Mutex::new(conn),
            readers: None,
        })
    }

    /// Register `channel` operated by `owner`, storing its operator **public** key.
    /// Idempotent for the same owner and the same operator; returns `false` without
    /// any change when the channel already exists under a *different* owner **or**
    /// (#747) under the same owner with a *different* operator -- this method never
    /// re-keys. Rotating an owned channel's operator is only possible through
    /// [`Self::register_channel_if_under_owned_limit`] with `allow_rekey = true`.
    /// Kept (uncapped, `bool`-shaped) for its 45+ test-fixture call sites; it is a
    /// thin wrapper over the outcome-typed method so there is exactly ONE write path.
    pub fn register_channel(
        &self,
        channel: &ChannelId,
        operator_pubkey: &[u8; 32],
        owner: &str,
    ) -> rusqlite::Result<bool> {
        Ok(matches!(
            self.register_channel_if_under_owned_limit(channel, operator_pubkey, owner, u32::MAX, false)?,
            RegisterChannelOutcome::Registered | RegisterChannelOutcome::Unchanged
        ))
    }

    /// The single channel-registration write path. Enforces a per-owner
    /// channel-count limit (#113-ui-limits -- channels had NO cap at all before
    /// this, unlike tunnels' `max_tunnels`/`create_if_under_owned_limit`) and
    /// (#747) refuses to silently replace an owned channel's operator key. The
    /// checks and the write run under the SAME writer lock (race-free, same
    /// reasoning as #432's tunnel fix). Resolution order:
    ///
    /// 1. exists under another owner → [`RegisterChannelOutcome::OwnedByAnother`]
    ///    (checked FIRST, so a stranger learns nothing about the operator key);
    /// 2. exists under `owner` with the same operator → `Unchanged` (no write);
    /// 3. exists under `owner` with a different operator → `OperatorMismatch`
    ///    (no write) unless `allow_rekey`, in which case a guarded
    ///    `UPDATE ... WHERE channel AND owner` rotates it → `Rekeyed { previous }`.
    ///    A re-key is NOT a new channel, so the limit never applies to it;
    /// 4. new channel → `OverLimit` once `owner` already owns `max`, else a plain
    ///    `INSERT` (no `OR REPLACE` anywhere any more) → `Registered`.
    ///
    /// Callers that expose `allow_rekey` (`POST /me/channels` with
    /// `confirm_rekey: true`) must record an audit entry on `Rekeyed`.
    /// Register a whole set of channels (a room's pair channels) for `owner` with `operator`,
    /// in ONE transaction: all or none. Only channels that do not exist yet count against the
    /// per-owner cap `max` (a replay of a room that already exists passes even above the cap),
    /// and the cap is checked against the number of new rows before any is written. Never
    /// re-keys an existing channel.
    pub fn register_channels_all_or_nothing(
        &self,
        channels: &[ChannelId],
        operator: &[u8; 32],
        owner: &str,
        max: u32,
    ) -> rusqlite::Result<RoomRegisterOutcome> {
        let mut conn = self.writer.lock_safe();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut fresh: Vec<&ChannelId> = Vec::new();
        for (i, ch) in channels.iter().enumerate() {
            let existing: Option<(String, Vec<u8>)> = tx
                .query_row("SELECT owner, operator FROM channels WHERE channel = ?1", params![&ch.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            match existing {
                Some((o, _)) if o != owner => return Ok(RoomRegisterOutcome::OwnedByAnother(i)),
                Some((_, cur)) if cur.as_slice() != &operator[..] => return Ok(RoomRegisterOutcome::OperatorMismatch(i)),
                Some(_) => {}
                None => fresh.push(ch),
            }
        }
        if !fresh.is_empty() {
            let owned: i64 = tx.query_row("SELECT COUNT(*) FROM channels WHERE owner = ?1", params![owner], |r| r.get(0))?;
            if owned + fresh.len() as i64 > i64::from(max) {
                return Ok(RoomRegisterOutcome::OverLimit);
            }
            for ch in fresh {
                tx.execute("INSERT INTO channels (channel, operator, owner) VALUES (?1, ?2, ?3)", params![&ch.0[..], &operator[..], owner])?;
            }
        }
        tx.commit()?;
        Ok(RoomRegisterOutcome::Registered)
    }

    pub fn register_channel_if_under_owned_limit(
        &self,
        channel: &ChannelId,
        operator_pubkey: &[u8; 32],
        owner: &str,
        max: u32,
        allow_rekey: bool,
    ) -> rusqlite::Result<RegisterChannelOutcome> {
        let conn = self.writer.lock_safe();
        let existing: Option<(String, Vec<u8>)> = conn
            .query_row(
                "SELECT owner, operator FROM channels WHERE channel = ?1",
                params![&channel.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match existing {
            Some((ref o, _)) if o != owner => Ok(RegisterChannelOutcome::OwnedByAnother),
            Some((_, ref current)) if current.as_slice() == &operator_pubkey[..] => {
                Ok(RegisterChannelOutcome::Unchanged)
            }
            Some((_, current)) => {
                if !allow_rekey {
                    return Ok(RegisterChannelOutcome::OperatorMismatch);
                }
                // ct-wrap: the id of a `legacy-forward` channel is a hash over its operator
                // key. Another key under the same id is not a rotation, it is a channel
                // nobody can join; the owner registers a new channel instead.
                #[cfg(feature = "ct-wrap")]
                {
                    let legacy_forward = conn
                        .query_row("SELECT 1 FROM wrap_channels WHERE channel = ?1", params![&channel.0[..]], |_| Ok(()))
                        .optional()?
                        .is_some();
                    if legacy_forward {
                        return Ok(RegisterChannelOutcome::OperatorMismatch);
                    }
                }
                // Same lenient decode as `operator_pubkey()`: the column is always
                // 32 bytes as written by this method, so the fallback never fires
                // in practice but keeps a corrupt row from panicking the handler.
                let previous = <[u8; 32]>::try_from(current.as_slice()).unwrap_or([0u8; 32]);
                conn.execute(
                    "UPDATE channels SET operator = ?2 WHERE channel = ?1 AND owner = ?3",
                    params![&channel.0[..], &operator_pubkey[..], owner],
                )?;
                Ok(RegisterChannelOutcome::Rekeyed { previous })
            }
            None => {
                let owned_count: u32 =
                    conn.query_row("SELECT COUNT(*) FROM channels WHERE owner = ?1", params![owner], |r| r.get(0))?;
                if owned_count >= max {
                    return Ok(RegisterChannelOutcome::OverLimit);
                }
                conn.execute(
                    "INSERT INTO channels (channel, operator, owner) VALUES (?1, ?2, ?3)",
                    params![&channel.0[..], &operator_pubkey[..], owner],
                )?;
                Ok(RegisterChannelOutcome::Registered)
            }
        }
    }

    /// The operator public key for `channel`, if registered (the edge's lookup).
    pub fn operator_pubkey(&self, channel: &ChannelId) -> rusqlite::Result<Option<[u8; 32]>> {
        let raw: Option<Vec<u8>> = self
            .read()
            .query_row(
                "SELECT operator FROM channels WHERE channel = ?1",
                params![&channel.0[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
    }

    /// The operator public key for `channel` **iff `holder` is a current member** —
    /// the exact shape the edge channel broker's `authorize` closure requires (#81
    /// SEC81c): membership and revocation fold into the key source, so a holder that
    /// was never added, or was removed, resolves to `None` and is refused at the gate
    /// with no key rotation or expiry-shortening. A single JOIN keeps membership and
    /// key lookup atomic (no torn read between an `is_member` and an `operator_pubkey`
    /// call). This is the production source for `accept_and_read_join`'s `authorize`.
    pub fn authorize_holder(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
    ) -> rusqlite::Result<Option<[u8; 32]>> {
        let raw: Option<Vec<u8>> = self
            .read()
            .query_row(
                "SELECT c.operator FROM channels c \
                 JOIN channel_members m ON m.channel = c.channel \
                 WHERE c.channel = ?1 AND m.holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
    }

    /// Every channel `owner` registered, sorted (account-deletion cascade's discovery
    /// step — the reverse of [`channel_owner`](Self::channel_owner)).
    pub fn channels_owned_by(&self, owner: &str) -> rusqlite::Result<Vec<ChannelId>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT channel FROM channels WHERE owner = ?1 ORDER BY channel")?;
        let rows = stmt
            .query_map(params![owner], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|v| <[u8; 32]>::try_from(v.as_slice()).ok().map(ChannelId))
            .collect())
    }

    /// Delete `channel` entirely (owner-scoped): its registration, every member, and
    /// its allow-list — the account-deletion cascade's per-channel teardown. Returns
    /// `false` (no-op) if `owner` doesn't own `channel`.
    pub fn delete_channel(&self, owner: &str, channel: &ChannelId) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        // One transaction: channel ids are client-chosen and first-come, so leftover
        // member rows would make a later re-registrant of the same id inherit them as
        // authorized holders.
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let n = tx.execute(
            "DELETE FROM channels WHERE channel = ?1 AND owner = ?2",
            params![&channel.0[..], owner],
        )?;
        if n > 0 {
            // The classic tables and those of the `legacy-forward` profile (src/wrap.rs).
            for table in CHANNEL_DEPENDENT_TABLES {
                tx.execute(&format!("DELETE FROM {table} WHERE channel = ?1"), params![&channel.0[..]])?;
            }
            #[cfg(feature = "ct-wrap")]
            for table in crate::wrap::WRAP_CHANNEL_TABLES {
                tx.execute(&format!("DELETE FROM {table} WHERE channel = ?1"), params![&channel.0[..]])?;
            }
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Account deletion: erase every signed topology (format 2) that `subject` owns, with the
    /// channel rows it wrote, in one transaction, and the sealed reports of the erased topologies after it (`topo_v2::purge`). Works whether or not the
    /// operator switch for the module is on, and on a database that never had its tables.
    pub fn purge_signed_topologies_of(&self, subject: &str) -> rusqlite::Result<usize> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        crate::topo_v2::purge::purge_subject(&mut guard, subject)
    }

    /// The signed topologies (format 2) this subject owns, for the page that asks before an
    /// account is deleted. Empty when the module never made its tables.
    pub fn signed_topologies_of(&self, subject: &str) -> rusqlite::Result<Vec<[u8; 32]>> {
        let guard = self.writer.lock_safe();
        crate::topo_v2::purge::topologies_of(&guard, subject)
    }

    /// Finish what an erasure may have left: the sealed reports of every erased topology, in the
    /// file of the reports (`topo_v2::purge::sweep_reports`). Run when the control plane starts,
    /// whether or not the module is switched on. Idempotent.
    pub fn sweep_signed_topology_reports(&self) -> rusqlite::Result<usize> {
        let guard = self.writer.lock_safe();
        crate::topo_v2::purge::sweep_reports(&guard)
    }

    /// Strip `email` from every channel's allow-list, regardless of owner
    /// (account-deletion cascade: a deleted account's e-mail shouldn't keep sitting
    /// on other owners' pending-invite lists). Returns rows removed.
    pub fn remove_allowlist_entries_for_email(&self, email: &str) -> rusqlite::Result<usize> {
        Ok(self.writer.lock_safe().execute(
            "DELETE FROM channel_allowlist WHERE email = ?1",
            params![email.to_ascii_lowercase()],
        )?)
    }

    /// The subject that owns `channel`, if registered.
    pub fn channel_owner(&self, channel: &ChannelId) -> rusqlite::Result<Option<String>> {
        self.read()
            .query_row(
                "SELECT owner FROM channels WHERE channel = ?1",
                params![&channel.0[..]],
                |r| r.get(0),
            )
            .optional()
    }

    /// Operator/admin: move ownership of `channel` from `from_subject` to `to_subject`.
    /// The ONLY column that changes is `channels.owner`; `channel` and `operator` (the
    /// operator PUBLIC key every grant verifies against, and the edge's admission lookup
    /// via [`Self::authorize_holder`]) are untouched, so live members and every already
    /// issued grant keep working with no re-registration.
    ///
    /// Per-table decisions (every dependent table is keyed on `channel`, none on the
    /// owner, so none needs a write):
    /// * `channel_members` -- stays (this is the admission set; it must not drop).
    /// * `channel_grant_revocations`, `channel_grant_deposits` -- stay (channel-keyed;
    ///   the deposit/revoke routes gate on `channels.owner`, i.e. on the new owner now).
    /// * `channel_member_subjects` -- stays (maps a member's own portal subject).
    /// * `channel_allowlist` -- stays; `added_by` is history and is NOT rewritten.
    /// * `channel_claim_invites` -- stay; a pending invite remains redeemable (redeem
    ///   adds the member on behalf of the channel's current owner), `minted_by` is
    ///   history.
    /// * per-owner quota: `max_channels` is counted live from `channels.owner`, so it
    ///   follows implicitly; the target's limit is NOT enforced (admin override, like
    ///   [`SqliteTunnelStore::transfer_tunnel`]).
    /// * topologies (`topology_edges.channel_id`) -- live in the tunnel store, keyed by the
    ///   topology owner and by channel id; they stay with their topology owner.
    ///
    /// One `IMMEDIATE` transaction: the owner check and the `target_exists` check (the
    /// ledger is a separate store, so it cannot join; it runs inside the transaction right
    /// before the write) cannot race a concurrent transfer/delete. Idempotent: already
    /// owned by `to_subject` -> [`TransferChannelOutcome::AlreadyOwnedByTarget`].
    pub fn transfer_channel(
        &self,
        channel: &ChannelId,
        from_subject: &str,
        to_subject: &str,
        target_exists: impl FnOnce() -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<TransferChannelOutcome> {
        let mut guard = self.writer.lock_safe();
        let tx = guard.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let owner: Option<String> = tx
            .query_row("SELECT owner FROM channels WHERE channel = ?1", params![&channel.0[..]], |r| r.get(0))
            .optional()?;
        let Some(owner) = owner else {
            return Ok(TransferChannelOutcome::NotFound);
        };
        if owner == to_subject {
            return Ok(TransferChannelOutcome::AlreadyOwnedByTarget);
        }
        if owner != from_subject {
            return Ok(TransferChannelOutcome::OwnerMismatch);
        }
        if !target_exists()? {
            return Ok(TransferChannelOutcome::TargetMissing);
        }
        tx.execute(
            "UPDATE channels SET owner = ?1 WHERE channel = ?2 AND owner = ?3",
            params![to_subject, &channel.0[..], from_subject],
        )?;
        let member_count: u32 = tx.query_row(
            "SELECT COUNT(*) FROM channel_members WHERE channel = ?1",
            params![&channel.0[..]],
            |r| r.get(0),
        )?;
        let target_owned_after: u32 =
            tx.query_row("SELECT COUNT(*) FROM channels WHERE owner = ?1", params![to_subject], |r| r.get(0))?;
        tx.commit()?;
        Ok(TransferChannelOutcome::Transferred(ChannelTransferReport { member_count, target_owned_after }))
    }

    /// Add `holder` as a member of `channel`, pinning its X25519 Noise static key
    /// (#72 AF4). Owner-scoped: succeeds (`true`) only when `owner` owns the channel.
    /// Idempotent, and re-adding an existing holder **updates** its recorded Noise
    /// key. Returns `false` if not the owner (or the channel is unknown).
    pub fn add_member(
        &self,
        channel: &ChannelId,
        owner: &str,
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        noise_attestation: &[u8; 64],
    ) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(false);
        }
        conn.execute(
            "INSERT OR REPLACE INTO channel_members (channel, holder, noise_pubkey, noise_attestation) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], &holder[..], &noise_pubkey[..], &noise_attestation[..]],
        )?;
        // Admitted again: the earlier removal no longer stands.
        conn.execute(
            "DELETE FROM channel_removed_members WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        Ok(true)
    }

    /// Every member of `channel`, owner-scoped (only `owner` -- the channel's real
    /// owner -- can list its members; anyone else gets an empty list, same
    /// ownership-check shape as [`Self::add_member`]) -- `(holder, noise_pubkey)`,
    /// sorted by holder so the result is stable. The video-conferencing feature's
    /// missing piece: `/me/channels` itself (registration, membership) had no GET
    /// route at all before this -- an operator could register a channel + add
    /// members but never list what they'd already registered.
    pub fn members_of(&self, channel: &ChannelId, owner: &str) -> rusqlite::Result<Option<Vec<([u8; 32], Option<[u8; 32]>)>>> {
        let conn = self.read();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            // `None` (not an empty `Some(vec![])`), matching `allowlist_list`'s own
            // convention: a non-owner gets a clear 403 at the HTTP layer, not a 200
            // with an empty list that reads the same as "no members yet" -- no
            // membership-existence leak either way, but a distinguishable, honest
            // response instead of two different truths looking identical.
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT holder, noise_pubkey FROM channel_members WHERE channel = ?1 ORDER BY holder",
        )?;
        let rows = stmt
            .query_map(params![&channel.0[..]], |r| {
                let holder: Vec<u8> = r.get(0)?;
                let noise: Option<Vec<u8>> = r.get(1)?;
                Ok((holder, noise))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(
            rows.into_iter()
                .filter_map(|(h, n)| {
                    let holder = <[u8; 32]>::try_from(h.as_slice()).ok()?;
                    let noise = n.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok());
                    Some((holder, noise))
                })
                .collect(),
        ))
    }

    /// Every claimed member's portal subject for `channel`, owner-scoped the same
    /// way as [`Self::members_of`] (an unknown channel or non-owner caller gets
    /// `None`, never a distinguishable empty map). `holder -> subject`, sourced
    /// from `channel_member_subjects` (written at self-service claim time, see
    /// that table's own doc comment). A holder the owner added directly (never
    /// went through the claim flow) simply has no entry here -- callers should
    /// treat a missing key as "not yet claimed / added directly", not an error.
    /// Deliberately a SEPARATE query from `members_of` rather than folding the
    /// join into it: `members_of`'s tuple shape is also the wire format of the
    /// public `GET /me/channels/:channel/members` JSON API (`ChannelMemberView`
    /// in `service.rs`), which this must not change. Added for the manage-channel
    /// portal dialog, which wants to show *who* (which claimed identity) a member
    /// row belongs to instead of only the opaque holder pubkey.
    pub fn member_subjects_of(
        &self,
        channel: &ChannelId,
        owner: &str,
    ) -> rusqlite::Result<Option<std::collections::HashMap<[u8; 32], String>>> {
        let conn = self.read();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT holder, subject FROM channel_member_subjects WHERE channel = ?1",
        )?;
        let rows = stmt
            .query_map(params![&channel.0[..]], |r| {
                let holder: Vec<u8> = r.get(0)?;
                let subject: String = r.get(1)?;
                Ok((holder, subject))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(
            rows.into_iter()
                .filter_map(|(h, s)| {
                    let holder = <[u8; 32]>::try_from(h.as_slice()).ok()?;
                    Some((holder, s))
                })
                .collect(),
        ))
    }

    /// Record a cross-user invitation redemption as **consumed** (#72 AF3 / #108),
    /// keyed by the invitation's 64-byte operator signature (unique per invitation — a
    /// replay carries the identical bytes). Returns `true` the **first** time an
    /// unexpired invitation is redeemed and `false` on any replay, so a redemption is
    /// genuinely single-use and a **revoked member cannot restore membership** by
    /// re-POSTing the same redemption. Mirrors `verify_fresh`/`ReplayCache` for grants
    /// (#88 SEC88b); the caller (redeem endpoint) checks proofs first, then consumes.
    /// Expired records are pruned on each call so the table stays bounded, and an
    /// already-expired invitation is never fresh (defensive — `verify_invitation`
    /// rejects it first anyway).
    pub fn consume_invitation(
        &self,
        signature: &[u8; 64],
        expires_at: u64,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        conn.execute(
            "DELETE FROM consumed_invitations WHERE expires_at <= ?1",
            params![now as i64],
        )?;
        if now >= expires_at {
            return Ok(false);
        }
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO consumed_invitations (signature, expires_at) VALUES (?1, ?2)",
            params![&signature[..], expires_at as i64],
        )?;
        Ok(inserted > 0)
    }

    /// Issue a fresh, single-use redemption **challenge** nonce (#108 defense-in-depth),
    /// valid for `ttl_secs` from `now`. The invitee signs it into its redemption; the CP
    /// [`consume_challenge`](Self::consume_challenge)s it exactly once, so a captured
    /// redemption is non-replayable independent of the invitation single-use record.
    pub fn issue_challenge(&self, now: u64, ttl_secs: u64) -> rusqlite::Result<[u8; 32]> {
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let conn = self.writer.lock_safe();
        // #403: this endpoint is unauthenticated and only reached the `consume_challenge`
        // prune after a valid invitation later verifies -- an idle deployment (nobody
        // currently redeeming) never hit that path at all, so the table grew without
        // bound under any flood of just this call. Pruning here too, on every issue, means
        // it self-bounds regardless of redemption traffic (in addition to #403's
        // per-IP rate limit on this path -- defense in depth, not a replacement for it).
        conn.execute("DELETE FROM channel_challenges WHERE expires_at <= ?1", params![now as i64])?;
        conn.execute(
            "INSERT INTO channel_challenges (nonce, expires_at) VALUES (?1, ?2)",
            params![&nonce[..], now.saturating_add(ttl_secs) as i64],
        )?;
        Ok(nonce)
    }

    /// Consume a redemption challenge nonce: returns `true` iff it exists and is unexpired
    /// (then deletes it, so a replay of the same nonce fails), `false` otherwise. Prunes
    /// expired nonces so the table stays bounded.
    pub fn consume_challenge(&self, nonce: &[u8; 32], now: u64) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        conn.execute(
            "DELETE FROM channel_challenges WHERE expires_at <= ?1",
            params![now as i64],
        )?;
        let deleted = conn.execute(
            "DELETE FROM channel_challenges WHERE nonce = ?1",
            params![&nonce[..]],
        )?;
        Ok(deleted > 0)
    }

    /// The holder-signed attestation over `holder`'s Noise key on `channel` (#101), if
    /// recorded. The edge relays this to the peer, who verifies the Noise key is bound
    /// to the holder (`ct_common::channel::verify_member_noise_attestation`) before
    /// pinning it — so a DB-substituted key is rejected.
    pub fn member_noise_attestation(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
    ) -> rusqlite::Result<Option<[u8; 64]>> {
        let raw: Option<Option<Vec<u8>>> = self
            .read()
            .query_row(
                "SELECT noise_attestation FROM channel_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?;
        Ok(raw.flatten().and_then(|v| <[u8; 64]>::try_from(v.as_slice()).ok()))
    }

    /// The X25519 Noise static key `holder` pinned for `channel` (#72 AF4), if the
    /// holder is a current member and a key is recorded. A peer fetches this to pin
    /// the other side's static key for the direct-path Noise_IK handshake; a removed
    /// (revoked) member resolves to `None`, as does a member added before the key
    /// column existed.
    pub fn member_noise_key(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
    ) -> rusqlite::Result<Option<[u8; 32]>> {
        let raw: Option<Option<Vec<u8>>> = self
            .read()
            .query_row(
                "SELECT noise_pubkey FROM channel_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?;
        Ok(raw.flatten().and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
    }

    /// Whether `holder` is a member of `channel`.
    pub fn is_member(&self, channel: &ChannelId, holder: &[u8; 32]) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM channel_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Whether `holder` is a member of any channel visible to `subject` (#698 finding 5):
    /// a channel `subject` owns, or one they're allow-listed on by `subject_email`. Mirrors
    /// the exact "account related channels" relationship [`topology_edge_channel`] already
    /// checks for an edge's attached channel (owned-by OR allow-listed-on) — reused here
    /// rather than inventing a new notion of "related to the caller".
    ///
    /// Purely an informational signal, never an authorization gate: a topology can
    /// legitimately reference an agent that hasn't joined any channel yet, or one
    /// belonging to a collaborator's channel this caller can't see. This only tells the
    /// UI whether `holder` is something the caller can independently corroborate, so an
    /// obviously-fake or mistyped id doesn't render as silently identical to a real,
    /// working agent.
    pub fn holder_visible_to(
        &self,
        subject: &str,
        subject_email: Option<&str>,
        holder: &[u8; 32],
    ) -> rusqlite::Result<bool> {
        for channel in self.channels_owned_by(subject)? {
            if self.is_member(&channel, holder)? {
                return Ok(true);
            }
        }
        if let Some(email) = subject_email {
            for (channel, _) in self.channels_for_email(email)? {
                if self.is_member(&channel, holder)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Record the signed grant with SHA-256 digest `grant_digest` as revoked on `channel`.
    /// Returns `None` for an unknown channel, `Some(true)` when the row is new and
    /// `Some(false)` when it already existed (idempotent; the first `revoked_at` is kept).
    /// Rows past their `expires_at` are purged on every write: such a grant no longer
    /// verifies, so the entry carries no information any more. A grant that is already
    /// past its expiry (`expires_at <= now`) is therefore not recorded at all and the
    /// call still answers `Some(true)`: nothing is left to revoke. Both times are
    /// stored saturated to `i64::MAX`, so a far-future expiry stays far in the future
    /// instead of wrapping negative and being purged by the next write.
    pub fn revoke_grant(
        &self,
        channel: &ChannelId,
        grant_digest: &[u8; 32],
        expires_at: u64,
        now: u64,
    ) -> rusqlite::Result<Option<bool>> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let known: bool = tx
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1",
                params![&channel.0[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !known {
            return Ok(None);
        }
        let now_db = i64::try_from(now).unwrap_or(i64::MAX);
        let expires_db = i64::try_from(expires_at).unwrap_or(i64::MAX);
        tx.execute(
            "DELETE FROM channel_grant_revocations WHERE expires_at <= ?1",
            params![now_db],
        )?;
        if expires_at <= now {
            tx.commit()?;
            return Ok(Some(true));
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO channel_grant_revocations \
             (channel, grant_digest, revoked_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], &grant_digest[..], now_db, expires_db],
        )?;
        tx.commit()?;
        Ok(Some(inserted > 0))
    }

    /// Whether the grant with `grant_digest` is on the revocation list of `channel`.
    pub fn is_grant_revoked(&self, channel: &ChannelId, grant_digest: &[u8; 32]) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM channel_grant_revocations WHERE channel = ?1 AND grant_digest = ?2",
                params![&channel.0[..], &grant_digest[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Remove `holder` from `channel`. Owner-scoped, idempotent; `false` if not the
    /// owner (or unknown channel).
    pub fn remove_member(
        &self,
        channel: &ChannelId,
        owner: &str,
        holder: &[u8; 32],
    ) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let is_owner: bool = tx
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(false); // tx rolls back on drop -- nothing was written
        }
        // Who held it (where the store knows), read before the rows go: the mark also refuses the
        // same account or e-mail with a new holder key, and the allow-list entry the member came in
        // through is taken out with it.
        let (subject, email): (Option<String>, Option<String>) = tx
            .query_row(
                "SELECT subject, email FROM channel_member_subjects WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None));
        // Revocation must be COMPLETE, in one transaction. Deleting only the
        // `channel_members` row left the holder's deposited grant re-fetchable
        // (`channel_grant_deposits`) and its subject->holder claim link
        // (`channel_member_subjects`) intact -- so a revoked member could still pull
        // their grant from their portal session (`GET /portal/channels/:channel/grant`)
        // and, since the edge honours any validly-signed unexpired grant independent of
        // CP membership, keep joining. All three rows are keyed by (channel, holder), so
        // this removes exactly this holder and leaves any sibling holder the same subject
        // claimed on the same channel untouched.
        tx.execute(
            "DELETE FROM channel_members WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        tx.execute(
            "DELETE FROM channel_grant_deposits WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        tx.execute(
            "DELETE FROM channel_member_subjects WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        // Remember the removal: a drawn topology edge is a second way in (`topology_authorizes`)
        // and used to let the holder straight back.
        tx.execute(
            "INSERT OR REPLACE INTO channel_removed_members (channel, holder, removed_at, subject, email) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&channel.0[..], &holder[..], ct_common::time::now_secs_i64(), subject, email],
        )?;
        if let Some(email) = &email {
            tx.execute(
                "DELETE FROM channel_allowlist WHERE channel = ?1 AND email = ?2",
                params![&channel.0[..], email],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// The allow-list e-mail a member's membership came in through, if the store knows it
    /// (what a removal would take out of the allow-list as well).
    pub fn member_claim_email(&self, channel: &ChannelId, holder: &[u8; 32]) -> rusqlite::Result<Option<String>> {
        Ok(self
            .read()
            .query_row(
                "SELECT email FROM channel_member_subjects WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Is a claim by `holder` / `subject` / `email` on `channel` refused because the owner removed
    /// that holder, that account or that e-mail? With `since`, only removals AFTER that time count
    /// (a claim invitation the owner minted after the removal is the owner's own decision).
    pub fn removal_blocks_claim(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
        subject: Option<&str>,
        email: Option<&str>,
        since: Option<u64>,
    ) -> rusqlite::Result<bool> {
        let conn = self.read();
        Self::removal_blocks_on(&conn, channel, holder, subject, email, since)
    }

    fn removal_blocks_on(
        conn: &Connection,
        channel: &ChannelId,
        holder: &[u8; 32],
        subject: Option<&str>,
        email: Option<&str>,
        since: Option<u64>,
    ) -> rusqlite::Result<bool> {
        let email = email.map(|e| e.to_ascii_lowercase());
        Ok(conn
            .query_row(
                "SELECT 1 FROM channel_removed_members \
                 WHERE channel = ?1 AND removed_at > ?5 \
                   AND (holder = ?2 OR (subject IS NOT NULL AND subject = ?3) OR (email IS NOT NULL AND email = ?4))",
                params![&channel.0[..], &holder[..], subject, email, since.map_or(-1, |s| s as i64)],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The owner takes the removal marks of `holders` off `channel` (they drew an edge that names
    /// them again). `false` -- and nothing written -- unless `owner` owns the channel.
    pub fn clear_removed_marks(&self, channel: &ChannelId, owner: &str, holders: &[[u8; 32]]) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let is_owner = conn
            .query_row("SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2", params![&channel.0[..], owner], |_| Ok(()))
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(false);
        }
        for h in holders {
            conn.execute(
                "DELETE FROM channel_removed_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &h[..]],
            )?;
        }
        Ok(true)
    }

    /// An invitation the owner minted (at `since`) is being redeemed by `holder`/`subject`/`email`:
    /// the owner's own decision, so removals older than the invitation no longer stand.
    pub fn clear_removals_for_invite(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
        subject: Option<&str>,
        email: Option<&str>,
    ) -> rusqlite::Result<()> {
        let email = email.map(|e| e.to_ascii_lowercase());
        self.writer.lock_safe().execute(
            "DELETE FROM channel_removed_members WHERE channel = ?1 \
             AND (holder = ?2 OR (subject IS NOT NULL AND subject = ?3) OR (email IS NOT NULL AND email = ?4))",
            params![&channel.0[..], &holder[..], subject, email],
        )?;
        Ok(())
    }

    /// Was `holder` explicitly removed from `channel` (and not admitted again since)? Consulted
    /// before the topology path may authorize it.
    pub fn is_removed_member(&self, channel: &ChannelId, holder: &[u8; 32]) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM channel_removed_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Add `email` (case-insensitively) to `channel`'s self-service **allow-list**
    /// (#248-follow): any portal user who later logs in with a matching *verified*
    /// id_token email may claim their own membership on this channel without the
    /// owner manually exchanging holder keys over e.g. a GitHub issue. Owner-scoped
    /// like [`add_member`](Self::add_member); idempotent (re-adding just refreshes
    /// `added_at`). Returns `false` if `owner` doesn't own `channel`.
    /// [`allowlist_add`](Self::allowlist_add) with a cap on the entries per channel (new
    /// entries only; a listed address is refreshed, lists above a lowered cap stay).
    pub fn allowlist_add_capped(
        &self,
        channel: &ChannelId,
        owner: &str,
        email: &str,
        now: u64,
        max: u32,
    ) -> rusqlite::Result<AddOutcome> {
        let conn = self.writer.lock_safe();
        let is_owner = conn
            .query_row("SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2", params![&channel.0[..], owner], |_| Ok(()))
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(AddOutcome::NotOwner);
        }
        let email = email.to_ascii_lowercase();
        let present = conn
            .query_row("SELECT 1 FROM channel_allowlist WHERE channel = ?1 AND email = ?2", params![&channel.0[..], email], |_| Ok(()))
            .optional()?
            .is_some();
        if !present {
            let n: u32 = conn.query_row("SELECT COUNT(*) FROM channel_allowlist WHERE channel = ?1", params![&channel.0[..]], |r| r.get(0))?;
            if n >= max {
                return Ok(AddOutcome::OverLimit);
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO channel_allowlist (channel, email, added_by, added_at) VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], email, owner, now as i64],
        )?;
        // Putting the e-mail on the list again is the owner's decision to let that person back.
        conn.execute(
            "DELETE FROM channel_removed_members WHERE channel = ?1 AND email = ?2",
            params![&channel.0[..], email],
        )?;
        Ok(AddOutcome::Added)
    }

    pub fn allowlist_add(
        &self,
        channel: &ChannelId,
        owner: &str,
        email: &str,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(false);
        }
        conn.execute(
            "INSERT OR REPLACE INTO channel_allowlist (channel, email, added_by, added_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], email.to_ascii_lowercase(), owner, now as i64],
        )?;
        conn.execute(
            "DELETE FROM channel_removed_members WHERE channel = ?1 AND email = ?2",
            params![&channel.0[..], email.to_ascii_lowercase()],
        )?;
        Ok(true)
    }

    /// Remove `email` from `channel`'s allow-list. Owner-scoped, idempotent; `false`
    /// if not the owner (or unknown channel). Does **not** revoke an already-claimed
    /// membership — that's still [`remove_member`](Self::remove_member); this only
    /// stops a *future* claim.
    pub fn allowlist_remove(&self, channel: &ChannelId, owner: &str, email: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(false);
        }
        conn.execute(
            "DELETE FROM channel_allowlist WHERE channel = ?1 AND email = ?2",
            params![&channel.0[..], email.to_ascii_lowercase()],
        )?;
        Ok(true)
    }

    /// List `channel`'s allow-listed emails. Owner-scoped: `None` if `owner` doesn't
    /// own `channel` (or it's unknown), `Some(emails)` otherwise (empty when no
    /// entries).
    pub fn allowlist_list(&self, channel: &ChannelId, owner: &str) -> rusqlite::Result<Option<Vec<String>>> {
        let conn = self.read();
        let is_owner: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !is_owner {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT email FROM channel_allowlist WHERE channel = ?1 ORDER BY added_at ASC",
        )?;
        let emails = stmt
            .query_map(params![&channel.0[..]], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(emails))
    }

    /// Whether `email` (case-insensitive) is allow-listed on `channel` — the gate the
    /// self-service **claim** endpoint checks against the caller's own *verified*
    /// session email. Deliberately **not** owner-scoped: the claimant isn't the owner.
    pub fn allowlist_contains(&self, channel: &ChannelId, email: &str) -> rusqlite::Result<bool> {
        Ok(self
            .read()
            .query_row(
                "SELECT 1 FROM channel_allowlist WHERE channel = ?1 AND email = ?2",
                params![&channel.0[..], email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Self-service claim (#248-follow): add `holder` as a member of `channel`,
    /// authorized not by an owner-signed request but by `email` being on the
    /// channel's own allow-list — the counterpart to
    /// [`add_member`](Self::add_member) for a caller who **isn't** the owner.
    /// Returns `false` (no write) when `email` isn't allow-listed for `channel`
    /// (covers an unknown channel too, since its allow-list is then empty).
    /// Idempotent, same as `add_member`: re-claiming refreshes the recorded Noise
    /// key. The allow-list check and the insert happen under the same lock, so a
    /// concurrent `allowlist_remove` can't race a claim into landing anyway.
    ///
    /// Also stamps `channel_allowlist.claimed_at` for this `(channel, email)` pair
    /// (`now`), so [`channels_for_email`](Self::channels_for_email) can report
    /// claim status without needing to already know the claimant's holder key.
    pub fn claim_via_allowlist(
        &self,
        channel: &ChannelId,
        email: &str,
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        noise_attestation: &[u8; 64],
        now: u64,
        subject: Option<&str>,
    ) -> rusqlite::Result<ClaimOutcome> {
        let conn = self.writer.lock_safe();
        let allowed: bool = conn
            .query_row(
                "SELECT 1 FROM channel_allowlist WHERE channel = ?1 AND email = ?2",
                params![&channel.0[..], email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !allowed {
            return Ok(ClaimOutcome::NotAllowlisted);
        }
        // Removed means removed: not through the allow-list, and not with a new holder key either.
        if Self::removal_blocks_on(&conn, channel, holder, subject, Some(email), None)? {
            return Ok(ClaimOutcome::RemovedByOwner);
        }
        // #577: the allow-list authorizes an EMAIL; the row this writes is keyed on
        // `(channel, holder)`, and `holder` comes from the caller with nothing binding the
        // two. The attestation check upstream stops a FORGED key, not a REPLAYED one: every
        // member legitimately receives the other members' `(noise_pubkey, attestation)` from
        // the edge's authorize response, so one allow-listed member could re-submit another
        // member's older attested key and, through `INSERT OR REPLACE`, roll that member's
        // pinned key back to a value it had rotated away from. The same call also replaced
        // the `channel_member_subjects` row below, redirecting the victim's deposited-grant
        // pickup (`holders_for_subject`, subject-scoped) to the caller.
        //
        // So: a holder already claimed by a portal subject may only be re-claimed by THAT
        // subject. Rotation by the rightful member keeps working; taking over someone else's
        // holder does not. Deliberately narrow -- it refuses only when the store can name a
        // different owner, never on a first claim, so it cannot lock out a legitimate member
        // whose holder nobody has claimed.
        if let Some(subject) = subject {
            let owned_by_other: bool = conn
                .query_row(
                    "SELECT 1 FROM channel_member_subjects \
                     WHERE channel = ?1 AND holder = ?2 AND subject <> ?3",
                    params![&channel.0[..], &holder[..], subject],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if owned_by_other {
                return Ok(ClaimOutcome::HolderClaimedByAnother);
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO channel_members (channel, holder, noise_pubkey, noise_attestation) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], &holder[..], &noise_pubkey[..], &noise_attestation[..]],
        )?;
        conn.execute(
            "DELETE FROM channel_removed_members WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        conn.execute(
            "UPDATE channel_allowlist SET claimed_at = ?3 WHERE channel = ?1 AND email = ?2",
            params![&channel.0[..], email.to_ascii_lowercase(), now as i64],
        )?;
        // #514: remember which portal subject claimed this holder, so the member's
        // own session can later find its holders (and re-fetch deposited grants)
        // without retyping key material. `subject` is `None` for legacy callers
        // that have no session identity to record.
        if let Some(subject) = subject {
            conn.execute(
                "INSERT OR REPLACE INTO channel_member_subjects (channel, holder, subject, claimed_at, email) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&channel.0[..], &holder[..], subject, now as i64, email.to_ascii_lowercase()],
            )?;
        }
        Ok(ClaimOutcome::Claimed)
    }

    /// #514 claim-invite: mint a single-use invitation for `holder` to join `channel`,
    /// redeemable for [`CLAIM_INVITE_TTL_SECS`] from `now`. Owner-scoped exactly like
    /// [`deposit_grant`](Self::deposit_grant): `None` (no write) unless `owner` owns
    /// `channel` -- the route reports that as a 404 so a stranger can't tell an unknown
    /// channel from someone else's. Returns the raw base64url token (32 random bytes)
    /// and its expiry; only the token's SHA-256 is stored. The attestation is NOT
    /// re-verified here (the route does that up front, same as the claim itself).
    #[allow(clippy::too_many_arguments)]
    pub fn mint_claim_invite(
        &self,
        channel: &ChannelId,
        owner: &str,
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        noise_attestation: &[u8; 64],
        label: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<Option<(String, u64)>> {
        use base64::Engine;
        let conn = self.writer.lock_safe();
        let owns: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !owns {
            return Ok(None);
        }
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let expires_at = now.saturating_add(CLAIM_INVITE_TTL_SECS);
        conn.execute(
            "INSERT INTO channel_claim_invites \
             (token_hash, channel, holder, noise_pubkey, noise_attestation, label, minted_by, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                claim_invite_token_hash(&token),
                &channel.0[..],
                &holder[..],
                &noise_pubkey[..],
                &noise_attestation[..],
                label,
                owner,
                now as i64,
                expires_at as i64
            ],
        )?;
        Ok(Some((token, expires_at)))
    }

    /// #514 claim-invite: resolve `token` as of `now`, without consuming it (what the
    /// confirm PAGE renders from). Deliberately **not** owner-scoped: the reader is
    /// the invitee. See [`ClaimInviteLookup`] for the refusal order.
    pub fn claim_invite(&self, token: &str, now: u64) -> rusqlite::Result<ClaimInviteLookup> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Option<String>, String, i64, i64, Option<i64>)> = self
            .read()
            .query_row(
                "SELECT channel, holder, noise_pubkey, noise_attestation, label, minted_by, \
                        created_at, expires_at, consumed_at \
                 FROM channel_claim_invites WHERE token_hash = ?1",
                params![claim_invite_token_hash(token)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((channel, holder, noise_pubkey, noise_attestation, label, minted_by, created_at, expires_at, consumed_at)) =
            row
        else {
            return Ok(ClaimInviteLookup::Unknown);
        };
        if consumed_at.is_some() {
            return Ok(ClaimInviteLookup::Consumed);
        }
        if now >= expires_at as u64 {
            return Ok(ClaimInviteLookup::Expired);
        }
        let (Ok(channel), Ok(holder), Ok(noise_pubkey), Ok(noise_attestation)) = (
            <[u8; 32]>::try_from(channel),
            <[u8; 32]>::try_from(holder),
            <[u8; 32]>::try_from(noise_pubkey),
            <[u8; 64]>::try_from(noise_attestation),
        ) else {
            // Only reachable through a hand-edited row; treat it as no invitation
            // rather than handing a malformed identity to the claim path.
            return Ok(ClaimInviteLookup::Unknown);
        };
        Ok(ClaimInviteLookup::Valid(ClaimInvite {
            channel: ChannelId(channel),
            holder,
            noise_pubkey,
            noise_attestation,
            label,
            minted_by,
            created_at: created_at as u64,
            expires_at: expires_at as u64,
        }))
    }

    /// #514 claim-invite: burn `token` exactly once. A single guarded `UPDATE` (still
    /// unconsumed AND unexpired as of `now`) makes two racing confirms of the same link
    /// resolve to exactly one `true`; the loser sees `false` and the route answers 410.
    /// Same single-use posture as [`consume_invitation`](Self::consume_invitation).
    pub fn consume_claim_invite(&self, token: &str, now: u64) -> rusqlite::Result<bool> {
        let changed = self.writer.lock_safe().execute(
            "UPDATE channel_claim_invites SET consumed_at = ?2 \
             WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
            params![claim_invite_token_hash(token), now as i64],
        )?;
        Ok(changed > 0)
    }

    #[cfg(test)]
    pub(crate) fn insert_claim_invite_for_test(&self, token: &str, expires_at: u64, consumed_at: Option<u64>) {
        self.writer
            .lock_safe()
            .execute(
                "INSERT INTO channel_claim_invites \
                 (token_hash, channel, holder, noise_pubkey, noise_attestation, label, minted_by, created_at, expires_at, consumed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'owner', 0, ?6, ?7)",
                params![
                    claim_invite_token_hash(token),
                    &[1u8; 32][..],
                    &[2u8; 32][..],
                    &[3u8; 32][..],
                    &[4u8; 64][..],
                    expires_at as i64,
                    consumed_at.map(|c| c as i64),
                ],
            )
            .unwrap();
    }

    /// #775 item 2: delete claim invites that were consumed or expired before `cutoff`.
    /// A pruned token resolves to [`ClaimInviteLookup::Unknown`] instead of
    /// `Consumed`/`Expired` -- still refused, only the message differs, which is why the
    /// retention loop keeps a grace period rather than pruning at expiry.
    pub fn prune_claim_invites(&self, cutoff: u64) -> rusqlite::Result<usize> {
        self.writer.lock_safe().execute(
            "DELETE FROM channel_claim_invites \
             WHERE expires_at < ?1 OR (consumed_at IS NOT NULL AND consumed_at < ?1)",
            params![cutoff as i64],
        )
    }

    /// Self-service discoverability (2026-08-01): every channel `email`
    /// (case-insensitive) is allow-listed for, most-recently-added first, with
    /// whether they've already claimed membership. This is the query behind the
    /// portal account page's "Your Channels" section — a logged-in, verified-
    /// email user's own view of what they've been invited to, with no need to be
    /// told a raw channel id out of band first. Deliberately **not** owner-scoped
    /// (same posture as [`allowlist_contains`](Self::allowlist_contains)/
    /// [`claim_via_allowlist`](Self::claim_via_allowlist) — the caller here is the
    /// invitee, not the owner) and deliberately scoped to exactly the caller's own
    /// verified email — never call this with an email the session doesn't own.
    /// #514: the channel OWNER deposits `holder`'s already-signed grant for later
    /// (re-)pickup through the member's portal session -- the persistent replacement
    /// for demo-side one-shot delivery (the sort#26 class). Owner-scoped like every
    /// membership mutation; the holder must already be a member (deposit-for-stranger
    /// is a 404-shaped refusal, not a silent insert). Idempotent upsert: re-depositing
    /// (e.g. after a grant rotation) replaces the stored bytes.
    pub fn deposit_grant(
        &self,
        channel: &ChannelId,
        owner: &str,
        holder: &[u8; 32],
        grant_hex: &str,
        now: u64,
    ) -> rusqlite::Result<GrantDepositOutcome> {
        let conn = self.writer.lock_safe();
        let owns: bool = conn
            .query_row(
                "SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2",
                params![&channel.0[..], owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !owns {
            return Ok(GrantDepositOutcome::NotOwner);
        }
        let member: bool = conn
            .query_row(
                "SELECT 1 FROM channel_members WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !member {
            return Ok(GrantDepositOutcome::NotAMember);
        }
        conn.execute(
            "INSERT OR REPLACE INTO channel_grant_deposits (channel, holder, grant_hex, deposited_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&channel.0[..], &holder[..], grant_hex, now as i64],
        )?;
        Ok(GrantDepositOutcome::Deposited)
    }

    /// #514: every (holder, deposited grant) pair on `channel` that `subject`'s own
    /// portal claims produced -- what the member-facing fetch surface serves. Holders
    /// the subject claimed but whose grant nobody deposited yet are returned with
    /// `None`, so the caller can render "waiting for your grant" instead of a bare 404.
    pub fn deposited_grants_for_subject(
        &self,
        channel: &ChannelId,
        subject: &str,
    ) -> rusqlite::Result<Vec<([u8; 32], Option<String>)>> {
        let conn = self.writer.lock_safe();
        let mut stmt = conn.prepare(
            "SELECT s.holder, d.grant_hex FROM channel_member_subjects s \
             LEFT JOIN channel_grant_deposits d ON d.channel = s.channel AND d.holder = s.holder \
             WHERE s.channel = ?1 AND s.subject = ?2 ORDER BY s.claimed_at",
        )?;
        let rows = stmt.query_map(params![&channel.0[..], subject], |row| {
            let h: Vec<u8> = row.get(0)?;
            let g: Option<String> = row.get(1)?;
            Ok((h, g))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (h, g) = r?;
            let mut holder = [0u8; 32];
            if h.len() == 32 {
                holder.copy_from_slice(&h);
                out.push((holder, g));
            }
        }
        Ok(out)
    }

    /// #859: every identity `subject`'s own portal claims produced, across ALL channels,
    /// with its PUBLIC data only (holder key, Noise public key, claim time, and the
    /// owner-deposited signed grant if any). Strictly keyed on the caller's subject -- the
    /// cross-channel counterpart of [`deposited_grants_for_subject`](Self::deposited_grants_for_subject).
    /// No private key can be in here: the platform never receives one.
    pub fn claimed_identities_for_subject(&self, subject: &str) -> rusqlite::Result<Vec<ClaimedIdentity>> {
        let conn = self.writer.lock_safe();
        let mut stmt = conn.prepare(
            "SELECT s.channel, s.holder, s.claimed_at, m.noise_pubkey, d.grant_hex \
             FROM channel_member_subjects s \
             LEFT JOIN channel_members m ON m.channel = s.channel AND m.holder = s.holder \
             LEFT JOIN channel_grant_deposits d ON d.channel = s.channel AND d.holder = s.holder \
             WHERE s.subject = ?1 ORDER BY s.claimed_at DESC, s.channel, s.holder",
        )?;
        let rows = stmt
            .query_map(params![subject], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(c, h, at, n, g)| {
                Some(ClaimedIdentity {
                    channel: ChannelId(<[u8; 32]>::try_from(c.as_slice()).ok()?),
                    holder: <[u8; 32]>::try_from(h.as_slice()).ok()?,
                    claimed_at: at.max(0) as u64,
                    noise_pubkey: n.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()),
                    grant_hex: g,
                })
            })
            .collect())
    }

    pub fn channels_for_email(&self, email: &str) -> rusqlite::Result<Vec<(ChannelId, Option<u64>)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT channel, claimed_at FROM channel_allowlist WHERE email = ?1 ORDER BY added_at DESC",
        )?;
        let rows = stmt
            .query_map(params![email.to_ascii_lowercase()], |r| {
                let channel: Vec<u8> = r.get(0)?;
                let claimed_at: Option<i64> = r.get(1)?;
                Ok((channel, claimed_at))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(channel, claimed_at)| {
                let channel: [u8; 32] = channel.try_into().ok()?;
                Some((ChannelId(channel), claimed_at.map(|v| v as u64)))
            })
            .collect())
    }
}

/// SQLite-backed store for declarative **networks** (#102): the durable desired-state
/// the SDN-style control plane reconciles the mesh toward. A [`ct_common::policy::Network`]
/// (agents + policy) is persisted as a JSON blob keyed by `(owner, id)`, so it is strictly
/// **owner-scoped** — a subject can only read or write networks it owns. The controller
/// loads a network, calls `desired_channels()` + `reconcile(...)`, and mints/revokes grants
/// (a later packet); this store is just the persistence.
pub struct SqliteNetworkStore {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteNetworkStore);

impl SqliteNetworkStore {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS networks (
                 owner TEXT NOT NULL,
                 id    TEXT NOT NULL,
                 json  TEXT NOT NULL,
                 PRIMARY KEY (owner, id)
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Persist (create or replace) `owner`'s network `id`. The `Network` is stored as
    /// JSON; a malformed serialization is a programming error, so it maps to a DB error.
    pub fn put(
        &self,
        owner: &str,
        id: &str,
        network: &ct_common::policy::Network,
    ) -> rusqlite::Result<()> {
        let json = serde_json::to_string(network)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        self.conn.lock_safe().execute(
            "INSERT OR REPLACE INTO networks (owner, id, json) VALUES (?1, ?2, ?3)",
            params![owner, id, json],
        )?;
        Ok(())
    }

    /// [`put`](Self::put) with a per-owner cap on the NUMBER of networks. Replacing a network
    /// the owner already has is always allowed (so an owner above the cap, e.g. from before it
    /// existed, keeps working on what they have); only creating a new one is refused. Returns
    /// `false` when refused. Count and write happen under the one connection lock.
    pub fn put_capped(
        &self,
        owner: &str,
        id: &str,
        network: &ct_common::policy::Network,
        max: u32,
    ) -> rusqlite::Result<bool> {
        let json = serde_json::to_string(network)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let conn = self.conn.lock_safe();
        let exists = conn
            .query_row("SELECT 1 FROM networks WHERE owner = ?1 AND id = ?2", params![owner, id], |_| Ok(()))
            .optional()?
            .is_some();
        if !exists {
            let n: u32 = conn.query_row("SELECT COUNT(*) FROM networks WHERE owner = ?1", params![owner], |r| r.get(0))?;
            if n >= max {
                return Ok(false);
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO networks (owner, id, json) VALUES (?1, ?2, ?3)",
            params![owner, id, json],
        )?;
        Ok(true)
    }

    /// Load `owner`'s network `id`, or `None` if they own no such network (so another
    /// subject's network id is invisible — owner isolation). A stored blob that no longer
    /// deserializes, OR that fails [`ct_common::policy::Network::validate`] (#478), is treated
    /// as absent rather than erroring the caller.
    ///
    /// `validate()` is opt-in and today only ever invoked by the authenticated `PUT` handler
    /// (`network_put`, `service.rs`) before a `put()` here — nothing enforces it at the storage
    /// layer itself, so a row written before the validator existed, or by any future write path
    /// that forgets to call it, would otherwise deserialize straight back out with no
    /// revalidation. `min_latency_overlay`/`Network::explain` degrade silently on an
    /// invalid/partitioned network rather than erroring, which is exactly the failure mode the
    /// validator exists to prevent — so re-check it here too, on every read, closing that gap
    /// for every current AND future caller of `get()` in one place.
    pub fn get(&self, owner: &str, id: &str) -> rusqlite::Result<Option<ct_common::policy::Network>> {
        let json: Option<String> = self
            .conn
            .lock_safe()
            .query_row(
                "SELECT json FROM networks WHERE owner = ?1 AND id = ?2",
                params![owner, id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|j| serde_json::from_str::<ct_common::policy::Network>(&j).ok())
            .filter(|network| network.validate().is_ok()))
    }

    /// Delete `owner`'s network `id`; returns whether a row was removed.
    pub fn delete(&self, owner: &str, id: &str) -> rusqlite::Result<bool> {
        let n = self.conn.lock_safe().execute(
            "DELETE FROM networks WHERE owner = ?1 AND id = ?2",
            params![owner, id],
        )?;
        Ok(n > 0)
    }

    /// The ids of every network `owner` owns (sorted), for a listing view.
    pub fn list(&self, owner: &str) -> rusqlite::Result<Vec<String>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare("SELECT id FROM networks WHERE owner = ?1 ORDER BY id")?;
        let ids = stmt
            .query_map(params![owner], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids)
    }
}

/// Why a durable topology-assignment operation failed: either an assignment-rule
/// violation ([`crate::topology::AssignError`]) or the database.
#[derive(Debug)]
pub enum TopologyError {
    /// The transition violated the exclusivity / ownership rules.
    Assign(crate::topology::AssignError),
    /// A database error.
    Db(rusqlite::Error),
}

impl std::fmt::Display for TopologyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TopologyError::Assign(e) => write!(f, "{e}"),
            TopologyError::Db(e) => write!(f, "database error: {e}"),
        }
    }
}

impl std::error::Error for TopologyError {}

impl From<rusqlite::Error> for TopologyError {
    fn from(e: rusqlite::Error) -> Self {
        TopologyError::Db(e)
    }
}

impl From<crate::topology::AssignError> for TopologyError {
    fn from(e: crate::topology::AssignError) -> Self {
        TopologyError::Assign(e)
    }
}

/// SQLite-backed store for the Topology Editor's **exclusive agent-to-topology
/// assignment** (#107): the durable equivalent of [`crate::topology::AgentAssignment`],
/// so the exclusivity constraint (*an agent belongs to at most one topology; sharing can
/// only be revoked, not reassigned*) holds across restarts. One row per agent records its
/// owner and, if shared, the single topology it belongs to; the pure state machine
/// enforces every transition. (The `Topology` entity + edge-list are follow packets; this
/// is the membership core.)
/// #398: hybrid pooled-reads-single-writer store (#344 pattern; see [`SqliteTunnelStore`]'s
/// struct doc for the full read/write-contention reasoning). [`topology_authorizes`] is the
/// fallback branch of the same `/internal/channel/authorize` hot path [`SqliteChannelStore`]'s
/// own struct doc describes (a JOIN across `topology_edges`/`topologies`, previously a full
/// table scan per #464), and [`topology_by_uuid`] + [`agents_in`]/[`edges`] back the public
/// `GET /net/:uuid` live-status page — pure sequential reads on every load. Many other methods
/// here do an internal read-check-then-write under one held lock (e.g. `can_collaborate`/
/// `owns_topology` gating `add_edge_collab`) and stay on `writer` as a single unit — only
/// methods that are genuinely READ-ONLY end to end move to the pool.
///
/// [`topology_authorizes`]: Self::topology_authorizes
/// [`topology_by_uuid`]: Self::topology_by_uuid
/// [`agents_in`]: Self::agents_in
/// [`edges`]: Self::edges
pub struct SqliteTopologyStore {
    /// The one connection every WRITE method uses, unchanged in shape from every other
    /// non-migrated store's `conn` field (see the struct doc for why writes stay serialized).
    writer: Mutex<Connection>,
    /// Extra read-only connections for every READ-only method (see [`Self::read`]). `None` for
    /// an in-memory store (see [`SqliteTunnelStore::readers`]'s doc for why).
    readers: Option<r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>>,
}

/// Decode a topology node id — a 32-byte agent holder key as 64 hex chars (#107-enforce unified
/// identity) — into raw bytes, or `None` if it is not exactly 64 valid hex characters (so a
/// non-holder-key label is skipped by [`SqliteTopologyStore::authorized_channels`] rather than
/// naming a bogus channel).
fn topo_node_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

impl SqliteTopologyStore {
    /// Open (creating if needed) a durable store at `path`, plus a pool of extra read-only
    /// connections (#398; see the struct doc).
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let mut store = Self::from_connection(open_tuned(path)?)?;
        store.readers = Some(reader_pool(path));
        Ok(store)
    }

    /// Open an ephemeral in-memory store (tests / stateless runs). No reader pool (#398) --
    /// every method, read or write, goes through `writer`, exactly like before this migration.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// A connection for a READ-only method (#398; same shape as [`SqliteTunnelStore::read`]).
    fn read(&self) -> ReadConn<'_> {
        match self.readers.as_ref().and_then(|pool| pool.get().ok()) {
            Some(pooled) => ReadConn::Pooled(pooled),
            None => ReadConn::Direct(self.writer.lock_safe()),
        }
    }

    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS topology_agents (
                 agent    TEXT PRIMARY KEY,
                 owner    TEXT NOT NULL,
                 topology TEXT
             );
             -- #463: `agent` is the primary key, but queries filter by `topology`,
             -- which has no index of its own.
             CREATE INDEX IF NOT EXISTS idx_topology_agents_topology
                 ON topology_agents (topology);
             CREATE TABLE IF NOT EXISTS topologies (
                 id       TEXT PRIMARY KEY,
                 owner    TEXT NOT NULL,
                 net_uuid TEXT NOT NULL UNIQUE
             );
             -- #775 item 8: list_topologies (the portal's own topologies page) and the
             -- owner-scoped existence check both filter `WHERE owner = ?1` -- unindexed,
             -- a full scan of every topology on the platform for either call.
             CREATE INDEX IF NOT EXISTS idx_topologies_owner ON topologies (owner);
             CREATE TABLE IF NOT EXISTS topology_edges (
                 topology TEXT NOT NULL,
                 a        TEXT NOT NULL,
                 b        TEXT NOT NULL,
                 PRIMARY KEY (topology, a, b)
             );
             -- #464: topology_authorizes runs on every channel admission, scanning
             -- every edge across every topology -- these make the two rewritten
             -- index-seekable branches below actually seekable.
             CREATE INDEX IF NOT EXISTS idx_topology_edges_a ON topology_edges (a);
             CREATE INDEX IF NOT EXISTS idx_topology_edges_b ON topology_edges (b);
             -- #107-complex: a topology is shared with another Keycloak account by e-mail
             -- (mirrors channel_allowlist's shape/semantics) -- the default stays owner-only
             -- (no rows here), sharing is a strictly additive grant. A shared subject may view
             -- the topology and wire in their OWN agents/edges (collaborative composition, the
             -- use case topology.rs's original module doc already anticipated: 'their own, or
             -- ones shared to them') but never the owner-only governance actions (delete,
             -- operator-bind, manage the share list itself).
             CREATE TABLE IF NOT EXISTS topology_shares (
                 topology  TEXT NOT NULL,
                 email     TEXT NOT NULL,
                 added_by  TEXT NOT NULL,
                 added_at  INTEGER NOT NULL,
                 PRIMARY KEY (topology, email)
             );
             -- #463: PRIMARY KEY (topology, email) only helps queries constraining the
             -- leading column; several queries filter on email alone.
             CREATE INDEX IF NOT EXISTS idx_topology_shares_email
                 ON topology_shares (email);",
        )?;
        // #107-ui-mode: the per-topology overlay mode (a RoutingApproach token) the owner
        // chooses — direct (`baseline`, the default) vs complex-adaptive (`smart-route`/
        // `shortcut`). Additive (#44): a pre-existing self-host DB gains the column with the
        // safe direct default, so older topologies keep working unchanged.
        ensure_column(&conn, "topologies", "overlay_mode", "TEXT NOT NULL DEFAULT 'baseline'")?;
        // #107-enforce: the topology's bound operator public key — the ed25519 identity its overlay
        // links derive channels under (`channel_id_for_link` is operator-bound). Nullable + additive
        // (#44): a legacy topology has no operator bound (enforcement simply doesn't apply to it yet),
        // and self-host DBs upgrade in place. Self-contained on the topology so enforcement needs no
        // fragile cross-store join to discover whose operator authority governs the overlay.
        ensure_column(&conn, "topologies", "operator_pubkey", "BLOB")?;
        // #107-complex: an agent's node KIND in the topology graph -- 'peer' (default, a
        // regular channel member) or 'super-peer' (a byte-transparent UDP relay other LAN
        // members route through, ct-agent's `channel super-peer` subcommand). Purely a
        // rendering/informational hint at this layer -- the graph's actual admission
        // semantics (authorized_channels/topology_authorizes) are unchanged by it; a
        // super-peer node is still just an agent id in the edge graph. Additive (#44).
        ensure_column(&conn, "topology_agents", "kind", "TEXT NOT NULL DEFAULT 'peer'")?;
        // #698 finding 6: an optional, owner-set human-readable alias for the agent --
        // every node otherwise rendered the same truncated `a1a1a1a1…`-style holder-key
        // prefix, which becomes impossible to tell apart once several agents share a
        // near-identical real-key prefix. Nullable + additive (#44); agent-scoped (not
        // topology-scoped) like `kind`, so it survives a revoke/reassign cycle the same
        // way -- `persist`'s `ON CONFLICT` update deliberately never touches this column.
        ensure_column(&conn, "topology_agents", "label", "TEXT")?;
        // #107-complex: an edge may explicitly name a REAL, separately-registered channel
        // (from SqliteChannelStore) it carries, instead of only ever relying on the
        // implicit, derived channel_id_for_link(a, b). Nullable + additive (#44): most
        // edges never set this, and derivation is unaffected either way -- this is purely
        // link-info display + an explicit association a collaborator can attach, not a new
        // authorization path (authorized_channels/topology_authorizes still only ever
        // consult the derived id, so an explicit channel_id here cannot be used to smuggle
        // admission for a channel the drawn edge doesn't actually imply).
        ensure_column(&conn, "topology_edges", "channel_id", "BLOB")?;
        // #405: one-time migration for rows written before add_edge/remove_edge/*_collab/
        // set_edge_channel normalized case (this same change). Pre-existing rows may have
        // the caller's original, possibly-mixed-case spelling, and topology_authorizes'
        // own `lower(e.a)`/`lower(e.b)` check silently masked that until now.
        //
        // Two differently-cased rows for the SAME logical edge (e.g. ('A','b') and
        // ('a','B')) would both lowercase to the same (topology, a, b) triple, colliding
        // on `PRIMARY KEY (topology, a, b)` — a plain `UPDATE ... SET a=lower(a),
        // b=lower(b)` would abort partway through on that collision. Dedupe defensively
        // first (keep the row with a non-NULL channel_id if the group has one, otherwise
        // any row — losing a purely-cosmetic duplicate is fine; losing which channel_id
        // was attached is not) via a fresh temp table, then replace the row set atomically.
        //
        // Runs only when a row actually needs it, and as ONE transaction: the replacement is a
        // DELETE followed by an INSERT, and a crash between the two (this runs at every start)
        // used to leave the table empty -- the temp table dies with the connection.
        let needs_case_migration: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM topology_edges WHERE a <> lower(a) OR b <> lower(b))",
            [],
            |r| r.get(0),
        )?;
        if needs_case_migration {
            let tx = rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS topology_edges_405_dedup AS
                     SELECT topology, lower(a) AS a, lower(b) AS b,
                            MAX(channel_id) AS channel_id
                     FROM topology_edges
                     GROUP BY topology, lower(a), lower(b);
                 DELETE FROM topology_edges;
                 INSERT INTO topology_edges (topology, a, b, channel_id)
                     SELECT topology, a, b, channel_id FROM topology_edges_405_dedup;
                 DROP TABLE topology_edges_405_dedup;",
            )?;
            tx.commit()?;
        }
        Ok(Self {
            writer: Mutex::new(conn),
            readers: None,
        })
    }

    /// Set a topology's **overlay mode** (#107-ui-mode) — the owner's choice of *direct*
    /// (`RoutingApproach::Baseline`) vs *complex-adaptive* (`SmartRoute`/`Shortcut`). Owner-
    /// scoped: returns `false` (no-op) if `id` doesn't exist or isn't owned by `owner`, so a
    /// subject can never retune a topology it doesn't own. The canonical token is stored.
    pub fn set_overlay_mode(
        &self,
        owner: &str,
        id: &str,
        mode: ct_common::overlay::RoutingApproach,
    ) -> rusqlite::Result<bool> {
        let n = self.writer.lock_safe().execute(
            "UPDATE topologies SET overlay_mode = ?3 WHERE id = ?1 AND owner = ?2",
            params![id, owner, mode.as_str()],
        )?;
        Ok(n == 1)
    }

    /// A topology's overlay mode (#107-ui-mode), or `None` if the topology doesn't exist. A
    /// legacy/unrecognized stored value degrades to `RoutingApproach::Baseline` (direct) — a
    /// stored mode never makes the read fail.
    pub fn overlay_mode(
        &self,
        id: &str,
    ) -> rusqlite::Result<Option<ct_common::overlay::RoutingApproach>> {
        let raw: Option<String> = self
            .read()
            .query_row(
                "SELECT overlay_mode FROM topologies WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.map(|s| {
            ct_common::overlay::RoutingApproach::parse(&s)
                .unwrap_or(ct_common::overlay::RoutingApproach::Baseline)
        }))
    }

    /// Bind a topology's **operator public key** (#107-enforce): the ed25519 operator identity its
    /// overlay links derive channels under. Self-contained on the topology so enforcement needs no
    /// fragile cross-store join — the overlay itself declares whose operator authority governs it.
    ///
    /// **Two independent checks, both required (#107-enforce ii-a):**
    /// * **owner-scoping** — returns `false` (no-op) if `id` doesn't exist or isn't owned by
    ///   `owner`, so a subject can never rebind a topology it doesn't own.
    /// * **proof-of-possession** — `proof` must be the operator's ed25519 signature over
    ///   [`topology_operator_binding_bytes`](ct_common::channel::topology_operator_binding_bytes);
    ///   a binding whose proof doesn't verify under `operator_pubkey` is rejected (`false`).
    ///   Because `operator_pubkey` is public, without this anyone could bind a *victim's* operator
    ///   key to their own topology and (once enforcement consults it) mint admission to the
    ///   victim's channels. Owner-scoping proves *topology* control; this proves *operator-secret*
    ///   possession.
    ///
    /// Idempotent (a valid re-bind overwrites).
    pub fn set_operator(
        &self,
        owner: &str,
        id: &str,
        operator_pubkey: &[u8; 32],
        proof: &[u8; 64],
    ) -> rusqlite::Result<bool> {
        if !ct_common::channel::verify_topology_operator_binding(id, operator_pubkey, proof) {
            return Ok(false);
        }
        let n = self.writer.lock_safe().execute(
            "UPDATE topologies SET operator_pubkey = ?3 WHERE id = ?1 AND owner = ?2",
            params![id, owner, &operator_pubkey[..]],
        )?;
        Ok(n == 1)
    }

    /// A topology's bound operator public key (#107-enforce), or `None` if the topology doesn't
    /// exist or has no operator bound yet (a legacy/unenforced topology). A stored value of the
    /// wrong length degrades to `None` rather than failing the read.
    pub fn operator(&self, id: &str) -> rusqlite::Result<Option<[u8; 32]>> {
        let raw: Option<Option<Vec<u8>>> = self
            .read()
            .query_row(
                "SELECT operator_pubkey FROM topologies WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.flatten().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()))
    }

    /// Create a topology `id` owned by `owner`, addressed by the unique `net_uuid`.
    /// Returns `false` (no-op) if the `id` is already taken or the `net_uuid` collides —
    /// so ids and subdomains stay unique.
    pub fn create_topology(&self, owner: &str, id: &str, net_uuid: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        let clash: bool = conn
            .query_row(
                "SELECT 1 FROM topologies WHERE id = ?1 OR net_uuid = ?2",
                params![id, net_uuid],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if clash {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO topologies (id, owner, net_uuid) VALUES (?1, ?2, ?3)",
            params![id, owner, net_uuid],
        )?;
        Ok(true)
    }

    /// [`create_topology`](Self::create_topology) with a per-owner cap on the number of
    /// topologies; the count and the insert run under the one writer lock. Topologies an owner
    /// already has above the cap stay usable, only a new one is refused.
    pub fn create_topology_capped(
        &self,
        owner: &str,
        id: &str,
        net_uuid: &str,
        max: u32,
    ) -> rusqlite::Result<TopologyCreate> {
        let conn = self.writer.lock_safe();
        let clash: bool = conn
            .query_row("SELECT 1 FROM topologies WHERE id = ?1 OR net_uuid = ?2", params![id, net_uuid], |_| Ok(()))
            .optional()?
            .is_some();
        if clash {
            return Ok(TopologyCreate::Clash);
        }
        let n: u32 = conn.query_row("SELECT COUNT(*) FROM topologies WHERE owner = ?1", params![owner], |r| r.get(0))?;
        if n >= max {
            return Ok(TopologyCreate::OverLimit);
        }
        conn.execute("INSERT INTO topologies (id, owner, net_uuid) VALUES (?1, ?2, ?3)", params![id, owner, net_uuid])?;
        Ok(TopologyCreate::Created)
    }

    fn row_to_topology(id: String, owner: String, net_uuid: String) -> crate::topology::Topology {
        crate::topology::Topology { id, owner, net_uuid }
    }

    /// The topology with `id`, if it exists.
    pub fn topology(&self, id: &str) -> rusqlite::Result<Option<crate::topology::Topology>> {
        self.read()
            .query_row(
                "SELECT id, owner, net_uuid FROM topologies WHERE id = ?1",
                params![id],
                |r| Ok(Self::row_to_topology(r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
    }

    /// Resolve a topology by its `net_uuid` — the lookup the `<net_uuid>.<zone>`
    /// live-status subdomain uses (UUID-only access for now, #107).
    pub fn topology_by_uuid(&self, net_uuid: &str) -> rusqlite::Result<Option<crate::topology::Topology>> {
        self.read()
            .query_row(
                "SELECT id, owner, net_uuid FROM topologies WHERE net_uuid = ?1",
                params![net_uuid],
                |r| Ok(Self::row_to_topology(r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
    }

    /// Every topology `owner` owns (by id, sorted).
    pub fn list_topologies(&self, owner: &str) -> rusqlite::Result<Vec<crate::topology::Topology>> {
        let conn = self.read();
        let mut stmt = conn
            .prepare("SELECT id, owner, net_uuid FROM topologies WHERE owner = ?1 ORDER BY id")?;
        let rows = stmt
            .query_map(params![owner], |r| {
                Ok(Self::row_to_topology(r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Delete `owner`'s topology `id` (owner-scoped); returns whether a row was removed.
    /// A non-owner's delete is a no-op (`false`), so one subject can't drop another's.
    pub fn delete_topology(&self, owner: &str, id: &str) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let removed = Self::delete_topology_tx(&tx, owner, id)?;
        tx.commit()?;
        Ok(removed)
    }

    /// The body of [`Self::delete_topology`], factored out so
    /// [`Self::delete_all_owned_by`] (#443) can run it for every owned topology
    /// inside ONE transaction/lock instead of one per id -- see that method's doc.
    fn delete_topology_tx(tx: &rusqlite::Transaction<'_>, owner: &str, id: &str) -> rusqlite::Result<bool> {
        let n = tx.execute(
            "DELETE FROM topologies WHERE id = ?1 AND owner = ?2",
            params![id, owner],
        )?;
        if n > 0 {
            // The topology row is gone -- also drop what only made sense while it
            // existed (its wiring and its share list), and release any agent still
            // assigned into it back to "unassigned" rather than leaving it pointed at
            // a dangling topology id (previously left orphaned -- account-deletion
            // cascade work surfaced this as a real, if mostly harmless, leak).
            tx.execute("DELETE FROM topology_edges WHERE topology = ?1", params![id])?;
            tx.execute("DELETE FROM topology_shares WHERE topology = ?1", params![id])?;
            tx.execute(
                "UPDATE topology_agents SET topology = NULL WHERE topology = ?1",
                params![id],
            )?;
        }
        Ok(n > 0)
    }

    /// Every owned topology, agent, edge and share for `owner`, gone (account-deletion
    /// cascade). Reuses [`delete_topology_tx`](Self::delete_topology_tx) per id so the
    /// same cascade rules apply; also drops the owner's now-ownerless
    /// `topology_agents` rows (agents it registered but never assigned) and strips it
    /// as a collaborator from anyone else's share list. Returns the number of owned
    /// topologies removed.
    ///
    /// #443: the whole cascade -- id lookup, every per-topology delete, and the two
    /// final cleanup statements -- runs inside ONE transaction/lock, not one
    /// transaction per topology plus separate un-transacted cleanup. A DB error
    /// partway through previously left an arbitrary prefix of the account's
    /// topologies deleted with no record of how far it got (a retry wasn't
    /// equivalent to a clean run), and released the lock between steps, letting a
    /// concurrent `create_topology` by the same owner slip a row in mid-cascade that
    /// then survived the "delete all" that raced it. Now either the whole cascade
    /// lands or none of it does, and no concurrent writer can observe or create a
    /// half-deleted state.
    pub fn delete_all_owned_by(&self, owner: &str) -> rusqlite::Result<usize> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM topologies WHERE owner = ?1")?;
            let rows = stmt
                .query_map(params![owner], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let mut removed = 0usize;
        for id in &ids {
            if Self::delete_topology_tx(&tx, owner, id)? {
                removed += 1;
            }
        }
        tx.execute("DELETE FROM topology_agents WHERE owner = ?1", params![owner])?;
        tx.execute("DELETE FROM topology_shares WHERE added_by = ?1", params![owner])?;
        tx.commit()?;
        Ok(removed)
    }

    /// Strip `email` as a collaborator from every topology it's been shared into,
    /// regardless of owner (account-deletion cascade: a deleted account should stop
    /// showing up in other people's "shared with" lists too). Returns rows removed.
    pub fn remove_shares_by_email(&self, email: &str) -> rusqlite::Result<usize> {
        Ok(self.writer.lock_safe().execute(
            "DELETE FROM topology_shares WHERE email = ?1",
            params![email.to_ascii_lowercase()],
        )?)
    }

    /// Whether `owner` owns topology `id` (the edit-authorization check).
    fn owns_topology(conn: &Connection, owner: &str, topology: &str) -> rusqlite::Result<bool> {
        Ok(conn
            .query_row(
                "SELECT 1 FROM topologies WHERE id = ?1 AND owner = ?2",
                params![topology, owner],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Wire an **undirected edge** `a—b` into `owner`'s topology (who connects to whom,
    /// #107). Owner-scoped (only the topology owner may edit its wiring) and idempotent;
    /// the pair is canonicalized (`a—b` == `b—a`), so an edge is stored once. Returns
    /// `false` (no-op) if the caller doesn't own the topology, the edge is a self-loop
    /// (`a == b`), or it already exists.
    pub fn add_edge(&self, owner: &str, topology: &str, a: &str, b: &str) -> rusqlite::Result<bool> {
        // #405: node ids are hex-encoded holder keys (case-insensitive), but ordering
        // canonicalization below was case-SENSITIVE byte comparison over the caller's raw
        // spelling — topology_authorizes' own `lower(e.a)`/`lower(e.b)` check assumes
        // case doesn't matter, so lowercasing here first is what actually makes that true.
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        if a == b {
            return Ok(false);
        }
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        let conn = self.writer.lock_safe();
        if !Self::owns_topology(&conn, owner, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "INSERT OR IGNORE INTO topology_edges (topology, a, b) VALUES (?1, ?2, ?3)",
            params![topology, a, b],
        )?;
        Ok(n > 0)
    }

    /// Remove the undirected edge `a—b` from `owner`'s topology (owner-scoped, canonical).
    /// Returns whether a row was removed.
    pub fn remove_edge(&self, owner: &str, topology: &str, a: &str, b: &str) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        // #405: see add_edge's comment — must lowercase identically, or a remove using
        // different casing than the original add silently deletes nothing while
        // topology_authorizes' lower()-based check keeps authorizing the surviving row.
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        let conn = self.writer.lock_safe();
        if !Self::owns_topology(&conn, owner, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "DELETE FROM topology_edges WHERE topology = ?1 AND a = ?2 AND b = ?3",
            params![topology, a, b],
        )?;
        Ok(n > 0)
    }

    /// The undirected edges wired into `topology`, each canonical `(a, b)` with `a <= b`,
    /// sorted. This is the topology's adjacency the optimizer / renderer consume.
    pub fn edges(&self, topology: &str) -> rusqlite::Result<Vec<(String, String)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT a, b FROM topology_edges WHERE topology = ?1 ORDER BY a, b",
        )?;
        let edges = stmt
            .query_map(params![topology], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(edges)
    }

    /// The set of channels this topology's declared edges **authorize** on the wire (#107-enforce,
    /// maintainer 2026-07-24 "most robust"): fold the edges through
    /// [`channel_id_for_link`](ct_common::channel::channel_id_for_link) and return the `ChannelId`s
    /// the drawn graph sanctions. Under the **unified identity model** a topology node id *is* the
    /// agent's 32-byte holder key (hex) — the same identity `channel_members` and `channel_id_for_link`
    /// use — so there is no node-id↔holder mapping to drift out of sync. The admission gate consults
    /// this so a member is admissible to a channel **iff** the declared topology contains the link
    /// that names it (removing an edge stops authorizing its channel, no per-channel bookkeeping). An
    /// edge whose endpoint is not a valid 64-hex holder key is skipped — it cannot name a real
    /// channel. `operator_pubkey` is the channel operator's key (from the channels table);
    /// `channel_id_for_link` is operator-bound, so channels stay isolated across operators.
    pub fn authorized_channels(
        &self,
        topology: &str,
        operator_pubkey: &[u8; 32],
    ) -> rusqlite::Result<std::collections::HashSet<ChannelId>> {
        let links: Vec<([u8; 32], [u8; 32])> = self
            .edges(topology)?
            .iter()
            .filter_map(|(a, b)| Some((topo_node_hex32(a)?, topo_node_hex32(b)?)))
            .collect();
        Ok(ct_common::channel::authorized_channels(operator_pubkey, &links))
    }

    /// Reverse-lookup for the admission gate (#107-enforce ii-b): does **any** topology authorize
    /// `holder` on `channel`? Returns the authorizing topology's bound operator key iff some
    /// topology with a **bound (authenticated, ii-a) operator** has a declared edge `(holder, other)`
    /// whose [`channel_id_for_link`](ct_common::channel::channel_id_for_link) is exactly `channel` —
    /// i.e. the drawn overlay contains the link that names this channel and `holder` is one of its
    /// endpoints. This is the query that lets a declared edge **govern the wire**: the gate consults
    /// it *additively* alongside channel-members. Only operator-bound topologies participate (an
    /// unbound/legacy topology authorizes nothing), and the operator binding is proof-of-possession
    /// gated, so a topology cannot claim an operator key it doesn't hold.
    pub fn topology_authorizes(
        &self,
        channel: &ChannelId,
        holder: &[u8; 32],
    ) -> rusqlite::Result<Option<[u8; 32]>> {
        // #464: `holder_hex` is already lowercase (`format!("{b:02x}")` always emits
        // lowercase), and `add_edge`/`remove_edge` (#405) already lowercase every
        // stored endpoint on write -- so this no longer needs `lower()` on read to
        // match case-insensitively, which is what let this become a full scan of
        // every edge across every topology in the first place (an `OR` spanning two
        // different columns, one of them wrapped in a function, is unindexable no
        // matter what index exists). Rewritten as a `UNION ALL` of two
        // index-seekable branches instead -- see idx_topology_edges_a/_b above. `a`
        // and `b` can never be equal for a stored edge (add_edge refuses that), so
        // a real edge matches at most one branch: no risk of double-counting a row.
        let holder_hex: String = holder.iter().map(|b| format!("{b:02x}")).collect();
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT t.operator_pubkey, e.a, e.b \
             FROM topology_edges e JOIN topologies t ON t.id = e.topology \
             WHERE t.operator_pubkey IS NOT NULL AND e.a = ?1 \
             UNION ALL \
             SELECT t.operator_pubkey, e.a, e.b \
             FROM topology_edges e JOIN topologies t ON t.id = e.topology \
             WHERE t.operator_pubkey IS NOT NULL AND e.b = ?1",
        )?;
        let rows = stmt.query_map(params![holder_hex], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        for row in rows {
            let (op_raw, a, b) = row?;
            let op = match <[u8; 32]>::try_from(op_raw.as_slice()) {
                Ok(op) => op,
                Err(_) => continue,
            };
            // The peer endpoint is whichever side of the edge isn't this holder.
            let other_hex = if a.eq_ignore_ascii_case(&holder_hex) { &b } else { &a };
            let other = match topo_node_hex32(other_hex) {
                Some(o) => o,
                None => continue,
            };
            if ct_common::channel::channel_id_for_link(&op, holder, &other) == *channel {
                return Ok(Some(op));
            }
        }
        Ok(None)
    }

    /// Load the current assignment for `agent`, reconstructed from its row.
    fn load(conn: &Connection, agent: &str) -> rusqlite::Result<Option<crate::topology::AgentAssignment>> {
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT owner, topology FROM topology_agents WHERE agent = ?1",
                params![agent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(owner, topology)| {
            let mut a = crate::topology::AgentAssignment::new(owner.clone());
            if let Some(t) = topology {
                // Reconstruction: the owner (re)assigns itself, which always succeeds.
                let _ = a.assign(&owner, t);
            }
            a
        }))
    }

    fn persist(conn: &Connection, agent: &str, a: &crate::topology::AgentAssignment) -> rusqlite::Result<()> {
        // #107-complex: ON CONFLICT DO UPDATE (not a blind INSERT OR REPLACE) so a
        // previously-set `kind` (super-peer, set via `set_agent_kind`) survives every later
        // assign/revoke cycle -- REPLACE would silently reset it to the column default on
        // the agent's next reassignment.
        conn.execute(
            "INSERT INTO topology_agents (agent, owner, topology, kind) VALUES (?1, ?2, ?3, 'peer')
             ON CONFLICT(agent) DO UPDATE SET owner = excluded.owner, topology = excluded.topology",
            params![agent, a.owner(), a.topology()],
        )?;
        Ok(())
    }

    /// Set `agent`'s node **kind** in the topology graph (#107-complex): `"peer"` (default)
    /// or `"super-peer"`. Scoped to the agent's own registered owner (`by`) -- the same
    /// authority that controls its assignment -- so a topology collaborator can mark their
    /// OWN agent as a super-peer, never someone else's. `false` (no-op) if `agent` has never
    /// been touched (no row to update) or `by` isn't its owner. Rejects an unrecognized kind
    /// token outright (`Err`), same "never store garbage" posture as `RoutingApproach::parse`.
    pub fn set_agent_kind(&self, by: &str, agent: &str, kind: &str) -> Result<bool, String> {
        if kind != "peer" && kind != "super-peer" {
            return Err(format!("unrecognized agent kind {kind:?} (expected \"peer\" or \"super-peer\")"));
        }
        let n = self
            .writer
            .lock_safe()
            .execute(
                "UPDATE topology_agents SET kind = ?3 WHERE agent = ?1 AND owner = ?2",
                params![agent, by, kind],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Set (or, with `label: None`/empty-after-trim, clear) `agent`'s human-readable
    /// **alias** in the topology graph (#698 finding 6). Scoped to the agent's own
    /// registered owner (`by`) -- the exact same authority [`set_agent_kind`] already
    /// enforces, never the topology owner's authority: a collaborator may alias their
    /// OWN agent, not someone else's. `false` (no-op) if `agent` has never been touched
    /// (no row to update) or `by` isn't its owner. Capped at 40 chars so a node card
    /// (fixed-width in the SVG layout) never has to truncate an alias mid-render the
    /// way the old bare-key label did.
    pub fn set_agent_label(&self, by: &str, agent: &str, label: Option<&str>) -> Result<bool, String> {
        let trimmed = label.map(str::trim).filter(|s| !s.is_empty());
        if let Some(l) = trimmed {
            if l.chars().count() > 40 {
                return Err("label must be 40 characters or fewer".to_string());
            }
        }
        let n = self
            .writer
            .lock_safe()
            .execute(
                "UPDATE topology_agents SET label = ?3 WHERE agent = ?1 AND owner = ?2",
                params![agent, by, trimmed],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// The current assignment for `agent`, if it has ever been touched.
    pub fn assignment(&self, agent: &str) -> rusqlite::Result<Option<crate::topology::AgentAssignment>> {
        Self::load(&self.read(), agent)
    }

    /// Share `agent` into `topology` on behalf of `by`. First touch registers the agent
    /// as owned by `by`; thereafter only the owner may assign, and only when unassigned
    /// (exclusivity — [`crate::topology::AssignError::AlreadyAssigned`] otherwise). The
    /// transition is enforced by the pure state machine and persisted.
    pub fn assign(&self, by: &str, agent: &str, topology: &str) -> Result<(), TopologyError> {
        let conn = self.writer.lock_safe();
        let mut a = Self::load(&conn, agent)?.unwrap_or_else(|| crate::topology::AgentAssignment::new(by));
        a.assign(by, topology)?;
        Self::persist(&conn, agent, &a)?;
        Ok(())
    }

    /// End `agent`'s current sharing (the owner reclaims, or the current topology
    /// releases), returning it to its owner's control. Persisted so exclusivity survives
    /// a restart. [`crate::topology::AssignError::NotAssigned`] if it is not in a topology.
    pub fn revoke(&self, by: &str, agent: &str) -> Result<(), TopologyError> {
        let _narrowed = crate::membership_changes::Bump;
        let conn = self.writer.lock_safe();
        let mut a = Self::load(&conn, agent)?.ok_or(crate::topology::AssignError::NotAssigned)?;
        a.revoke(by)?;
        Self::persist(&conn, agent, &a)?;
        Ok(())
    }

    /// The agents currently assigned to `topology` (sorted).
    pub fn agents_in(&self, topology: &str) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT agent FROM topology_agents WHERE topology = ?1 ORDER BY agent")?;
        let agents = stmt
            .query_map(params![topology], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(agents)
    }

    /// Like [`agents_in`](Self::agents_in), but pairs each agent with its node **kind**
    /// (`"peer"`/`"super-peer"`, #107-complex) and its optional owner-set **label**
    /// (`#698` finding 6) — what the editor's richer node rendering needs; `agents_in`
    /// stays as-is for the (kind/label-indifferent) optimizer/authorization call sites.
    pub fn agents_with_kind(&self, topology: &str) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
        let conn = self.read();
        let mut stmt = conn
            .prepare("SELECT agent, kind, label FROM topology_agents WHERE topology = ?1 ORDER BY agent")?;
        let agents = stmt
            .query_map(params![topology], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(agents)
    }

    /// Like [`edges`](Self::edges), but includes each edge's explicitly-attached **channel
    /// id**, if any (#107-complex link info). `None` means the edge relies purely on the
    /// implicit, derived `channel_id_for_link` (the common case).
    pub fn edges_with_channel(&self, topology: &str) -> rusqlite::Result<Vec<(String, String, Option<[u8; 32]>)>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT a, b, channel_id FROM topology_edges WHERE topology = ?1 ORDER BY a, b",
        )?;
        let edges = stmt
            .query_map(params![topology], |r| {
                let a: String = r.get(0)?;
                let b: String = r.get(1)?;
                let raw: Option<Vec<u8>> = r.get(2)?;
                Ok((a, b, raw))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(edges
            .into_iter()
            .map(|(a, b, raw)| {
                let channel_id = raw.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok());
                (a, b, channel_id)
            })
            .collect())
    }

    /// Whether `subject` may perform a **collaborative edit** (assign an agent, wire/unwire
    /// an edge, attach a channel to an edge) on `topology` (#107-complex): the topology's
    /// owner, OR a subject whose verified session e-mail is on the topology's share list.
    /// Owner-only governance actions (delete, operator-bind, managing the share list itself)
    /// deliberately do NOT use this — they stay `owns_topology`-only.
    fn can_collaborate(conn: &Connection, subject: &str, subject_email: Option<&str>, topology: &str) -> rusqlite::Result<bool> {
        if Self::owns_topology(conn, subject, topology)? {
            return Ok(true);
        }
        let Some(email) = subject_email else { return Ok(false) };
        Ok(conn
            .query_row(
                "SELECT 1 FROM topology_shares WHERE topology = ?1 AND email = ?2",
                params![topology, email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Wire an edge on behalf of a topology **owner or collaborator** (#107-complex) — like
    /// [`add_edge`](Self::add_edge), but the access check is `can_collaborate` (owner OR
    /// shared-by-email) instead of owner-only, and the two endpoints' assignment-into-THIS-
    /// topology is not otherwise re-verified here (matches `add_edge`'s existing contract:
    /// it wires whatever ids are given, real enforcement of "does this edge authorize a real
    /// channel" lives entirely in `authorized_channels`/`topology_authorizes`).
    pub fn add_edge_collab(
        &self,
        subject: &str,
        subject_email: Option<&str>,
        topology: &str,
        a: &str,
        b: &str,
    ) -> rusqlite::Result<bool> {
        // #405: see add_edge's comment — same case-normalization requirement.
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        if a == b {
            return Ok(false);
        }
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        let conn = self.writer.lock_safe();
        if !Self::can_collaborate(&conn, subject, subject_email, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "INSERT OR IGNORE INTO topology_edges (topology, a, b) VALUES (?1, ?2, ?3)",
            params![topology, a, b],
        )?;
        Ok(n > 0)
    }

    /// Remove an edge on behalf of a topology **owner or collaborator** (#107-complex) — the
    /// `add_edge_collab` counterpart to [`remove_edge`](Self::remove_edge).
    pub fn remove_edge_collab(
        &self,
        subject: &str,
        subject_email: Option<&str>,
        topology: &str,
        a: &str,
        b: &str,
    ) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        // #405: see add_edge's comment — same case-normalization requirement.
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        let conn = self.writer.lock_safe();
        if !Self::can_collaborate(&conn, subject, subject_email, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "DELETE FROM topology_edges WHERE topology = ?1 AND a = ?2 AND b = ?3",
            params![topology, a, b],
        )?;
        Ok(n > 0)
    }

    /// Attach (`Some`) or clear (`None`) an edge's explicit **channel id** (#107-complex link
    /// info) — **owner-only**: a shared collaborator may wire edges (`add_edge_collab`) but
    /// not re-point which channel an edge is associated with. Does not validate that
    /// `channel_id` is a real, existing channel or that the caller owns/is a member of it —
    /// that validation belongs to the HTTP layer (service.rs), which has `SqliteChannelStore`
    /// in scope; this method's job is purely "is the caller the topology's owner." Purely
    /// informational either way (see the `channel_id` column's own doc comment) — never a
    /// new authorization path.
    pub fn set_edge_channel(
        &self,
        subject: &str,
        topology: &str,
        a: &str,
        b: &str,
        channel_id: Option<[u8; 32]>,
    ) -> rusqlite::Result<bool> {
        // #405: see add_edge's comment — same case-normalization requirement.
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        let conn = self.writer.lock_safe();
        if !Self::owns_topology(&conn, subject, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "UPDATE topology_edges SET channel_id = ?4 WHERE topology = ?1 AND a = ?2 AND b = ?3",
            params![topology, a, b, channel_id.map(|c| c.to_vec())],
        )?;
        Ok(n > 0)
    }

    /// Take `agent` out of `owner`'s topology `topology` (owner-only): the agent returns to
    /// "unassigned" under its own registered owner (its row and `kind`/`label` survive, like
    /// [`revoke`](Self::revoke)), and every edge in this topology that touches it is dropped
    /// in the same transaction, so no drawn link keeps pointing at a node that is gone.
    /// `false` (no-op) if the caller does not own the topology or `agent` is not assigned
    /// into it.
    pub fn remove_agent_from_topology(&self, owner: &str, topology: &str, agent: &str) -> rusqlite::Result<bool> {
        let _narrowed = crate::membership_changes::Bump;
        let mut guard = self.writer.lock_safe();
        let tx = write_tx(&mut guard)?;
        if !Self::owns_topology(&tx, owner, topology)? {
            return Ok(false);
        }
        let n = tx.execute(
            "UPDATE topology_agents SET topology = NULL WHERE agent = ?1 AND topology = ?2",
            params![agent, topology],
        )?;
        if n > 0 {
            // Edge endpoints are stored lower-cased (#405).
            let lower = agent.to_ascii_lowercase();
            tx.execute(
                "DELETE FROM topology_edges WHERE topology = ?1 AND (a = ?2 OR b = ?2)",
                params![topology, lower],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Whether `topology` is shared with `email` (#107-complex) — the raw existence check a
    /// non-owner subject's OWN view-access check needs; unlike `shares_for` this is NOT
    /// owner-scoped (the caller here is the invitee checking their own access, not the
    /// owner browsing their share list).
    pub fn is_shared_with(&self, topology: &str, email: &str) -> rusqlite::Result<bool> {
        let conn = self.read();
        Ok(conn
            .query_row(
                "SELECT 1 FROM topology_shares WHERE topology = ?1 AND email = ?2",
                params![topology, email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Share `topology` with `email` (#107-complex) — owner-scoped, idempotent, case-
    /// insensitive e-mail (matches `channel_allowlist`'s convention). `false` (no-op) if the
    /// caller doesn't own `topology`.
    pub fn share_add(&self, owner: &str, topology: &str, email: &str, now: i64) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        if !Self::owns_topology(&conn, owner, topology)? {
            return Ok(false);
        }
        conn.execute(
            "INSERT OR IGNORE INTO topology_shares (topology, email, added_by, added_at) VALUES (?1, ?2, ?3, ?4)",
            params![topology, email.to_ascii_lowercase(), owner, now],
        )?;
        Ok(true)
    }

    /// De-list `email` from `topology`'s share list (#107-complex) — owner-scoped. Returns
    /// whether a row was actually removed.
    pub fn share_remove(&self, owner: &str, topology: &str, email: &str) -> rusqlite::Result<bool> {
        let conn = self.writer.lock_safe();
        if !Self::owns_topology(&conn, owner, topology)? {
            return Ok(false);
        }
        let n = conn.execute(
            "DELETE FROM topology_shares WHERE topology = ?1 AND email = ?2",
            params![topology, email.to_ascii_lowercase()],
        )?;
        Ok(n > 0)
    }

    /// The e-mails `topology` is currently shared with (#107-complex) — owner-scoped
    /// (empty for a non-owner, never another owner's share list).
    pub fn shares_for(&self, owner: &str, topology: &str) -> rusqlite::Result<Vec<String>> {
        let conn = self.read();
        if !Self::owns_topology(&conn, owner, topology)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT email FROM topology_shares WHERE topology = ?1 ORDER BY email",
        )?;
        let emails = stmt
            .query_map(params![topology], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(emails)
    }

    /// Every topology shared with `email` (#107-complex) — deliberately NOT owner-scoped
    /// (keyed on the INVITEE's own verified e-mail), the "topologies shared with me" portal
    /// view's data source, mirroring `SqliteChannelStore::channels_for_email`.
    pub fn topologies_shared_with_email(&self, email: &str) -> rusqlite::Result<Vec<crate::topology::Topology>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT t.id, t.owner, t.net_uuid FROM topologies t
             JOIN topology_shares s ON s.topology = t.id
             WHERE s.email = ?1 ORDER BY t.id",
        )?;
        let rows = stmt
            .query_map(params![email.to_ascii_lowercase()], |r| {
                Ok(Self::row_to_topology(r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

/// Bare CRUD on the `admins` table (ADR-0025 Decision 1/2): who may reach the
/// admin console at all, kept entirely separate from the pseudonymous
/// `AccountId`/ledger schema above -- a real Google email, not an opaque
/// account. This store has NO policy (who may add/remove whom, the
/// super-admin's un-removability) -- that lives in `admin_identity::AdminIdentity`,
/// which wraps this store. `email` is stored lowercased, matching every other
/// email column in this file (e.g. `tunnel_login_allowlist`).
pub struct SqliteAdminStore {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteAdminStore);

impl SqliteAdminStore {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS admins (
                 email    TEXT PRIMARY KEY,
                 added_by TEXT,
                 added_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Whether `email` (any casing) has a row in `admins`.
    pub fn is_admin(&self, email: &str) -> rusqlite::Result<bool> {
        Ok(self
            .conn
            .lock_safe()
            .query_row(
                "SELECT 1 FROM admins WHERE email = ?1",
                params![email.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Insert `email` as an admin if not already present (idempotent). `added_by`
    /// is the acting admin's email -- `None` only for the startup seed of the
    /// super-admin itself, which has no human actor.
    pub fn add_admin_row(&self, email: &str, added_by: Option<&str>, added_at: i64) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "INSERT OR IGNORE INTO admins (email, added_by, added_at) VALUES (?1, ?2, ?3)",
            params![
                email.to_ascii_lowercase(),
                added_by.map(|s| s.to_ascii_lowercase()),
                added_at
            ],
        )?;
        Ok(())
    }

    /// Remove `email`'s admin row, if present. Returns whether a row was actually
    /// removed. No policy enforced here -- see the struct doc.
    pub fn remove_admin_row(&self, email: &str) -> rusqlite::Result<bool> {
        let n = self.conn.lock_safe().execute(
            "DELETE FROM admins WHERE email = ?1",
            params![email.to_ascii_lowercase()],
        )?;
        Ok(n > 0)
    }

    /// Every admin row, most-recently-added first -- for the admin-management UI
    /// (later phase).
    pub fn list_admins(&self) -> rusqlite::Result<Vec<AdminRow>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare("SELECT email, added_by, added_at FROM admins ORDER BY added_at DESC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AdminRow {
                    email: r.get(0)?,
                    added_by: r.get(1)?,
                    added_at: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

/// One row of the `admins` table (ADR-0025) -- for the admin-management UI's listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRow {
    pub email: String,
    pub added_by: Option<String>,
    pub added_at: i64,
}

/// Bare CRUD on `managed_domains` + `managed_domain_hostnames` (ADR-0025
/// Decision 4: multi-domain onboarding). No policy here (mirrors
/// [`SqliteAdminStore`]'s own split) -- `domain_admin`'s handlers own the real
/// DNS/cert side effects and decide what `status` means; this store just
/// persists whatever they decide.
///
/// `managed_domains` is the onboarded-zone registry (`POST /admin-ui/domains`);
/// `managed_domain_hostnames` records every subdomain cert issued under one of
/// those zones (`POST /admin-ui/domains/:zone/hostnames`) so the cert-expiry
/// dashboard (`GET /admin-ui/certs`) knows which per-domain cert files exist
/// without scanning the filesystem.
pub struct SqliteManagedDomains {
    conn: Mutex<Connection>,
}

sqlite_store_ctors!(SqliteManagedDomains);

impl SqliteManagedDomains {
    fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS managed_domains (
                 zone     TEXT PRIMARY KEY,
                 added_by TEXT,
                 added_at INTEGER NOT NULL,
                 status   TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS managed_domain_hostnames (
                 hostname  TEXT PRIMARY KEY,
                 zone      TEXT NOT NULL,
                 cert_dir  TEXT NOT NULL,
                 issued_by TEXT,
                 issued_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_managed_domain_hostnames_zone
                 ON managed_domain_hostnames (zone);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Register `zone` as managed. Returns `false` (no-op) if `zone` is already
    /// present -- the caller (`domain_admin::register_domain`) treats that as
    /// "already onboarded", not an error, since the real work (DNS records) is
    /// idempotent too.
    pub fn add_zone(&self, zone: &str, added_by: &str, added_at: i64, status: &str) -> rusqlite::Result<bool> {
        let n = self.conn.lock_safe().execute(
            "INSERT OR IGNORE INTO managed_domains (zone, added_by, added_at, status) VALUES (?1, ?2, ?3, ?4)",
            params![zone, added_by, added_at, status],
        )?;
        Ok(n > 0)
    }

    pub fn zone(&self, zone: &str) -> rusqlite::Result<Option<ManagedDomainRow>> {
        self.conn
            .lock_safe()
            .query_row(
                "SELECT zone, added_by, added_at, status FROM managed_domains WHERE zone = ?1",
                params![zone],
                |r| {
                    Ok(ManagedDomainRow {
                        zone: r.get(0)?,
                        added_by: r.get(1)?,
                        added_at: r.get(2)?,
                        status: r.get(3)?,
                    })
                },
            )
            .optional()
    }

    /// Every managed domain, most-recently-added first.
    pub fn list_zones(&self) -> rusqlite::Result<Vec<ManagedDomainRow>> {
        let conn = self.conn.lock_safe();
        let mut stmt =
            conn.prepare("SELECT zone, added_by, added_at, status FROM managed_domains ORDER BY added_at DESC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ManagedDomainRow {
                    zone: r.get(0)?,
                    added_by: r.get(1)?,
                    added_at: r.get(2)?,
                    status: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Record a subdomain cert issued under a managed zone (idempotent upsert --
    /// a re-issued cert just refreshes `issued_at`/`issued_by`/`cert_dir`).
    pub fn record_hostname_cert(
        &self,
        hostname: &str,
        zone: &str,
        cert_dir: &str,
        issued_by: &str,
        issued_at: i64,
    ) -> rusqlite::Result<()> {
        self.conn.lock_safe().execute(
            "INSERT INTO managed_domain_hostnames (hostname, zone, cert_dir, issued_by, issued_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(hostname) DO UPDATE SET
                 cert_dir = excluded.cert_dir, issued_by = excluded.issued_by, issued_at = excluded.issued_at",
            params![hostname, zone, cert_dir, issued_by, issued_at],
        )?;
        Ok(())
    }

    /// Every subdomain cert issued under any managed zone -- the cert-expiry
    /// dashboard's source of which per-domain cert files to check.
    pub fn list_hostname_certs(&self) -> rusqlite::Result<Vec<ManagedDomainHostnameRow>> {
        let conn = self.conn.lock_safe();
        let mut stmt = conn.prepare(
            "SELECT hostname, zone, cert_dir, issued_by, issued_at FROM managed_domain_hostnames ORDER BY hostname",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ManagedDomainHostnameRow {
                    hostname: r.get(0)?,
                    zone: r.get(1)?,
                    cert_dir: r.get(2)?,
                    issued_by: r.get(3)?,
                    issued_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

/// One row of `managed_domains` (ADR-0025 Decision 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedDomainRow {
    pub zone: String,
    pub added_by: Option<String>,
    pub added_at: i64,
    pub status: String,
}

/// One row of `managed_domain_hostnames` (ADR-0025 Decision 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedDomainHostnameRow {
    pub hostname: String,
    pub zone: String,
    pub cert_dir: String,
    pub issued_by: Option<String>,
    pub issued_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The build without the feature `ct-wrap` creates none of the profile's tables: its
    /// schema is the one of a control plane before ct-wrap. Runs in that build only.
    #[cfg(not(feature = "ct-wrap"))]
    #[test]
    fn without_the_feature_the_channel_store_has_no_wrap_table() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let conn = s.read();
        let n: i64 = conn.query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'wrap%'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "a build without ct-wrap created a table of the profile");
        let tables: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'channels'", [], |r| r.get(0)).unwrap();
        assert_eq!(tables, 1, "the classic schema is there");
    }

    /// The counterpart in the build with the feature: the tables of the profile carry the
    /// prefix the test above looks for, so it cannot pass for a wrong pattern. The six
    /// tables of the channel store are named; a later table of the profile has to carry the
    /// prefix too, which docs/ct-wrap/operations.md promises for the rollout.
    #[cfg(feature = "ct-wrap")]
    #[test]
    fn with_the_feature_the_profile_tables_carry_the_prefix_the_feature_off_test_looks_for() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let conn = s.read();
        for table in ["wrap_channels", "wrap_invitations", "wrap_redemptions", "wrap_grants", "wrap_status_reports", "wrap_revocations"] {
            let n: i64 =
                conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "{table}");
        }
        let n: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'wrap%'", [], |r| r.get(0)).unwrap();
        assert!(n >= 6, "the pattern of the feature-off test finds the tables of the profile ({n})");
    }

    #[test]
    fn grant_revocation_is_per_digest_idempotent_and_purged_after_expiry() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let other = ChannelId([0x12; 32]);
        assert!(s.register_channel(&ch, &[0x22; 32], "alice").unwrap());
        let (d1, d2) = ([1u8; 32], [2u8; 32]);
        assert!(!s.is_grant_revoked(&ch, &d1).unwrap());
        assert_eq!(s.revoke_grant(&ch, &d1, 2_000, 1_000).unwrap(), Some(true));
        assert_eq!(s.revoke_grant(&ch, &d1, 2_000, 1_500).unwrap(), Some(false), "idempotent");
        assert!(s.is_grant_revoked(&ch, &d1).unwrap());
        assert!(!s.is_grant_revoked(&ch, &d2).unwrap(), "another grant of the same holder is untouched");
        assert!(!s.is_grant_revoked(&other, &d1).unwrap(), "scoped to the channel");
        assert_eq!(s.revoke_grant(&other, &d1, 2_000, 1_000).unwrap(), None, "unknown channel");
        // a later write after expiry purges the stale row
        assert_eq!(s.revoke_grant(&ch, &d2, 9_000, 2_001).unwrap(), Some(true));
        assert!(!s.is_grant_revoked(&ch, &d1).unwrap(), "expired entry is purged");
        assert!(s.is_grant_revoked(&ch, &d2).unwrap());
    }

    #[test]
    fn a_grant_with_a_very_distant_expiry_stays_revoked_across_later_writes() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        assert!(s.register_channel(&ch, &[0x22; 32], "alice").unwrap());
        let (far, beyond, other) = ([3u8; 32], [5u8; 32], [4u8; 32]);
        // u64::MAX does not fit a SQLite integer; it must not wrap negative and look expired.
        assert_eq!(s.revoke_grant(&ch, &far, u64::MAX, 1_000).unwrap(), Some(true));
        assert_eq!(s.revoke_grant(&ch, &other, 9_000_000_000_000, 2_000_000_000_000).unwrap(), Some(true));
        assert!(s.is_grant_revoked(&ch, &far).unwrap(), "a later write must not purge it");
        let just_over = u64::try_from(i64::MAX).unwrap() + 5;
        assert_eq!(s.revoke_grant(&ch, &beyond, just_over, 2_000_000_000_001).unwrap(), Some(true));
        assert_eq!(s.revoke_grant(&ch, &[6u8; 32], 9_000_000_000_000, 2_000_000_000_002).unwrap(), Some(true));
        assert!(s.is_grant_revoked(&ch, &beyond).unwrap());
        assert!(s.is_grant_revoked(&ch, &far).unwrap());
    }

    #[test]
    fn a_grant_already_past_its_expiry_is_not_recorded() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        assert!(s.register_channel(&ch, &[0x22; 32], "alice").unwrap());
        assert_eq!(s.revoke_grant(&ch, &[8u8; 32], 500, 1_000).unwrap(), Some(true));
        assert_eq!(s.revoke_grant(&ch, &[8u8; 32], 1_000, 1_000).unwrap(), Some(true), "expires_at == now counts as expired");
        assert!(!s.is_grant_revoked(&ch, &[8u8; 32]).unwrap());
        assert_eq!(s.revoke_grant(&ChannelId([0x12; 32]), &[8u8; 32], 500, 1_000).unwrap(), None, "unknown channel still reported");
    }

    #[test]
    fn every_sqlite_store_constructs_via_the_shared_ctor_macro() {
        // #192 (frozen): sqlite_store_ctors! generates open/open_in_memory for the stores below
        // that still use it, each delegating to its own from_connection. The regression the macro
        // could introduce is "a store no longer opens / its schema isn't applied", so construct
        // every one — a failure here (a store dropped from the macro, a broken from_connection)
        // fails loudly, not silently at boot.
        //
        // #344/#398: SqliteTunnelStore, SqliteAgentDirectory, SqlitePipelineRegistry,
        // SqliteChannelStore and SqliteTopologyStore are the five exceptions — each has its own
        // hand-written open/open_in_memory (see each struct's own doc) instead of the macro,
        // because their `open` also builds a reader connection pool that the macro's shared shape
        // has no parameter for. Every one's `open_in_memory` still exists with the identical
        // signature, so each belongs in this same "every store constructs" regression net
        // regardless of which ctor wrote it.
        SqliteEnrollment::open_in_memory().unwrap();
        SqliteBootstrap::open_in_memory().unwrap();
        SqliteAgentDirectory::open_in_memory().unwrap();
        SqlitePipelineRegistry::open_in_memory().unwrap();
        SqliteRegistry::open_in_memory().unwrap();
        SqliteLedger::open_in_memory().unwrap();
        SqliteTunnelStore::open_in_memory().unwrap();
        SqliteChannelStore::open_in_memory().unwrap();
        SqliteNetworkStore::open_in_memory().unwrap();
        SqliteTopologyStore::open_in_memory().unwrap();
    }

    #[test]
    fn pipeline_registry_publishes_and_discovers_specs_owner_scoped() {
        // #174 B (frozen): a designer publishes a workflow PipelineSpec so agents can discover it —
        // owner-scoped (a stranger can't overwrite), round-trips through JSON, unknown id → None.
        use ct_common::channel::ServiceType;
        use ct_common::pipeline::{PipelineSpec, RequiredRole, SelectionPolicy};
        let reg = SqlitePipelineRegistry::open_in_memory().unwrap();
        let spec = PipelineSpec {
            id: "flappy".into(),
            roles: vec![
                RequiredRole { service: ServiceType::TextGeneration, units: 1, tag: "physics".into(), selection_policy: None },
                RequiredRole { service: ServiceType::TextGeneration, units: 1, tag: "art".into(), selection_policy: None },
            ],
            operator_pubkey_hex: None, selection_policy: SelectionPolicy::LowestFloor,
        };
        assert!(reg.publish("alice", &spec, 100).unwrap(), "owner publishes");
        assert_eq!(reg.get("flappy").unwrap(), Some(spec.clone()), "published spec round-trips");
        assert_eq!(reg.get("nope").unwrap(), None, "unknown id → None");
        assert_eq!(reg.list().unwrap(), vec![("flappy".to_string(), "alice".to_string())], "discoverable in the list");

        // Owner-scoped: a different owner cannot overwrite the published spec.
        let hijack = PipelineSpec { id: "flappy".into(), roles: vec![], operator_pubkey_hex: None, selection_policy: SelectionPolicy::LowestFloor };
        assert!(!reg.publish("mallory", &hijack, 200).unwrap(), "non-owner cannot overwrite");
        assert_eq!(reg.get("flappy").unwrap().unwrap().roles.len(), 2, "spec unchanged after hijack attempt");

        // The owner re-publishing updates it.
        let updated = PipelineSpec {
            id: "flappy".into(),
            roles: vec![RequiredRole { service: ServiceType::SafetyCheck, units: 1, tag: "guard".into(), selection_policy: None }],
            operator_pubkey_hex: None, selection_policy: SelectionPolicy::LowestFloor,
        };
        assert!(reg.publish("alice", &updated, 300).unwrap(), "owner re-publish");
        assert_eq!(reg.get("flappy").unwrap().unwrap().roles.len(), 1, "owner re-publish updates the spec");

        // Account-deletion cascade: owner-scoped unpublish.
        assert!(!reg.unpublish("mallory", "flappy").unwrap(), "non-owner unpublish -> no-op");
        assert!(reg.unpublish("alice", "flappy").unwrap());
        assert_eq!(reg.get("flappy").unwrap(), None);
    }

    #[test]
    fn pipeline_registry_pooled_lists_run_concurrently_while_unpooled_serializes_398() {
        // #398: same proof shape as #344's cda587a test -- `list` (the `GET
        // /registry/pipelines` discovery surface) now takes a connection from `readers`
        // instead of `writer`, so N concurrent slow lists should overlap instead of
        // queuing. File-backed `open()` store (pooled) vs. in-memory (`readers: None`,
        // falls back to `writer`) proves the speedup is attributable to the pool.
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const N: usize = 8;
        const SLEEP: Duration = Duration::from_millis(100);

        fn run_n_concurrent_slow_reads(reg: &Arc<SqlitePipelineRegistry>, n: usize) -> Duration {
            let started = Instant::now();
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let reg = Arc::clone(reg);
                    std::thread::spawn(move || {
                        let _conn = reg.read();
                        std::thread::sleep(SLEEP);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            started.elapsed()
        }

        let path = temp_db_path();
        let pooled = Arc::new(SqlitePipelineRegistry::open(&path).unwrap());
        let pooled_elapsed = run_n_concurrent_slow_reads(&pooled, N);

        let unpooled = Arc::new(SqlitePipelineRegistry::open_in_memory().unwrap());
        let unpooled_elapsed = run_n_concurrent_slow_reads(&unpooled, N);

        assert!(
            pooled_elapsed < SLEEP * 3,
            "pooled reads should run concurrently (~1x SLEEP), not serialize: {pooled_elapsed:?} for \
             {N} reads of {SLEEP:?} each"
        );
        assert!(
            unpooled_elapsed >= SLEEP * (N as u32) / 2,
            "unpooled (in-memory) reads should still serialize through the writer mutex \
             (~{N}x SLEEP): got only {unpooled_elapsed:?} for {N} reads of {SLEEP:?} each"
        );

        drop(pooled);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn pipeline_registry_concurrent_publishes_and_lists_all_succeed_398() {
        // #398: real concurrent `list`/`get` reads (the pool) mixed with a real concurrent
        // `publish` write workload -- distinct ids per writer, so no ownership clash --
        // asserting neither errors and the durable end state has exactly the specs every
        // writer thread published.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const WRITERS: usize = 4;
        const PUBLISHES_PER_WRITER: usize = 25;
        const READERS: usize = 4;

        let path = temp_db_path();
        let reg = Arc::new(SqlitePipelineRegistry::open(&path).unwrap());
        let stop = Arc::new(AtomicBool::new(false));

        let reader_handles: Vec<_> = (0..READERS)
            .map(|_| {
                let reg = Arc::clone(&reg);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut reads = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        reg.list().expect("a concurrent list must not error while publishes are landing");
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        let writer_handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let reg = Arc::clone(&reg);
                std::thread::spawn(move || {
                    for i in 0..PUBLISHES_PER_WRITER {
                        let spec = ct_common::pipeline::PipelineSpec {
                            id: format!("writer-{w}-pipeline-{i}"),
                            roles: vec![],
                            operator_pubkey_hex: None,
                            selection_policy: ct_common::pipeline::SelectionPolicy::LowestFloor,
                        };
                        assert!(
                            reg.publish(&format!("writer-{w}"), &spec, 100)
                                .expect("a concurrent publish must succeed within the 5s busy_timeout"),
                            "distinct ids per writer never clash on ownership"
                        );
                    }
                })
            })
            .collect();

        for h in writer_handles {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total_reads: u32 = reader_handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(total_reads > 0, "readers actually ran concurrently with the writers, not sequentially after");

        assert_eq!(
            reg.list().unwrap().len(),
            WRITERS * PUBLISHES_PER_WRITER,
            "every concurrent publish() across every writer thread landed exactly once"
        );

        drop(reg);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn topology_authorized_channels_fold_edges_through_link_derivation() {
        // #107-enforce (frozen): a topology's authorized channel set = its declared edges folded
        // through channel_id_for_link. Under the unified identity model (maintainer 2026-07-24
        // "most robust") a node id IS the agent's 32-byte holder key (hex), so an edge names
        // exactly its derived channel; an undeclared pair is absent (membership ≠ authorization);
        // a non-holder-key label is skipped; and it is operator-bound + empty for unknown topos.
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        let owner = "alice";
        store.create_topology(owner, "t1", "uuid1").unwrap();

        let op = [0x11u8; 32];
        let a = [0xaau8; 32];
        let b = [0xbbu8; 32];
        let c = [0xccu8; 32];
        let hx = |k: &[u8; 32]| k.iter().map(|x| format!("{x:02x}")).collect::<String>();

        // Declared graph: a—b and b—c (holder-hex node ids). Plus a bogus non-hex edge that the
        // derivation must skip (it cannot name a real channel).
        store.add_edge(owner, "t1", &hx(&a), &hx(&b)).unwrap();
        store.add_edge(owner, "t1", &hx(&b), &hx(&c)).unwrap();
        store.add_edge(owner, "t1", "not-a-holder-key", &hx(&a)).unwrap();

        let authorized = store.authorized_channels("t1", &op).unwrap();
        let ab = ct_common::channel::channel_id_for_link(&op, &a, &b);
        let bc = ct_common::channel::channel_id_for_link(&op, &b, &c);
        assert_eq!(authorized.len(), 2, "exactly the two valid declared links (bogus edge skipped)");
        assert!(authorized.contains(&ab) && authorized.contains(&bc), "both declared links present");

        // An undeclared pair a—c is NOT authorized even though both are members of the graph.
        assert!(
            !authorized.contains(&ct_common::channel::channel_id_for_link(&op, &a, &c)),
            "undeclared a—c refused (membership is not authorization)"
        );

        // Operator-bound: another operator's identically-shaped topology authorizes other channels.
        let authorized2 = store.authorized_channels("t1", &[0x22u8; 32]).unwrap();
        assert!(!authorized2.contains(&ab), "operator-bound: op2 does not authorize op1's channel");

        // An unknown / empty topology authorizes nothing.
        assert!(store.authorized_channels("nope", &op).unwrap().is_empty(), "unknown topology → empty");
    }

    #[test]
    fn topology_operator_binding_is_owner_scoped_authenticated_and_drives_authorized_channels() {
        // #107-enforce ii-a (frozen): a topology carries its OWN operator pubkey, bound only with
        // BOTH (owner-scoping) AND (operator proof-of-possession) — closing the admission bypass
        // where a public operator key could be bound to an attacker's topology. operator() reads it
        // back; unbound/unknown → None; and the bound operator is the identity authorized_channels
        // derives under.
        use ed25519_dalek::{Signer, SigningKey};
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "uuid1").unwrap();

        let op_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let op = op_sk.verifying_key().to_bytes();
        // The operator's proof-of-possession for binding its key to topology "t1".
        let proof = op_sk
            .sign(&ct_common::channel::topology_operator_binding_bytes("t1", &op))
            .to_bytes();

        // Unbound initially; unknown topology → None.
        assert_eq!(store.operator("t1").unwrap(), None, "no operator bound yet");
        assert_eq!(store.operator("nope").unwrap(), None, "unknown topology → None");

        // A valid proof but WRONG owner is rejected (owner-scoping), binding stays absent.
        assert!(!store.set_operator("mallory", "t1", &op, &proof).unwrap(), "non-owner cannot bind");
        assert_eq!(store.operator("t1").unwrap(), None, "unauthorized owner left it unbound");

        // The owner WITHOUT a valid proof is rejected (proof-of-possession) — this is the bypass
        // guard: a forged proof (attacker key signing op's binding) cannot bind op's key.
        let attacker = SigningKey::from_bytes(&[0x99u8; 32]);
        let forged = attacker
            .sign(&ct_common::channel::topology_operator_binding_bytes("t1", &op))
            .to_bytes();
        assert!(!store.set_operator("alice", "t1", &op, &forged).unwrap(), "forged proof rejected (no bypass)");
        assert_eq!(store.operator("t1").unwrap(), None, "forged proof left it unbound");

        // Owner + valid proof binds; reads back.
        assert!(store.set_operator("alice", "t1", &op, &proof).unwrap(), "owner + valid proof binds");
        assert_eq!(store.operator("t1").unwrap(), Some(op), "operator reads back");

        // The bound operator is the identity the topology's authorized channels derive under.
        let a = [0xaau8; 32];
        let b = [0xbbu8; 32];
        let hx = |k: &[u8; 32]| k.iter().map(|x| format!("{x:02x}")).collect::<String>();
        store.add_edge("alice", "t1", &hx(&a), &hx(&b)).unwrap();
        let bound = store.operator("t1").unwrap().unwrap();
        assert!(
            store
                .authorized_channels("t1", &bound)
                .unwrap()
                .contains(&ct_common::channel::channel_id_for_link(&op, &a, &b)),
            "authorized channels derive under the bound operator key"
        );

        // A valid re-bind (to another proven operator key) overwrites (idempotent setter).
        let op2_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let op2 = op2_sk.verifying_key().to_bytes();
        let proof2 = op2_sk
            .sign(&ct_common::channel::topology_operator_binding_bytes("t1", &op2))
            .to_bytes();
        assert!(store.set_operator("alice", "t1", &op2, &proof2).unwrap(), "owner re-binds with proof");
        assert_eq!(store.operator("t1").unwrap(), Some(op2), "re-bind overwrites");
    }

    #[test]
    fn topology_authorizes_a_holder_only_on_a_declared_edges_channel() {
        // #107-enforce ii-b (frozen): the admission reverse-lookup. A holder is authorized on a
        // channel iff an OPERATOR-BOUND topology declares the edge that names it. An undeclared
        // channel, a stranger holder, or an UNBOUND topology all authorize nothing.
        use ed25519_dalek::{Signer, SigningKey};
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "uuid1").unwrap();

        let op_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let op = op_sk.verifying_key().to_bytes();
        let a = [0xaau8; 32];
        let b = [0xbbu8; 32];
        let c = [0xccu8; 32];
        let hx = |k: &[u8; 32]| k.iter().map(|x| format!("{x:02x}")).collect::<String>();
        store.add_edge("alice", "t1", &hx(&a), &hx(&b)).unwrap();

        let chan_ab = ct_common::channel::channel_id_for_link(&op, &a, &b);
        let chan_ac = ct_common::channel::channel_id_for_link(&op, &a, &c);

        // BEFORE the operator is bound, the topology authorizes nothing (unbound ⇒ no enforcement).
        assert_eq!(store.topology_authorizes(&chan_ab, &a).unwrap(), None, "unbound topology authorizes nothing");

        // Bind the operator (authenticated, ii-a).
        let proof = op_sk
            .sign(&ct_common::channel::topology_operator_binding_bytes("t1", &op))
            .to_bytes();
        assert!(store.set_operator("alice", "t1", &op, &proof).unwrap());

        // Now the declared edge a—b authorizes BOTH its endpoints on its channel, and returns the op.
        assert_eq!(store.topology_authorizes(&chan_ab, &a).unwrap(), Some(op), "declared endpoint a authorized");
        assert_eq!(store.topology_authorizes(&chan_ab, &b).unwrap(), Some(op), "declared endpoint b authorized");

        // A holder NOT on the channel's naming edge is refused, even on a real channel.
        assert_eq!(store.topology_authorizes(&chan_ab, &c).unwrap(), None, "c is not an endpoint of a—b");
        // An undeclared channel (a—c edge was never drawn) is refused for a real member.
        assert_eq!(store.topology_authorizes(&chan_ac, &a).unwrap(), None, "a—c channel is not declared");
    }

    #[test]
    fn topology_pooled_authorizes_run_concurrently_while_unpooled_serializes_398() {
        // #398: same proof shape as #344's cda587a test -- `topology_authorizes` (the
        // `/internal/channel/authorize` admission fallback's per-connection hot path) now
        // takes a connection from `readers` instead of `writer`, so N concurrent slow
        // lookups should overlap instead of queuing. File-backed `open()` store (pooled) vs.
        // in-memory (`readers: None`, falls back to `writer`) proves the speedup is
        // attributable to the pool.
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const N: usize = 8;
        const SLEEP: Duration = Duration::from_millis(100);

        fn run_n_concurrent_slow_reads(store: &Arc<SqliteTopologyStore>, n: usize) -> Duration {
            let started = Instant::now();
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let store = Arc::clone(store);
                    std::thread::spawn(move || {
                        let _conn = store.read();
                        std::thread::sleep(SLEEP);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            started.elapsed()
        }

        let path = temp_db_path();
        let pooled = Arc::new(SqliteTopologyStore::open(&path).unwrap());
        let pooled_elapsed = run_n_concurrent_slow_reads(&pooled, N);

        let unpooled = Arc::new(SqliteTopologyStore::open_in_memory().unwrap());
        let unpooled_elapsed = run_n_concurrent_slow_reads(&unpooled, N);

        assert!(
            pooled_elapsed < SLEEP * 3,
            "pooled reads should run concurrently (~1x SLEEP), not serialize: {pooled_elapsed:?} for \
             {N} reads of {SLEEP:?} each"
        );
        assert!(
            unpooled_elapsed >= SLEEP * (N as u32) / 2,
            "unpooled (in-memory) reads should still serialize through the writer mutex \
             (~{N}x SLEEP): got only {unpooled_elapsed:?} for {N} reads of {SLEEP:?} each"
        );

        drop(pooled);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn topology_concurrent_edge_writes_and_authorizes_reads_all_succeed_398() {
        // #398: real concurrent `topology_authorizes` reads (the pool) mixed with a real
        // concurrent `add_edge` write workload against distinct topologies (so no ownership
        // clash), asserting neither errors and every concurrently-added edge is durably
        // present at the end.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const WRITERS: usize = 4;
        const EDGES_PER_WRITER: usize = 20;
        const READERS: usize = 4;

        let path = temp_db_path();
        let store = Arc::new(SqliteTopologyStore::open(&path).unwrap());
        // One shared topology every writer wires distinct node pairs into, and every reader
        // polls with `topology_authorizes` -- a channel that's never actually declared, so
        // every read is a real miss lookup exercised against a live, growing edge table.
        store.create_topology("owner-0", "shared", "uuid-shared").unwrap();
        let never_declared = ChannelId([0x77u8; 32]);
        let probe_holder = [0x01u8; 32];
        let stop = Arc::new(AtomicBool::new(false));

        let reader_handles: Vec<_> = (0..READERS)
            .map(|_| {
                let store = Arc::clone(&store);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut reads = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        store
                            .topology_authorizes(&never_declared, &probe_holder)
                            .expect("a concurrent topology_authorizes must not error while edges are landing");
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        let writer_handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for i in 0..EDGES_PER_WRITER {
                        let a = format!("{:064x}", w * 1000 + i * 2);
                        let b = format!("{:064x}", w * 1000 + i * 2 + 1);
                        assert!(
                            store
                                .add_edge("owner-0", "shared", &a, &b)
                                .expect("a concurrent add_edge must succeed within the 5s busy_timeout"),
                            "distinct node pairs per writer never clash"
                        );
                    }
                })
            })
            .collect();

        for h in writer_handles {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total_reads: u32 = reader_handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(total_reads > 0, "readers actually ran concurrently with the writers, not sequentially after");

        assert_eq!(
            store.edges("shared").unwrap().len(),
            WRITERS * EDGES_PER_WRITER,
            "every concurrent add_edge() across every writer thread landed exactly once"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    fn tenant() -> TenantId {
        TenantId("tenant-1".into())
    }

    #[test]
    fn network_store_is_owner_scoped_and_round_trips() {
        // #102: a declarative Network persists per (owner, id) and is strictly
        // owner-scoped — another subject can't see it.
        use ct_common::policy::{Agent, AllowRule, Levels, Network, Policy, Selector};

        let store = SqliteNetworkStore::open_in_memory().unwrap();
        let net = Network {
            agents: vec![
                Agent::new("dev-1", "dev", "internal"),
                Agent::new("ops-1", "ops", "internal"),
            ],
            policy: Policy {
                levels: Levels::new(["public", "internal", "secret"]),
                rules: vec![AllowRule { from: Selector::group("dev"), to: Selector::group("ops") }],
                mac_flow_control: true,
            },
        };

        // Put + get round-trips the whole Network for its owner.
        store.put("alice", "corp", &net).unwrap();
        assert_eq!(store.get("alice", "corp").unwrap().as_ref(), Some(&net), "round-trips for the owner");

        // Owner isolation: another subject sees nothing under the same id.
        assert_eq!(store.get("mallory", "corp").unwrap(), None, "not visible to another owner");
        assert_eq!(store.get("alice", "other").unwrap(), None, "unknown id -> None");

        // List is owner-scoped; put replaces in place.
        store.put("alice", "team", &Network::default()).unwrap();
        assert_eq!(store.list("alice").unwrap(), vec!["corp".to_string(), "team".to_string()]);
        assert_eq!(store.list("mallory").unwrap(), Vec::<String>::new());

        // Delete removes only that owner's row.
        assert!(store.delete("alice", "corp").unwrap());
        assert!(!store.delete("alice", "corp").unwrap(), "already gone");
        assert_eq!(store.list("alice").unwrap(), vec!["team".to_string()]);
    }

    #[test]
    fn network_store_get_revalidates_on_read_and_hides_an_invalid_stored_network_478() {
        // #478: `Network::validate()` is opt-in -- `SqliteNetworkStore::put` itself does not
        // enforce it (only the authenticated REST `PUT` handler does, one call site). A row
        // written before the validator existed, by a migration, or by any future write path
        // that forgets to call `validate()`, must not be handed back to a caller unrevalidated
        // -- `get()` has to close that gap itself, on every read, not rely on every writer
        // getting it right.
        use ct_common::policy::{Agent, Network, Policy};

        let store = SqliteNetworkStore::open_in_memory().unwrap();
        let invalid = Network {
            agents: vec![
                Agent::new("worker", "dev", "internal"),
                Agent::new("worker", "dev", "internal"), // typo'd duplicate id
            ],
            policy: Policy::default(),
        };
        assert!(invalid.validate().is_err(), "sanity: this Network really is invalid");

        // put() has no validation of its own -- simulates a write path that forgot to call
        // Network::validate() (or a row that predates the validator).
        store.put("alice", "corp", &invalid).unwrap();

        assert_eq!(
            store.get("alice", "corp").unwrap(),
            None,
            "get() must revalidate on read and refuse to hand back an invalid stored network, \
             exactly as it already does for a blob that fails to deserialize at all"
        );

        // A subsequent valid write for the same (owner, id) is visible again -- the read-path
        // check only ever suppresses invalid rows, it doesn't wedge the slot.
        let valid = Network {
            agents: vec![Agent::new("worker", "dev", "internal")],
            policy: Policy::default(),
        };
        store.put("alice", "corp", &valid).unwrap();
        assert_eq!(store.get("alice", "corp").unwrap(), Some(valid), "a valid overwrite is visible again");
    }

    #[test]
    fn topology_store_enforces_exclusivity_across_a_restart() {
        use crate::topology::AssignError;

        let path = temp_db_path();
        {
            let store = SqliteTopologyStore::open(&path).unwrap();
            // Alice shares her agent into net-1 (first touch registers her as owner).
            store.assign("alice", "agent-1", "net-1").unwrap();
            assert_eq!(store.assignment("agent-1").unwrap().unwrap().topology(), Some("net-1"));

            // Exclusivity: it can't join a second topology while assigned.
            assert!(matches!(
                store.assign("alice", "agent-1", "net-2"),
                Err(TopologyError::Assign(AssignError::AlreadyAssigned { .. }))
            ));
            // Owner-scoped: another subject can neither reassign nor revoke it.
            assert!(matches!(
                store.assign("mallory", "agent-1", "net-2"),
                Err(TopologyError::Assign(AssignError::NotAuthorized))
            ));
            assert!(matches!(
                store.revoke("mallory", "agent-1"),
                Err(TopologyError::Assign(AssignError::NotAuthorized))
            ));
            // A second agent joins net-1 too.
            store.assign("alice", "agent-2", "net-1").unwrap();
            assert_eq!(store.agents_in("net-1").unwrap(), vec!["agent-1", "agent-2"]);
        }

        // Reopen on the same file: the exclusivity state persisted.
        {
            let store = SqliteTopologyStore::open(&path).unwrap();
            assert_eq!(store.assignment("agent-1").unwrap().unwrap().topology(), Some("net-1"));
            // Still exclusive after restart.
            assert!(matches!(
                store.assign("alice", "agent-1", "net-2"),
                Err(TopologyError::Assign(AssignError::AlreadyAssigned { .. }))
            ));

            // Revoke returns control to the owner; only then can it be reassigned.
            store.revoke("net-1", "agent-1").unwrap(); // the topology releases it
            assert!(!store.assignment("agent-1").unwrap().unwrap().is_assigned());
            store.assign("alice", "agent-1", "net-2").unwrap();
            assert_eq!(store.assignment("agent-1").unwrap().unwrap().topology(), Some("net-2"));

            // Revoking an unassigned agent errors.
            store.revoke("alice", "agent-2").unwrap();
            assert!(matches!(
                store.revoke("alice", "agent-2"),
                Err(TopologyError::Assign(AssignError::NotAssigned))
            ));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_agent_label_is_owner_scoped_trims_clears_and_caps_length_698() {
        // #698 finding 6: an owner-set alias, same authority shape as set_agent_kind.
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.assign("alice", "agent-1", "net-1").unwrap();

        // A stranger (not the agent's owner) cannot label it.
        assert!(!store.set_agent_label("mallory", "agent-1", Some("mine now")).unwrap());
        assert_eq!(store.agents_with_kind("net-1").unwrap()[0].2, None, "rejected label leaves it unset");

        // The owner can set a label; leading/trailing whitespace is trimmed.
        assert!(store.set_agent_label("alice", "agent-1", Some("  kali-desktop-2  ")).unwrap());
        assert_eq!(store.agents_with_kind("net-1").unwrap()[0].2.as_deref(), Some("kali-desktop-2"));

        // An all-whitespace (or empty) label clears it, same as `None`.
        assert!(store.set_agent_label("alice", "agent-1", Some("   ")).unwrap());
        assert_eq!(store.agents_with_kind("net-1").unwrap()[0].2, None, "whitespace-only label clears");
        assert!(store.set_agent_label("alice", "agent-1", Some("re-set")).unwrap());
        assert!(store.set_agent_label("alice", "agent-1", None).unwrap());
        assert_eq!(store.agents_with_kind("net-1").unwrap()[0].2, None, "None clears an existing label");

        // Over the length cap is rejected outright (no silent truncation).
        let too_long = "x".repeat(41);
        assert!(store.set_agent_label("alice", "agent-1", Some(&too_long)).is_err());
        assert!(store.set_agent_label("alice", "agent-1", Some(&"x".repeat(40))).unwrap(), "exactly 40 is fine");

        // An agent that has never been touched has no row to update: no-op, not an error.
        assert!(!store.set_agent_label("alice", "never-touched", Some("x")).unwrap());

        // A label survives a revoke/reassign cycle -- agent-scoped like `kind`, not
        // topology-scoped (persist()'s ON CONFLICT never touches this column).
        store.revoke("alice", "agent-1").unwrap();
        store.assign("alice", "agent-1", "net-2").unwrap();
        assert_eq!(store.agents_with_kind("net-2").unwrap()[0].2.as_deref(), Some(&"x".repeat(40)[..]));
    }

    #[test]
    fn topology_entity_has_unique_id_and_net_uuid_and_is_owner_scoped() {
        // #107: a Topology is a named container keyed by a unique net_uuid (its
        // live-status subdomain); ids + uuids are unique, delete is owner-scoped.
        let store = SqliteTopologyStore::open_in_memory().unwrap();

        assert!(store.create_topology("alice", "corp", "uuid-abc").unwrap(), "first create");
        assert!(!store.create_topology("alice", "corp", "uuid-xyz").unwrap(), "dup id -> no-op");
        assert!(!store.create_topology("bob", "team", "uuid-abc").unwrap(), "dup net_uuid -> no-op");
        assert!(store.create_topology("bob", "team", "uuid-xyz").unwrap(), "distinct id + uuid ok");

        // Lookup by id and by net_uuid (the subdomain resolver).
        let t = store.topology("corp").unwrap().unwrap();
        assert_eq!((t.owner.as_str(), t.net_uuid.as_str()), ("alice", "uuid-abc"));
        assert_eq!(store.topology_by_uuid("uuid-abc").unwrap().unwrap().id, "corp");
        assert!(store.topology_by_uuid("nope").unwrap().is_none());

        // Listing is owner-scoped.
        assert_eq!(
            store.list_topologies("alice").unwrap().iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            vec!["corp".to_string()]
        );

        // Delete is owner-scoped.
        assert!(!store.delete_topology("bob", "corp").unwrap(), "non-owner delete -> no-op");
        assert!(store.topology("corp").unwrap().is_some(), "still there");
        assert!(store.delete_topology("alice", "corp").unwrap(), "owner deletes");
        assert!(store.topology("corp").unwrap().is_none());
    }

    /// #775 item 8: `topologies(owner)` had no index -- `list_topologies` (the portal's
    /// own topologies page) filtered on it with a full table scan. Proves the new index
    /// is actually used, not just present.
    #[test]
    fn topologies_owner_lookup_is_index_seekable_not_a_full_scan_775() {
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        let plan: String = store
            .read()
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id, owner, net_uuid FROM topologies WHERE owner = ?1",
                params!["alice"],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("USING INDEX idx_topologies_owner"),
            "expected an index seek, got: {plan}"
        );
        assert!(!plan.to_uppercase().contains("SCAN TOPOLOGIES"), "must not be a full table scan: {plan}");
    }

    #[test]
    fn delete_topology_cascades_edges_shares_and_releases_assigned_agents_account_overhaul() {
        // Account-deletion cascade work surfaced this: `delete_topology` used to
        // only drop the `topologies` row itself, leaving `topology_edges` /
        // `topology_shares` orphaned and an assigned agent permanently pointed at
        // a now-nonexistent topology id. Real cascade required.
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "u1").unwrap();
        store.add_edge("alice", "t1", "a", "b").unwrap();
        store.share_add("alice", "t1", "carol@example.com", 100).unwrap();
        store.assign("alice", "agent-x", "t1").unwrap();
        assert_eq!(store.assignment("agent-x").unwrap().unwrap().topology(), Some("t1"));

        assert!(store.delete_topology("alice", "t1").unwrap());

        assert!(store.edges("t1").unwrap().is_empty(), "edges gone with the topology");
        assert!(store.shares_for("alice", "t1").unwrap().is_empty(), "shares gone (owner check also fails post-delete, both == empty)");
        assert!(
            !store.assignment("agent-x").unwrap().unwrap().is_assigned(),
            "the agent is released back to unassigned, not left pointed at a dead topology"
        );
    }

    #[test]
    fn delete_all_owned_by_and_remove_shares_by_email_drive_the_account_deletion_cascade() {
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "u1").unwrap();
        store.create_topology("alice", "t2", "u2").unwrap();
        store.create_topology("dave", "dt", "u3").unwrap();
        store.share_add("dave", "dt", "alice@example.com", 100).unwrap();
        store.share_add("alice", "t1", "carol@example.com", 100).unwrap();

        let removed = store.delete_all_owned_by("alice").unwrap();
        assert_eq!(removed, 2, "both of alice's topologies removed");
        assert!(store.list_topologies("alice").unwrap().is_empty());
        assert!(store.topology("dt").unwrap().is_some(), "dave's topology is untouched");

        // alice is still listed as a collaborator on dave's topology until the
        // email-scoped cleanup runs (the account-deletion route's second step).
        assert!(store.is_shared_with("dt", "alice@example.com").unwrap());
        let stripped = store.remove_shares_by_email("alice@example.com").unwrap();
        assert_eq!(stripped, 1);
        assert!(!store.is_shared_with("dt", "alice@example.com").unwrap());
    }

    #[test]
    fn topology_edge_list_is_undirected_owner_scoped_and_deduped() {
        // #107: the who-connects-to-whom wiring — undirected + canonical, owner-scoped.
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "u1").unwrap();

        // Wire b—a; it is stored canonically as (a, b).
        assert!(store.add_edge("alice", "t1", "b", "a").unwrap(), "edge added");
        assert_eq!(store.edges("t1").unwrap(), vec![("a".into(), "b".into())]);
        // Undirected + idempotent: the reverse / same edge is a no-op.
        assert!(!store.add_edge("alice", "t1", "a", "b").unwrap(), "dup edge -> no-op");
        // Self-loop rejected.
        assert!(!store.add_edge("alice", "t1", "x", "x").unwrap(), "self-loop -> no-op");
        // Owner-scoped: a non-owner can't wire the topology.
        assert!(!store.add_edge("mallory", "t1", "c", "d").unwrap(), "non-owner -> no-op");
        assert_eq!(store.edges("t1").unwrap(), vec![("a".into(), "b".into())], "unchanged");

        // A second edge; the adjacency is sorted.
        assert!(store.add_edge("alice", "t1", "c", "a").unwrap());
        assert_eq!(
            store.edges("t1").unwrap(),
            vec![("a".into(), "b".into()), ("a".into(), "c".into())]
        );

        // Remove is canonical + owner-scoped.
        assert!(!store.remove_edge("mallory", "t1", "b", "a").unwrap(), "non-owner remove -> no-op");
        assert!(store.remove_edge("alice", "t1", "b", "a").unwrap(), "owner removes b—a");
        assert!(!store.remove_edge("alice", "t1", "a", "b").unwrap(), "already gone");
        assert_eq!(store.edges("t1").unwrap(), vec![("a".into(), "c".into())]);
    }

    #[test]
    fn edges_are_case_normalized_so_a_differently_cased_remove_actually_removes_405() {
        // #405: node ids are case-insensitive hex holder keys. Wiring with one casing then
        // removing with another must actually delete the row — otherwise topology_authorizes'
        // own lower()-based check keeps authorizing a channel the UI showed as removed.
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "u1").unwrap();

        assert!(store.add_edge("alice", "t1", "AABB", "ccdd").unwrap());
        assert_eq!(store.edges("t1").unwrap(), vec![("aabb".into(), "ccdd".into())], "stored lowercased");

        // Removing with yet another casing combination must find and delete the same row.
        assert!(
            store.remove_edge("alice", "t1", "aabb", "CCDD").unwrap(),
            "differently-cased remove must still match the lowercased stored row"
        );
        assert!(store.edges("t1").unwrap().is_empty());

        // Adding the same logical edge under two different raw casings is a single edge,
        // not two — case-insensitive dedup, matching the ordinary same-case dedup above.
        assert!(store.add_edge("alice", "t1", "ABCD", "1234").unwrap());
        assert!(!store.add_edge("alice", "t1", "abcd", "1234").unwrap(), "same edge, different case -> no-op");
        assert!(!store.add_edge("alice", "t1", "1234", "ABCD").unwrap(), "same edge, reversed + different case -> no-op");
        assert_eq!(store.edges("t1").unwrap(), vec![("1234".into(), "abcd".into())]);
    }

    #[test]
    fn opening_a_db_with_pre_existing_mixed_case_and_colliding_edges_migrates_cleanly_405() {
        // #405: a self-host DB written before this fix may have mixed-case rows, including
        // two differently-cased rows for the SAME logical edge (which would collide on the
        // PRIMARY KEY once both are lowercased) — the boot-time migration must dedupe
        // safely rather than fail to open or silently drop a channel_id.
        let path = temp_db_path();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE topologies (id TEXT PRIMARY KEY, owner TEXT NOT NULL, net_uuid TEXT NOT NULL UNIQUE);
                 CREATE TABLE topology_edges (
                     topology TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL,
                     PRIMARY KEY (topology, a, b)
                 );
                 INSERT INTO topologies VALUES ('t1', 'alice', 'net-uuid-1');
                 -- Two rows that collide once lowercased: ('AA','bb') and ('aa','BB').
                 INSERT INTO topology_edges VALUES ('t1', 'AA', 'bb');
                 INSERT INTO topology_edges VALUES ('t1', 'aa', 'BB');
                 -- An unrelated, already-lowercase row must survive untouched.
                 INSERT INTO topology_edges VALUES ('t1', 'cc', 'dd');",
            )
            .unwrap();
        }
        // Opening (running the migration) must succeed, not error or panic on the collision.
        let store = SqliteTopologyStore::open(&path).unwrap();
        let edges = store.edges("t1").unwrap();
        assert_eq!(edges.len(), 2, "the two colliding rows deduped to one, plus the untouched one");
        assert!(edges.contains(&("aa".into(), "bb".into())), "the colliding pair survived, lowercased");
        assert!(edges.contains(&("cc".into(), "dd".into())), "the untouched row survived, unchanged");
        // The store is otherwise fully functional post-migration.
        assert!(store.add_edge("alice", "t1", "EE", "ff").unwrap());
        assert!(edges.len() < store.edges("t1").unwrap().len());
    }

    #[test]
    fn topology_overlay_mode_persists_owner_scoped_and_defaults_to_direct() {
        // #107-ui-mode: the owner picks direct (baseline) vs complex-adaptive (smart-route).
        use ct_common::overlay::RoutingApproach;
        let store = SqliteTopologyStore::open_in_memory().unwrap();
        store.create_topology("alice", "t1", "u1").unwrap();

        // Default is the safe direct mode (the additive column's DEFAULT 'baseline').
        assert_eq!(store.overlay_mode("t1").unwrap(), Some(RoutingApproach::Baseline));
        // A topology that doesn't exist -> None.
        assert_eq!(store.overlay_mode("ghost").unwrap(), None);

        // The owner switches to a complex-adaptive mode; it persists.
        assert!(store.set_overlay_mode("alice", "t1", RoutingApproach::SmartRoute).unwrap());
        assert_eq!(store.overlay_mode("t1").unwrap(), Some(RoutingApproach::SmartRoute));

        // Owner-scoped: a non-owner can't retune it (no-op, value unchanged).
        assert!(!store.set_overlay_mode("mallory", "t1", RoutingApproach::Baseline).unwrap());
        assert_eq!(store.overlay_mode("t1").unwrap(), Some(RoutingApproach::SmartRoute), "unchanged");
        // Setting the mode of a non-existent topology is a no-op.
        assert!(!store.set_overlay_mode("alice", "ghost", RoutingApproach::Shortcut).unwrap());

        // A legacy/garbage stored value degrades to Baseline (direct) — never a read error.
        store
            .writer
            .lock_safe()
            .execute("UPDATE topologies SET overlay_mode = 'legacy-nonsense' WHERE id = 't1'", [])
            .unwrap();
        assert_eq!(store.overlay_mode("t1").unwrap(), Some(RoutingApproach::Baseline), "unknown -> direct");
    }

    #[test]
    fn channel_challenge_is_single_use_and_expires() {
        // #108: a redemption challenge nonce is fresh once, then consumed; expiry rejects.
        let store = SqliteChannelStore::open_in_memory().unwrap();
        let n = store.issue_challenge(1_000, 120).unwrap();
        assert!(store.consume_challenge(&n, 1_050).unwrap(), "fresh within TTL");
        assert!(!store.consume_challenge(&n, 1_060).unwrap(), "same nonce again -> false (single-use)");
        // An unknown nonce is never fresh.
        assert!(!store.consume_challenge(&[0x9au8; 32], 1_000).unwrap());
        // An expired nonce is rejected (and pruned).
        let m = store.issue_challenge(1_000, 60).unwrap();
        assert!(!store.consume_challenge(&m, 1_061).unwrap(), "past TTL -> false");
    }

    #[test]
    fn issue_challenge_prunes_expired_rows_so_a_flood_of_this_endpoint_alone_self_bounds_403() {
        // #403: consume_challenge's own prune is only reached after a valid invitation
        // later verifies -- an idle deployment (nobody currently redeeming) never hit
        // that path, so a bare flood of just issue_challenge grew the table without
        // bound. issue_challenge now prunes too, so it self-bounds on its own.
        let store = SqliteChannelStore::open_in_memory().unwrap();
        let count = |s: &SqliteChannelStore| -> i64 {
            s.writer
                .lock_safe()
                .query_row("SELECT COUNT(*) FROM channel_challenges", [], |r| r.get(0))
                .unwrap()
        };
        // 50 short-TTL nonces, all now expired.
        for _ in 0..50 {
            store.issue_challenge(1_000, 10).unwrap();
        }
        assert_eq!(count(&store), 50, "all 50 tracked before any prune-triggering call");
        // A single later issue_challenge call, well past every prior nonce's expiry,
        // must sweep all of them -- not just the caller's own new row.
        let fresh = store.issue_challenge(1_000_000, 60).unwrap();
        assert_eq!(count(&store), 1, "the 50 expired rows were pruned; only the fresh one remains");
        assert!(store.consume_challenge(&fresh, 1_000_010).unwrap(), "the fresh nonce is still valid");
    }

    #[test]
    fn consume_invitation_is_single_use_and_prunes_expired() {
        // #108: an invitation redemption is recorded consumed by its signature; a replay
        // is rejected, a distinct invitation is independent, an expired one is never fresh.
        let store = SqliteChannelStore::open_in_memory().unwrap();
        let sig = [0x11u8; 64];
        assert!(store.consume_invitation(&sig, 1_000, 100).unwrap(), "first redeem is fresh");
        assert!(!store.consume_invitation(&sig, 1_000, 200).unwrap(), "replay rejected");
        // A distinct invitation (its own signature) is independently fresh.
        assert!(store.consume_invitation(&[0x22u8; 64], 1_000, 200).unwrap());
        // An already-expired invitation is never fresh (defensive; verify_invitation
        // rejects an expired one first anyway).
        assert!(!store.consume_invitation(&[0x33u8; 64], 1_000, 1_000).unwrap(), "expired -> not fresh");
        // A still-unexpired consumed record stays consumed across a later call.
        assert!(store.consume_invitation(&[0x44u8; 64], 5_000, 2_000).unwrap());
        assert!(!store.consume_invitation(&[0x44u8; 64], 5_000, 2_001).unwrap(), "still consumed before expiry");
    }

    #[test]
    fn bootstrap_token_redeems_once_within_ttl_then_is_dead() {
        // #90/#97 SEC90b: a bootstrap token hands off the real secret exactly once,
        // within a short TTL — so a copy left in shell history / `ps` is useless once
        // redeemed or expired. Time is caller-supplied for determinism.
        let store = SqliteBootstrap::open_in_memory().unwrap();
        let now = 1_000_000u64;
        let ttl = 300u64; // 5 minutes

        // Mint → redeem within the TTL returns the exact secret.
        let tok = store.mint("join=aa;routing=bb", ttl, now).unwrap();
        assert_eq!(store.redeem(&tok, now + 10).unwrap(), "join=aa;routing=bb");

        // Single-use: a second redemption fails (and does not re-hand-off the secret).
        assert!(
            matches!(store.redeem(&tok, now + 11), Err(BootstrapError::AlreadyUsed)),
            "second redemption must fail single-use"
        );

        // A never-minted token is unknown.
        assert!(matches!(
            store.redeem(&[0x42u8; 32], now),
            Err(BootstrapError::UnknownToken)
        ));

        // Expiry: a token redeemed past its TTL fails Expired and is consumed, so it
        // can't be retried (a later in-window `now` still fails — here AlreadyUsed).
        let expiring = store.mint("secret", ttl, now).unwrap();
        assert!(matches!(
            store.redeem(&expiring, now + ttl + 1),
            Err(BootstrapError::Expired)
        ));
        assert!(matches!(
            store.redeem(&expiring, now + 1),
            Err(BootstrapError::AlreadyUsed)
        ));

        // Prune drops the consumed rows; a fresh live token survives.
        let live = store.mint("still-good", ttl, now).unwrap();
        assert!(store.prune(now + 1).unwrap() >= 1, "consumed/expired rows pruned");
        assert_eq!(store.redeem(&live, now + 2).unwrap(), "still-good", "live token survives prune");
    }

    #[test]
    fn a_first_login_never_fails_because_another_store_commits_in_between() {
        // The stores of the control plane share one database file, each through its own
        // connection. `account_for_subject` reads and, for a subject it has not seen,
        // writes. As a deferred transaction that read took a snapshot, and when another
        // connection committed before the INSERT, SQLite could not upgrade it and failed
        // at once with "database is locked", without waiting for `busy_timeout`. Found on
        // the ct-wrap testbed: the first `ct-agent expose` of an account sends two requests
        // at the same time, one of them wrote its nonce while the other created the account,
        // and the provider read "500 storage error: database is locked".
        //
        // The order of events is forced, not left to chance: another store holds the write
        // lock when the login starts and commits 300 ms later. A login that has read before
        // it asks for the lock is refused at that commit; one that asks for the lock first
        // waits for it.
        let path = temp_db_path();
        let ledger = SqliteLedger::open(&path).unwrap();
        let mut other = open_tuned(&path).unwrap();
        other.execute_batch("CREATE TABLE another_store (n INTEGER)").unwrap();
        let mut failed = Vec::new();
        for i in 0..6u32 {
            let subject = format!("first-login-{i}");
            let fingerprint = format!("device-{i}");
            other.execute_batch("BEGIN IMMEDIATE; INSERT INTO another_store (n) VALUES (1);").unwrap();
            let committer = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                other.execute_batch("COMMIT").unwrap();
                other
            });
            // Both entrances that create an account: the plain one and the signup one.
            let created = if i % 2 == 0 {
                ledger.account_for_subject(&subject)
            } else {
                ledger.account_for_subject_with_device_cap(&subject, Some(&fingerprint), 3)
            };
            other = committer.join().unwrap();
            match created {
                Ok(account) => assert_eq!(ledger.account_for_subject(&subject).unwrap(), account, "the second login finds the account of the first"),
                Err(e) => failed.push(format!("{subject}: {e}")),
            }
        }
        let commits: i64 = other.query_row("SELECT count(*) FROM another_store", [], |r| r.get(0)).unwrap();
        drop(other);
        drop(ledger);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
        assert_eq!(commits, 6, "the other store committed during every login");
        assert!(failed.is_empty(), "{} of 6 first logins failed: {:?}", failed.len(), failed);
    }

    /// Runs `op` while another connection to the same file holds the write lock and
    /// commits 300 ms later (#1180) -- the order of events that made a deferred
    /// read-then-write transaction fail at once with "database is locked". Returns what
    /// `op` returned and checks that the other store really committed in between.
    fn while_another_store_commits<T>(path: &str, op: impl FnOnce() -> T) -> T {
        let other = open_tuned(path).unwrap();
        other.execute_batch("CREATE TABLE IF NOT EXISTS another_store (n INTEGER)").unwrap();
        let before: i64 = other.query_row("SELECT count(*) FROM another_store", [], |r| r.get(0)).unwrap();
        other.execute_batch("BEGIN IMMEDIATE; INSERT INTO another_store (n) VALUES (1);").unwrap();
        let committer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            other.execute_batch("COMMIT").unwrap();
            other
        });
        let out = op();
        let other = committer.join().unwrap();
        let after: i64 = other.query_row("SELECT count(*) FROM another_store", [], |r| r.get(0)).unwrap();
        assert_eq!(after, before + 1, "the other store committed while the operation ran");
        out
    }

    fn remove_db(path: &str) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
    }

    #[test]
    fn read_then_write_transactions_wait_for_another_store_instead_of_failing() {
        // #1180, class "read-then-write": the method reads (balance, idempotency key,
        // owned ids) and then writes in one transaction. One representative per store
        // kind: the ledger, the enrollment store, a pooled-reader store (topologies).
        let path = temp_db_path();
        let ledger = SqliteLedger::open(&path).unwrap();
        let account = ledger.open_account().unwrap();
        let funded = ledger.open_account().unwrap();
        ledger.credit(&funded, 5).unwrap();
        let enrollment = SqliteEnrollment::open(&path).unwrap();
        let topologies = SqliteTopologyStore::open(&path).unwrap();

        // Every call is checked, not just the first that fails, so a regression names
        // all methods it hits.
        let mut failed = Vec::new();
        let mut check = |what: &str, got: Result<String, String>, want: &str| {
            if got.as_deref() != Ok(want) {
                failed.push(format!("{what}: {got:?}"));
            }
        };
        let r = while_another_store_commits(&path, || ledger.credit(&account, 7));
        check("ledger credit (balance read, then update)", r.map(|v| v.to_string()).map_err(|e| e.to_string()), "7");
        let r = while_another_store_commits(&path, || ledger.debit(&funded, 2));
        check("ledger debit (balance read, then update)", r.map(|v| v.to_string()).map_err(|e| e.to_string()), "3");
        let r = while_another_store_commits(&path, || {
            enrollment.issue_join_tokens_idempotent(&TenantId("t-1180".into()), 2, "req-1180", 1_000)
        });
        check("join tokens idempotent (key lookup, then insert)", r.map(|t| t.len().to_string()).map_err(|e| format!("{e:?}")), "2");
        let r = while_another_store_commits(&path, || topologies.delete_all_owned_by("nobody-1180"));
        check("topologies delete_all_owned_by (id scan, then deletes)", r.map(|v| v.to_string()).map_err(|e| e.to_string()), "0");
        assert!(failed.is_empty(), "{} of 4 read-then-write calls failed: {:?}", failed.len(), failed);

        drop((ledger, enrollment, topologies));
        remove_db(&path);
    }

    #[test]
    fn write_first_transactions_wait_for_another_store_too() {
        // #1180, class "write-first": the first statement writes, so even a deferred
        // transaction asked for the lock with `busy_timeout`. They go through
        // `write_tx` as well, so a read added in front later cannot bring the race back.
        let path = temp_db_path();
        let enrollment = SqliteEnrollment::open(&path).unwrap();
        let topologies = SqliteTopologyStore::open(&path).unwrap();

        let issued = while_another_store_commits(&path, || enrollment.issue_join_tokens(&TenantId("t-1180".into()), 2, 1_000));
        assert_eq!(issued.map(|t| t.len()).map_err(|e| e.to_string()), Ok(2));
        let deleted = while_another_store_commits(&path, || topologies.delete_topology("nobody-1180", "no-such-id"));
        assert_eq!(deleted.map_err(|e| e.to_string()), Ok(false));

        drop((enrollment, topologies));
        remove_db(&path);
    }

    #[test]
    fn no_write_method_opens_a_deferred_transaction() {
        // #1180: the deterministic lock behind the two tests above. Every transaction in
        // this file is opened IMMEDIATE (through `write_tx`, or explicitly); a plain
        // deferred `transaction()` call -- the shape that raced -- must not come back.
        let needle = [".transaction", "()"].concat();
        // The stores that share the main database file (`edge_mesh.rs` too: #1180 missed it).
        let offending: Vec<(String, usize, &str)> = [("storage.rs", include_str!("storage.rs")), ("edge_mesh.rs", include_str!("edge_mesh.rs"))]
            .into_iter()
            .flat_map(|(name, source)| {
                let needle = needle.clone();
                source.lines().enumerate().filter(move |(_, l)| l.contains(&needle)).map(move |(i, l)| (name.to_string(), i + 1, l.trim()))
            })
            .collect();
        assert!(offending.is_empty(), "deferred transactions, use write_tx: {offending:?}");
    }

    /// A unique temp DB path (no wall-clock / process helpers needed).
    fn temp_db_path() -> String {
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
        std::env::temp_dir()
            .join(format!("ct_enroll_{name}.db"))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn open_tunes_the_connection_for_wal_and_busy_timeout() {
        // #110: every file-backed store `open()` routes through `open_tuned`,
        // which must leave the connection in WAL mode with a non-zero
        // `busy_timeout` so concurrent control-plane writers queue instead of
        // getting an immediate `SQLITE_BUSY`. Deterministic: assert the pragmas
        // the fix sets, rather than racing two writers.
        let path = temp_db_path();
        let store = SqliteEnrollment::open(&path).expect("open a file-backed store");

        let conn = store.conn.lock().unwrap();
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_lowercase(), "wal", "journal_mode is WAL");
        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))
            .unwrap();
        assert!(busy_timeout > 0, "busy_timeout is set (got {busy_timeout})");
        drop(conn);
        drop(store);

        // Clean up the DB plus the WAL/SHM sidecars WAL mode creates.
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[cfg(unix)]
    #[test]
    fn open_restricts_the_file_and_its_wal_shm_sidecars_to_owner_only() {
        // This DB file holds ledger balances, payment/issuance records, and
        // service-account data -- `Connection::open`'s default umask-based mode
        // (typically 0644) would let any other local account on the host read it
        // directly, bypassing the control plane entirely.
        use std::os::unix::fs::PermissionsExt;
        let path = temp_db_path();
        let store = SqliteBootstrap::open(&path).expect("open a file-backed store");
        // Force a write so a real transaction has actually touched the WAL, not
        // just the initial schema-creation one from `open`/`from_connection`.
        let _ = store.mint("perm-test-secret", 3600u64, 1u64).unwrap();

        let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600, "main db file must be owner-only, not the umask default");
        for suffix in ["-wal", "-shm"] {
            let sidecar = format!("{path}{suffix}");
            if std::path::Path::new(&sidecar).exists() {
                assert_eq!(mode(&sidecar), 0o600, "{sidecar} must be owner-only too -- it can hold the same data");
            }
        }

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn pooled_reads_run_concurrently_while_the_same_pattern_serializes_without_a_pool_344() {
        // #344: the actual performance claim -- a file-backed `open()` store's READ-only
        // methods (`Self::read`) take a connection from `readers` instead of the single
        // `writer` `Mutex<Connection>` every other store still uses, so N concurrent slow
        // reads should overlap instead of queuing one after another. Matching this repo's
        // own house style for proving a performance claim empirically (#341,
        // crates/edge/src/serve.rs): real concurrent threads, a real elapsed-time
        // measurement, and a generous-but-real threshold -- not a micro-benchmark
        // assertion. Proven two ways in one test, same workload, only the store shape
        // differs: a file-backed pooled store (fast, ~1 SLEEP) vs. an in-memory store
        // (`readers: None`, per its own struct doc) that still serializes every read
        // through `writer` exactly like before this migration (~N * SLEEP) -- so the
        // speedup is demonstrably attributable to the pool, not some other test artifact.
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const N: usize = 8;
        const SLEEP: Duration = Duration::from_millis(100);

        fn run_n_concurrent_slow_reads(store: &Arc<SqliteTunnelStore>, n: usize) -> Duration {
            let started = Instant::now();
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let store = Arc::clone(store);
                    std::thread::spawn(move || {
                        // Hold a real connection from `Self::read` for the sleep duration --
                        // simulates a slow query without needing one, and exercises the exact
                        // guard (`ReadConn`) every read method above actually uses.
                        let _conn = store.read();
                        std::thread::sleep(SLEEP);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            started.elapsed()
        }

        // File-backed: `open()` builds the reader pool (max_size 8, matching N here) --
        // all N reads should be able to check out their own connection and overlap.
        let path = temp_db_path();
        let pooled = Arc::new(SqliteTunnelStore::open(&path).unwrap());
        // The pool is built with `build_unchecked`: its connections open on first use, on
        // r2d2's few helper threads, and a checkout waits 50 ms for one. On a loaded machine
        // (the whole suite runs in parallel) opening eight connections can take longer than
        // that, `read()` then degrades to the writer, and the run measures the cost of opening
        // connections, not the concurrency of reads. So the connections are opened first, with
        // a patient timeout of the test's own; the measured run then needs no new connection.
        let warm: Vec<_> = (0..N).map(|_| pooled.readers.as_ref().unwrap().get_timeout(Duration::from_secs(30)).unwrap()).collect();
        drop(warm);
        let pooled_elapsed = run_n_concurrent_slow_reads(&pooled, N);

        // In-memory: no pool, so every `read()` falls back to locking `writer` directly --
        // the same single-`Mutex<Connection>` serialization #344's finding describes.
        let unpooled = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let unpooled_elapsed = run_n_concurrent_slow_reads(&unpooled, N);

        assert!(
            pooled_elapsed < SLEEP * 3,
            "pooled reads should run concurrently (~1x SLEEP), not serialize: {pooled_elapsed:?} for \
             {N} reads of {SLEEP:?} each"
        );
        assert!(
            unpooled_elapsed >= SLEEP * (N as u32) / 2,
            "unpooled (in-memory) reads should still serialize through the writer mutex \
             (~{N}x SLEEP): got only {unpooled_elapsed:?} for {N} reads of {SLEEP:?} each"
        );

        drop(pooled);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn concurrent_readers_and_writers_all_succeed_under_the_pool_within_busy_timeout_344() {
        // #344: the correctness question the migration's own struct doc raises -- pooling
        // reads means pooled reader connections now run against the SAME on-disk file WHILE
        // `writer` is actively landing writes, a genuinely new interleaving that didn't exist
        // when one Mutex<Connection> serialized everything in-process. WRITE methods
        // (`create`) still all funnel through the single `writer` connection (unchanged from
        // before this migration), so they can never race EACH OTHER for SQLite's one
        // engine-level write lock -- what this test actually exercises is real concurrent
        // readers (the pool) mixed with a real concurrent write workload, asserting both that
        // no operation ever errors (would surface as a real SQLITE_BUSY past the 5s
        // busy_timeout) and that the durable end state has exactly the rows every writer
        // thread actually wrote -- not just "it didn't panic once".
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const WRITERS: usize = 4;
        const CREATES_PER_WRITER: usize = 25;
        const READERS: usize = 4;

        let path = temp_db_path();
        let store = Arc::new(SqliteTunnelStore::open(&path).unwrap());
        let stop = Arc::new(AtomicBool::new(false));

        // Readers hammer the hot path #344's own finding cites (`list_authorized_for_subject`,
        // the `/portal/tunnels` handler's own call) via the pool, for the whole test.
        let reader_handles: Vec<_> = (0..READERS)
            .map(|_| {
                let store = Arc::clone(&store);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut reads = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        store
                            .list_authorized_for_subject("writer-0")
                            .expect("a concurrent read must not error while writes are landing");
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        // Writers concurrently create real rows through `writer` -- the exact same
        // serialization every other store's Mutex<Connection> already provides today, now
        // proven under real concurrent callers plus a concurrent read workload on top.
        let writer_handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for i in 0..CREATES_PER_WRITER {
                        store
                            .create(&format!("writer-{w}"), &format!("t{i}"), None)
                            .expect("a concurrent create must succeed within the 5s busy_timeout");
                    }
                })
            })
            .collect();

        for h in writer_handles {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total_reads: u32 = reader_handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(total_reads > 0, "readers actually ran concurrently with the writers, not sequentially after");

        // Durable end state: every create() from every writer thread landed exactly once --
        // no write silently lost to a race, no duplicate, under real concurrent access.
        assert_eq!(
            store.all().unwrap().len(),
            WRITERS * CREATES_PER_WRITER,
            "every concurrent create() across every writer thread landed exactly once"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    /// Operator bug report (15.08.): re-creating a name whose deterministic
    /// hostname already exists surfaced as a 500 "internal error" (UNIQUE
    /// constraint) instead of a clean answer. The create gate now answers with
    /// three distinct shapes: Created / OverLimit / HostnameTaken.
    /// #517 V3 slice 2: direct-serving is owner-opt-in, its probe state persists
    /// across the fold_probe hysteresis, and disabling wipes it clean.
    #[test]
    fn direct_serving_opt_in_and_probe_state_roundtrip_517() {
        use crate::direct_serving::{fold_probe, DirectServingState};
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = match store
            .create_if_under_owned_limit("subj-d", "svc", Some("svc-x.example"), 2)
            .unwrap()
        {
            CreateTunnelOutcome::Created(t) => t,
            other => panic!("create: {other:?}"),
        };

        // Off by default; a foreign subject can't read or toggle it.
        assert_eq!(store.direct_serving("subj-d", &t.id).unwrap(), Some((false, None, false)));
        assert_eq!(store.direct_serving("someone-else", &t.id).unwrap(), None);
        assert!(!store.set_direct_serving("someone-else", &t.id, true, Some("1.2.3.4:443")).unwrap());

        // Owner opts in with an endpoint -> armed but not yet advertised, and it
        // shows up as a probe candidate.
        assert!(store.set_direct_serving("subj-d", &t.id, true, Some("1.2.3.4:443")).unwrap());
        assert_eq!(
            store.direct_serving("subj-d", &t.id).unwrap(),
            Some((true, Some("1.2.3.4:443".to_string()), false))
        );
        let cands = store.direct_serving_candidates().unwrap();
        assert_eq!(cands.len(), 1);
        let (tid, host, ep, state) = &cands[0];
        assert_eq!((tid.as_str(), host.as_str(), ep.as_str()), (t.id.as_str(), "svc-x.example", "1.2.3.4:443"));

        // Drive fold_probe and persist: first success publishes, and it survives a reload.
        let (state, action) = fold_probe(*state, true);
        assert_eq!(action, crate::direct_serving::DirectServingAction::Publish);
        store.record_direct_probe(&t.id, state, 1_000).unwrap();
        assert_eq!(
            store.direct_serving("subj-d", &t.id).unwrap(),
            Some((true, Some("1.2.3.4:443".to_string()), true)),
            "advertised state persisted"
        );
        // A single failure holds; the persisted failure streak carries.
        let reloaded = store.direct_serving_candidates().unwrap()[0].3;
        assert_eq!(reloaded, DirectServingState { advertised: true, consecutive_failures: 0 });
        let (state, _) = fold_probe(reloaded, false);
        store.record_direct_probe(&t.id, state, 1_030).unwrap();
        assert_eq!(store.direct_serving_candidates().unwrap()[0].3.consecutive_failures, 1);

        // Disable wipes the probe state (and drops it from the candidate list).
        assert!(store.set_direct_serving("subj-d", &t.id, false, None).unwrap());
        assert_eq!(store.direct_serving("subj-d", &t.id).unwrap(), Some((false, Some("1.2.3.4:443".to_string()), false)));
        assert!(store.direct_serving_candidates().unwrap().is_empty(), "disabled tunnels aren't probed");
    }

    #[test]
    fn set_direct_serving_refuses_a_non_global_unicast_endpoint_970() {
        // #970: an owner-supplied endpoint is later dialed FROM the control plane
        // (probe_reachable) and, once probed reachable, published as the tunnel's
        // advertised direct-serving record -- a private/loopback/link-local
        // address must never even be PERSISTED, same reasoning as the probe's own
        // guard.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = match store.create_if_under_owned_limit("subj-e", "svc", Some("svc-y.example"), 2).unwrap() {
            CreateTunnelOutcome::Created(t) => t,
            other => panic!("create: {other:?}"),
        };
        for bad in ["10.0.0.5:443", "127.0.0.1:443", "169.254.169.254:80", "192.168.1.1:443"] {
            assert!(!store.set_direct_serving("subj-e", &t.id, true, Some(bad)).unwrap(), "{bad} must be refused");
            assert_eq!(
                store.direct_serving("subj-e", &t.id).unwrap(),
                Some((false, None, false)),
                "a refused endpoint must not be persisted, not even direct_enabled flipping on, for {bad}"
            );
        }
        // A genuinely global-unicast endpoint still works.
        assert!(store.set_direct_serving("subj-e", &t.id, true, Some("1.2.3.4:443")).unwrap());
        assert_eq!(store.direct_serving("subj-e", &t.id).unwrap(), Some((true, Some("1.2.3.4:443".to_string()), false)));
    }

    #[test]
    fn create_gate_distinguishes_quota_from_hostname_collision() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = match store.create_if_under_owned_limit("subj-a", "app", Some("app-x.example"), 2).unwrap() {
            CreateTunnelOutcome::Created(t) => t,
            other => panic!("first create must succeed, got {other:?}"),
        };
        assert_eq!(t.hostname.as_deref(), Some("app-x.example"));
        // Same derived hostname again (same account re-typing the same name):
        // a clean HostnameTaken, NOT a rusqlite UNIQUE error.
        assert!(matches!(
            store.create_if_under_owned_limit("subj-a", "app", Some("app-x.example"), 2).unwrap(),
            CreateTunnelOutcome::HostnameTaken
        ));
        // Different hostname still fits under the limit...
        assert!(matches!(
            store.create_if_under_owned_limit("subj-a", "app2", Some("app2-x.example"), 2).unwrap(),
            CreateTunnelOutcome::Created(_)
        ));
        // ...and the quota answer stays distinct from the collision answer.
        assert!(matches!(
            store.create_if_under_owned_limit("subj-a", "app3", Some("app3-x.example"), 2).unwrap(),
            CreateTunnelOutcome::OverLimit
        ));
    }

    #[test]
    fn subject_tunnel_store_is_self_scoped_for_create_list_revoke() {
        // #27 PP1: a customer creates, lists and revokes only their OWN tunnels.
        let store = SqliteTunnelStore::open_in_memory().unwrap();

        let a1 = store.create("alice", "web", Some("app.example")).unwrap().created().expect("hostname is free in this test");
        let _a2 = store.create("alice", "ssh", None).unwrap().created().expect("hostname is free in this test");
        let b1 = store.create("bob", "db", None).unwrap().created().expect("hostname is free in this test");

        // Listing is scoped to the subject — alice sees her two, bob sees his one.
        let alice = store.list_for_subject("alice").unwrap();
        assert_eq!(alice.len(), 2, "alice sees only her own tunnels");
        assert!(alice.iter().any(|t| t.name == "web" && t.hostname.as_deref() == Some("app.example")));
        assert_eq!(store.list_for_subject("bob").unwrap().len(), 1);

        // Cross-subject revoke is refused: bob cannot delete alice's tunnel.
        assert!(store.revoke("bob", &a1.id, 1_000).unwrap().is_none(), "no cross-subject revoke");
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 2, "alice's tunnel survives");

        // Owner revoke removes exactly that tunnel and returns its routing token.
        assert_eq!(store.revoke("alice", &a1.id, 1_000).unwrap(), Some(a1.routing_token.clone()));
        let alice = store.list_for_subject("alice").unwrap();
        assert_eq!(alice.len(), 1);
        assert!(alice.iter().all(|t| t.id != a1.id));

        // Revoking an unknown id is a no-op false; bob's tunnel is untouched.
        assert!(store.revoke("alice", "deadbeef", 1_000).unwrap().is_none());
        assert_eq!(store.list_for_subject("bob").unwrap(), vec![b1]);
    }

    #[test]
    fn hostname_is_unique_across_subjects_and_within_one_subjects_own_tunnels_406() {
        // #406: nothing previously enforced one-tunnel-per-hostname -- two different
        // subjects (the cross-tenant case admin_provision_tunnel could hit) or the same
        // subject twice (the auto_hostname collision case) could both claim the same
        // hostname, and every hostname-keyed lookup would then silently read whichever
        // row SQLite happened to return first.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "web", Some("shared.example")).unwrap().created().expect("hostname is free in this test");

        // Cross-subject collision: bob claiming alice's exact hostname must fail, not
        // silently create a second row for the same hostname.
        // #545: the refusal is now a TYPED answer rather than the unique index's error.
        // The property this test guards is unchanged -- no second row for one hostname --
        // but the caller can tell a collision from a database fault, which is what let the
        // operator path answer 500 for a perfectly ordinary conflict.
        assert!(
            matches!(
                store.create("bob", "other", Some("shared.example")),
                Ok(CreateTunnelOutcome::HostnameTaken)
            ),
            "a second subject claiming an already-owned hostname must be rejected"
        );
        // Same-subject collision (the auto_hostname(name, subject) determinism case).
        assert!(
            matches!(
                store.create("alice", "web-again", Some("shared.example")),
                Ok(CreateTunnelOutcome::HostnameTaken)
            ),
            "the SAME subject claiming a hostname they already own a row for must also be rejected"
        );
        // Only the original row exists — no partial/duplicate state from the failed inserts.
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 1);
        assert_eq!(store.list_for_subject("bob").unwrap().len(), 0);

        // Mesh-Plane-only tunnels (no hostname at all) are unaffected — the index is
        // partial (`WHERE hostname IS NOT NULL`), so multiple NULLs are never a conflict.
        store.create("alice", "ssh-1", None).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "ssh-2", None).unwrap().created().expect("hostname is free in this test");
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 3, "two NULL-hostname tunnels + the original");

        // A different hostname is, of course, completely unaffected.
        store.create("bob", "own", Some("bob-owns-this.example")).unwrap().created().expect("hostname is free in this test");
        assert_eq!(store.list_for_subject("bob").unwrap().len(), 1);
    }

    #[test]
    fn opening_a_db_with_pre_existing_duplicate_hostnames_never_fails_to_boot_406() {
        // #406: a self-host DB that already has duplicate hostname rows (from before this
        // fix existed) must not crash on open when the new UNIQUE index can't be created
        // over already-duplicated data — the fix must degrade to "index skipped, loudly
        // logged" rather than making an existing, already-broken deployment worse by
        // refusing to boot at all.
        let path = temp_db_path();
        {
            // Seed pre-existing duplicate rows directly, bypassing create()'s own (not yet
            // existing at this raw-SQL point) protection — simulates a genuinely
            // already-duplicated legacy DB.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE subject_tunnels (
                     id TEXT PRIMARY KEY, subject TEXT NOT NULL, name TEXT NOT NULL,
                     hostname TEXT, created_at INTEGER NOT NULL,
                     routing_token TEXT NOT NULL DEFAULT ''
                 );
                 INSERT INTO subject_tunnels VALUES ('id1','alice','web','dup.example',1,'');
                 INSERT INTO subject_tunnels VALUES ('id2','bob','other','dup.example',2,'');",
            )
            .unwrap();
        }
        // Opening (running every migration, including this one) must succeed, not error.
        let store = SqliteTunnelStore::open(&path).unwrap();
        // Both pre-existing duplicate rows are still there (nothing was destructively
        // resolved automatically — that decision needs an operator, not this migration).
        assert_eq!(store.list_for_subject("alice").unwrap().len(), 1);
        assert_eq!(store.list_for_subject("bob").unwrap().len(), 1);
        // The store is otherwise fully functional — a fresh, non-conflicting hostname
        // still works normally.
        assert!(store.create("carol", "fresh", Some("fresh.example")).is_ok());
    }

    #[test]
    fn reopening_an_older_db_migrates_missing_columns_instead_of_500ing() {
        // #44: a self-host DB created by an OLDER binary has subject_tunnels
        // WITHOUT the later-added `hostname` (#23) / `routing_token` (#27) columns.
        // CREATE TABLE IF NOT EXISTS won't touch it, so pre-fix the first create()
        // hit "no column named routing_token" and 500'd. Reproduce that exact
        // starting state, then prove open() migrates it and create()/list() work.
        let path = temp_db_path();

        // Old-schema DB: subject_tunnels as it existed before #23/#27.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE subject_tunnels (
                     id         TEXT PRIMARY KEY,
                     subject    TEXT NOT NULL,
                     name       TEXT NOT NULL,
                     created_at INTEGER NOT NULL
                 );",
            )
            .unwrap();
        }

        // Reopen with the current binary — from_connection runs the migration.
        let store = SqliteTunnelStore::open(&path).unwrap();
        let created = store
            .create("alice", "web", Some("app.example"))
            .expect("create must not 500 on a migrated older DB")
            .created()
            .expect("hostname is free in this test");
        assert_eq!(created.routing_token.len(), 64, "routing_token column present + minted");
        let listed = store.list_for_subject("alice").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].hostname.as_deref(), Some("app.example"), "hostname column present");

        // Idempotent: a second open over the now-migrated DB is a clean no-op.
        let store2 = SqliteTunnelStore::open(&path).unwrap();
        assert_eq!(store2.list_for_subject("alice").unwrap().len(), 1);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn each_tunnel_binds_a_persistent_routing_token_returned_on_revoke() {
        // #27 RB1: creation mints a distinct 32-byte (64-hex) routing token that
        // persists (survives a re-read) and is returned when the tunnel is revoked
        // — the linkage a later cycle uses to invalidate the edge registration.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let a = store.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");
        let b = store.create("alice", "ssh", None).unwrap().created().expect("hostname is free in this test");
        assert_eq!(a.routing_token.len(), 64, "32-byte hex routing token");
        assert_ne!(a.routing_token, b.routing_token, "distinct per tunnel");

        // The token persists (list re-reads it from the row).
        let listed = store.list_for_subject("alice").unwrap();
        assert!(listed.iter().any(|t| t.routing_token == a.routing_token));

        // Revoke returns exactly that token so the caller can act on it.
        assert_eq!(store.revoke("alice", &a.id, 1_000).unwrap(), Some(a.routing_token));
        // A second revoke of the same id yields nothing.
        assert_eq!(store.revoke("alice", &a.id, 1_000).unwrap(), None);
    }

    #[test]
    fn revoke_durably_records_the_token_for_edge_boot_replay_327() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        assert_eq!(store.list_revoked_tokens().unwrap(), Vec::<String>::new(), "nothing revoked yet");

        let a = store.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");
        let b = store.create("alice", "api", None).unwrap().created().expect("hostname is free in this test");
        assert_eq!(store.revoke("alice", &a.id, 1_000).unwrap(), Some(a.routing_token.clone()));

        let revoked = store.list_revoked_tokens().unwrap();
        assert_eq!(revoked, vec![a.routing_token.clone()], "exactly the revoked tunnel's token, durably");

        // A second, distinct revoke accumulates rather than replacing.
        store.revoke("alice", &b.id, 2_000).unwrap();
        let mut revoked = store.list_revoked_tokens().unwrap();
        revoked.sort();
        let mut expected = vec![a.routing_token, b.routing_token];
        expected.sort();
        assert_eq!(revoked, expected, "both revocations persist");

        // A no-op revoke (unknown id) records nothing new.
        assert!(store.revoke("alice", "deadbeef", 3_000).unwrap().is_none());
        assert_eq!(store.list_revoked_tokens().unwrap().len(), 2, "a failed revoke records nothing");
    }

    #[test]
    fn routing_token_for_hostname_is_unscoped_and_none_for_unknown_hosts() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "web", Some("app.example")).unwrap().created().expect("hostname is free in this test");
        assert_eq!(store.routing_token_for_hostname("app.example").unwrap(), Some(t.routing_token));
        assert_eq!(store.routing_token_for_hostname("no-such-host").unwrap(), None);
    }

    #[test]
    fn a_fresh_tunnel_starts_rot_with_no_admission_state() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "web", Some("app.example")).unwrap().created().expect("hostname is free in this test");
        let a = store.cert_admission_for_hostname("app.example").unwrap().unwrap();
        assert_eq!(a.status, "rot");
        assert_eq!(a.assigned_ca, None);
        assert_eq!(a.claim_state, "none");
        assert_eq!(a.claim_deadline, None);
        assert_eq!(a.queue_position, None, "not queued yet -- no position at all, not zero");
        assert_eq!(store.cert_admission_for_hostname("no-such-host").unwrap(), None);
    }

    #[test]
    fn entering_the_gelb_queue_is_fifo_and_wont_clobber_a_hostname_thats_moved_on() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "c", Some("c.example")).unwrap().created().expect("hostname is free in this test");

        assert!(store.enter_gelb_queue("a.example", 100).unwrap());
        assert!(store.enter_gelb_queue("b.example", 200).unwrap());
        assert!(store.enter_gelb_queue("c.example", 300).unwrap());
        // Re-entering an already-gelb hostname is a no-op, not a queue-jump.
        assert!(!store.enter_gelb_queue("a.example", 999).unwrap());

        assert_eq!(store.gelb_queue_fifo().unwrap(), vec!["a.example", "b.example", "c.example"]);
        assert_eq!(store.cert_admission_for_hostname("a.example").unwrap().unwrap().queue_position, Some(0));
        assert_eq!(store.cert_admission_for_hostname("b.example").unwrap().unwrap().queue_position, Some(1));
        assert_eq!(store.cert_admission_for_hostname("c.example").unwrap().unwrap().queue_position, Some(2));
    }

    #[test]
    fn cert_admission_for_hostnames_batches_exactly_what_the_per_row_lookup_would_return_351() {
        // #351: the real claim is "one batched call returns the SAME data N per-row calls
        // would have" -- not just "the batched call doesn't crash". Mixes a gruen hostname
        // (no queue_position), a not-yet-gelb host, an unknown hostname (must be absent
        // from the map, not present with a default), and three gelb-queued hosts with a
        // TIE in queued_at (b and c) to prove the batched queue_position math (a sorted
        // Vec + partition_point) reproduces the per-row `COUNT(*) WHERE queued_at < ?`
        // semantics exactly, ties included, not just for the easy strictly-increasing case.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "c", Some("c.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "d", Some("d.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.enter_gelb_queue("b.example", 200).unwrap();
        store.enter_gelb_queue("c.example", 200).unwrap(); // tie with b
        // d.example stays "rot" (never entered the queue).

        let hostnames = ["a.example", "b.example", "c.example", "d.example", "no-such-host"];
        let batched = store.cert_admission_for_hostnames(&hostnames).unwrap();

        assert_eq!(batched.len(), 4, "the unknown hostname must be absent, not present with a default");
        assert!(!batched.contains_key("no-such-host"));

        for h in ["a.example", "b.example", "c.example", "d.example"] {
            let per_row = store.cert_admission_for_hostname(h).unwrap().unwrap();
            assert_eq!(
                batched.get(h).cloned(),
                Some(per_row),
                "batched result for {h} must exactly match the single-hostname lookup, ties included"
            );
        }
        // Spell out the tie result explicitly too, not just "matches the other method":
        // b and c share queued_at=200, so both must see exactly 1 hostname (a) ahead of
        // them, and neither counts the other despite the tie.
        assert_eq!(batched["a.example"].queue_position, Some(0));
        assert_eq!(batched["b.example"].queue_position, Some(1));
        assert_eq!(batched["c.example"].queue_position, Some(1));
        assert_eq!(batched["d.example"].queue_position, None, "not gelb -- no queue position");
    }

    #[test]
    fn offering_a_claim_assigns_a_ca_permanently_and_leaves_the_queue() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();

        assert!(store.offer_claim("a.example", "letsencrypt", 500, 500 + 48 * 3600).unwrap());
        // A second offer attempt is a no-op -- assigned_ca is already set.
        assert!(!store.offer_claim("a.example", "zerossl", 600, 999).unwrap());

        let a = store.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(a.status, "gelb");
        assert_eq!(a.assigned_ca.as_deref(), Some("letsencrypt"), "the FIRST offer wins, never overwritten");
        assert_eq!(a.claim_state, "offered");
        assert_eq!(a.claim_deadline, Some(500 + 48 * 3600));
        assert_eq!(a.queue_position, None, "no longer meaningfully 'in the queue' once offered");
        assert!(store.gelb_queue_fifo().unwrap().is_empty(), "offered hostnames leave the FIFO candidate list");
    }

    #[test]
    fn an_expired_unclaimed_offer_auto_requeues_and_frees_its_ca_assignment_758() {
        // CADS-Tunnel#758: an expired offer used to dead-end at claim_state='lapsed'
        // until the owner manually reclaimed it -- found live affecting 12/17 tunnels
        // on one account, silently, at once. Now it auto-requeues (back into the FIFO,
        // same as a manual reclaim would do) instead of needing that manual step.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.offer_claim("a.example", "letsencrypt", 500, 1000).unwrap();

        assert_eq!(store.lapse_expired_claims(999).unwrap(), 0, "deadline not yet passed");
        assert_eq!(store.lapse_expired_claims(1001).unwrap(), 1);

        let a = store.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(a.status, "gelb", "still gelb -- a lapse is not a demotion to rot");
        assert_eq!(a.claim_state, "none", "auto-requeued, not left dead-ended at 'lapsed'");
        assert_eq!(a.assigned_ca, None, "an unclaimed offer never consumed real CA capacity");
        assert_eq!(a.queue_position, Some(0), "back in the FIFO immediately, ready to be re-offered");
    }

    #[test]
    fn an_opted_out_hostnames_expired_offer_parks_instead_of_auto_requeueing_758() {
        // The other half of #758: an owner who explicitly opted out must never be
        // silently re-offered a window they already said not to bother with.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.offer_claim("a.example", "letsencrypt", 500, 1000).unwrap();
        assert!(store.set_cert_claim_opt_out("alice", &t.id, true).unwrap());

        assert_eq!(store.lapse_expired_claims(1001).unwrap(), 1);

        let a = store.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(a.claim_state, "none");
        assert_eq!(a.queue_position, None, "parked -- never re-enters the FIFO while opted out");
        assert!(!store.gelb_queue_fifo().unwrap().contains(&"a.example".to_string()));
    }

    #[test]
    fn auto_requeueing_a_lapsed_slot_goes_to_the_back_of_the_queue_not_its_old_position_758() {
        // #758: this used to go through a manual reclaim_cert_slot step (see the
        // sibling test below for that path, kept for a pre-existing 'lapsed' row's
        // sake) -- now lapse_expired_claims itself does the requeue, automatically,
        // with the exact same "back of the queue, not the old position" property.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.enter_gelb_queue("b.example", 200).unwrap();
        store.offer_claim("a.example", "letsencrypt", 300, 400).unwrap();
        store.lapse_expired_claims(600).unwrap();

        // b was already queued (queued_at=200) and never lapsed; a re-enters
        // fresh at queued_at=600 -- so b is now ahead, not a.
        assert_eq!(store.gelb_queue_fifo().unwrap(), vec!["b.example", "a.example"]);
    }

    #[test]
    fn reclaim_cert_slot_still_recovers_a_legacy_lapsed_row() {
        // Nothing SETS claim_state='lapsed' anymore after #758 (lapse_expired_claims
        // auto-requeues instead), but a row already in that state from before the
        // migration -- or a legacy/older database that hasn't run a fresh sweep tick
        // yet -- must still be recoverable via this manual path. Simulated directly
        // (no code path produces 'lapsed' anymore to drive it through naturally).
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.enter_gelb_queue("b.example", 200).unwrap();
        store.set_lapsed_for_test("a.example").unwrap();

        // Wrong subject / not actually lapsed -> no-op.
        assert!(!store.reclaim_cert_slot("bob", "a.example", 600).unwrap());
        assert!(!store.reclaim_cert_slot("alice", "b.example", 600).unwrap(), "b never lapsed");

        assert!(store.reclaim_cert_slot("alice", "a.example", 600).unwrap());
        assert_eq!(store.gelb_queue_fifo().unwrap(), vec!["b.example", "a.example"]);
    }

    #[test]
    fn requeue_legacy_lapsed_claims_sweeps_pre_758_rows_but_skips_opted_out_ones() {
        // CADS-Tunnel#797: `lapse_expired_claims`'s auto-requeue (#758) only fires on
        // a fresh expiry transition -- a row already sitting at `lapsed` before that
        // fix deployed is otherwise never touched again. Simulated directly, same as
        // the `reclaim_cert_slot` legacy-row test above (no code path produces
        // 'lapsed' anymore to drive it through naturally).
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        let b = store.create("alice", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "c", Some("c.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.enter_gelb_queue("b.example", 200).unwrap();
        store.enter_gelb_queue("c.example", 300).unwrap();
        store.set_lapsed_for_test("a.example").unwrap();
        store.set_lapsed_for_test("b.example").unwrap();
        // b opted out of claiming before it lapsed -- must stay parked, not requeued.
        store.set_cert_claim_opt_out("alice", &b.id, true).unwrap();

        assert_eq!(store.requeue_legacy_lapsed_claims(600).unwrap(), 1, "only a.example should be swept");
        assert_eq!(store.gelb_queue_fifo().unwrap(), vec!["c.example", "a.example"], "c was already queued; a rejoins at the back");

        let admission_a = store.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(admission_a.claim_state, "none");

        let admission_b = store.cert_admission_for_hostname("b.example").unwrap().unwrap();
        assert_eq!(admission_b.claim_state, "lapsed", "opted-out row must stay dead-ended, not requeued");

        // Idempotent: a second sweep with nothing left to catch is a true no-op.
        assert_eq!(store.requeue_legacy_lapsed_claims(700).unwrap(), 0);
    }

    #[test]
    fn a_completed_issuance_uses_the_stores_own_assigned_ca_not_a_caller_supplied_one() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.offer_claim("a.example", "google-trust-services", 200, 999_999).unwrap();

        let recorded_ca = store.record_issuance_complete("a.example", "example.com", 300).unwrap();
        assert_eq!(recorded_ca.as_deref(), Some("google-trust-services"));

        let a = store.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(a.status, "gruen");
        assert_eq!(a.claim_state, "none");
        assert_eq!(a.claim_deadline, None);
        assert_eq!(a.assigned_ca.as_deref(), Some("google-trust-services"), "permanent, unchanged by completion");

        let (used, reserved) = store.ca_budget_usage("google-trust-services", "example.com", 0).unwrap();
        assert_eq!(used, 1);
        assert_eq!(reserved, 0, "no longer 'offered' once complete -- doesn't double-count");

        // A genuine renewal, temporally distant (past #407's anti-flood floor,
        // MIN_ISSUANCE_LOG_INTERVAL_SECS = 24h -- real renewals are ~60 days apart),
        // still adds a second, correct ledger row -- renewals really do consume CA
        // capacity again. A call within the floor window (not this one) is the
        // replay/flood case #407 exists to suppress -- see the dedicated test below.
        store.record_issuance_complete("a.example", "example.com", 300 + 25 * 60 * 60).unwrap();
        let (used_after_renewal, _) = store.ca_budget_usage("google-trust-services", "example.com", 0).unwrap();
        assert_eq!(used_after_renewal, 2);
    }

    #[test]
    fn record_issuance_complete_does_not_double_log_within_the_anti_flood_floor_407() {
        // #407: this endpoint can't tell a genuine renewal apart from a replay/retry --
        // the caller is a customer-controlled agent, not the operator. Once a hostname is
        // gruen, a repeat call still passes the UPDATE's WHERE clause (status = 'gruen'),
        // so without a floor an unbounded flood of "complete" calls for the SAME hostname
        // could exhaust the whole domain's shared CA budget bucket and lock out every
        // other tenant. Real proof: many repeat calls, all within
        // MIN_ISSUANCE_LOG_INTERVAL_SECS (24h) of the first, must log exactly once.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example", 100).unwrap();
        store.offer_claim("a.example", "google-trust-services", 200, 999_999).unwrap();

        store.record_issuance_complete("a.example", "example.com", 300).unwrap();
        for i in 0..50 {
            // Every call lands well inside the 24h floor from the first (max offset here
            // is 50 * 60s = 50 minutes), simulating a flood/replay, not real renewals.
            store.record_issuance_complete("a.example", "example.com", 300 + i * 60).unwrap();
        }
        let (used, _) = store.ca_budget_usage("google-trust-services", "example.com", 0).unwrap();
        assert_eq!(used, 1, "50 repeat calls within the floor must log exactly once, not 51 times");

        // A different hostname's own flood is tracked independently -- the floor is
        // per-hostname, not a single global gate that would starve unrelated tenants.
        store.create("bob", "b", Some("b.example")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("b.example", 100).unwrap();
        store.offer_claim("b.example", "google-trust-services", 200, 999_999).unwrap();
        store.record_issuance_complete("b.example", "example.com", 300).unwrap();
        let (used_both, _) = store.ca_budget_usage("google-trust-services", "example.com", 0).unwrap();
        assert_eq!(used_both, 2, "an unrelated hostname's own completion is unaffected");
    }

    #[test]
    fn ca_budget_usage_counts_offered_reservations_as_real_headroom_consumption() {
        // #469: `reserved` is now scoped through `registered_domain(hostname)`, so the
        // hostnames here must actually resolve to the "example.com" domain being
        // queried -- the original "a.example"/"b.example" placeholders (a synthetic
        // single-label pseudo-TLD, not `example.com`) predate that scoping and never
        // exercised it; `registered_domain` would strip them to bare "a.example"/
        // "b.example", not "example.com", so the pre-fix accidental scope-free `reserved`
        // count happened to still match this test's own assertions by coincidence.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example.com")).unwrap().created().expect("hostname is free in this test");
        store.create("alice", "b", Some("b.example.com")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example.com", 100).unwrap();
        store.enter_gelb_queue("b.example.com", 200).unwrap();
        store.offer_claim("a.example.com", "zerossl", 300, 999_999).unwrap();
        store.record_issuance_complete("a.example.com", "example.com", 400).unwrap();
        store.offer_claim("b.example.com", "zerossl", 500, 999_999).unwrap();

        let (used, reserved) = store.ca_budget_usage("zerossl", "example.com", 0).unwrap();
        assert_eq!(used, 1, "a.example.com's completed issuance");
        assert_eq!(reserved, 1, "b.example.com's still-open offer, not yet completed");
    }

    #[test]
    fn ca_budget_usage_reserved_is_scoped_per_domain_469() {
        // #469: before this fix, `reserved` counted every in-flight offer for the CA
        // across ALL domains, unscoped -- so a second zone's open offers would silently
        // consume the FIRST zone's budget headroom. Real proof: an open offer under
        // "other-zone.org" must not count toward "example.com"'s reserved figure.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.create("alice", "a", Some("a.example.com")).unwrap().created().expect("hostname is free in this test");
        store.create("bob", "z", Some("z.other-zone.org")).unwrap().created().expect("hostname is free in this test");
        store.enter_gelb_queue("a.example.com", 100).unwrap();
        store.enter_gelb_queue("z.other-zone.org", 200).unwrap();
        store.offer_claim("a.example.com", "zerossl", 300, 999_999).unwrap();
        store.offer_claim("z.other-zone.org", "zerossl", 300, 999_999).unwrap();

        let (used_a, reserved_a) = store.ca_budget_usage("zerossl", "example.com", 0).unwrap();
        assert_eq!(used_a, 0);
        assert_eq!(reserved_a, 1, "only example.com's own open offer counts");

        let (used_z, reserved_z) = store.ca_budget_usage("zerossl", "other-zone.org", 0).unwrap();
        assert_eq!(used_z, 0);
        assert_eq!(reserved_z, 1, "the other zone's own open offer, independently scoped");
    }

    #[test]
    fn may_issue_now_is_true_only_within_an_open_offer_or_once_permanently_gruen() {
        let rot = CertAdmission { status: "rot".into(), assigned_ca: None, claim_state: "none".into(), claim_deadline: None, queue_position: None, cert_claim_opt_out: false };
        assert!(!rot.may_issue_now(1000));

        let gelb_queued = CertAdmission { status: "gelb".into(), assigned_ca: None, claim_state: "none".into(), claim_deadline: None, queue_position: Some(3), cert_claim_opt_out: false };
        assert!(!gelb_queued.may_issue_now(1000));

        let offered = CertAdmission {
            status: "gelb".into(),
            assigned_ca: Some("letsencrypt".into()),
            claim_state: "offered".into(),
            claim_deadline: Some(2000),
            queue_position: None,
            cert_claim_opt_out: false,
        };
        assert!(offered.may_issue_now(1000), "within the open window");
        assert!(!offered.may_issue_now(2000), "deadline itself is not still open");
        assert!(!offered.may_issue_now(2001), "past the deadline");

        let lapsed = CertAdmission { status: "gelb".into(), assigned_ca: None, claim_state: "lapsed".into(), claim_deadline: None, queue_position: None, cert_claim_opt_out: false };
        assert!(!lapsed.may_issue_now(1000));

        let gruen = CertAdmission {
            status: "gruen".into(),
            assigned_ca: Some("zerossl".into()),
            claim_state: "none".into(),
            claim_deadline: None,
            queue_position: None,
            cert_claim_opt_out: false,
        };
        assert!(gruen.may_issue_now(1000), "gruen always may-issue -- renewals must never block");
        assert!(gruen.may_issue_now(i64::MAX), "forever, regardless of how much later");
    }

    #[test]
    fn granted_tunnels_are_visible_and_authorized_to_the_grantee() {
        // #29 fix: a grant gives real effect — the grantee sees the tunnel and can
        // obtain its routing token; a non-grantee gets neither.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");
        store.grant("alice", &t.id, "bob").unwrap();

        // Grantee: authorized for the token, and sees it flagged not-owned.
        assert_eq!(
            store.routing_token_if_authorized("bob", &t.id).unwrap(),
            Some(t.routing_token.clone())
        );
        let bob_list = store.list_authorized_for_subject("bob").unwrap();
        assert_eq!(bob_list.len(), 1);
        assert_eq!(bob_list[0].0.id, t.id);
        assert!(!bob_list[0].1, "shared tunnel is not owned by the grantee");

        // Owner: authorized + flagged owned.
        let alice_list = store.list_authorized_for_subject("alice").unwrap();
        assert_eq!(alice_list.len(), 1);
        assert!(alice_list[0].1, "owner flagged as owner");

        // A non-grantee: neither authorized nor able to see it.
        assert_eq!(store.routing_token_if_authorized("carol", &t.id).unwrap(), None);
        assert!(store.list_authorized_for_subject("carol").unwrap().is_empty());
    }

    /// #578: all four expressions of "owner or grantee" answer the same question.
    ///
    /// The rule lived as three byte-identical `SELECT 1 FROM tunnel_grants` copies plus a
    /// set-shaped fourth in `list_authorized_for_subject`. Three are now one helper; the
    /// fourth cannot be, because it filters a list. That leaves a real divergence risk, and
    /// it points the wrong way: `is_authorized` carries the doc comment calling it *the*
    /// authorization gate and has **no production caller at all** — the live gates are
    /// `routing_token_if_authorized` and `hostname_if_authorized`. Someone tightening the
    /// rule would naturally edit the canonical-looking one and change nothing.
    ///
    /// So the matrix is asserted across all four at once, including after a revoke.
    #[test]
    fn every_tunnel_authorization_path_agrees_578() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store
            // A hostname is REQUIRED for this fixture: `hostname_if_authorized` returns
            // `None` both for "not authorized" and for "authorized but no hostname
            // assigned". Without one, that path would report `false` for the owner too and
            // the matrix would compare two different questions.
            .create("alice", "web", Some("share-578.example.org"))
            .unwrap()
            .created()
            .expect("hostname is free in this test");
        store.grant("alice", &t.id, "bob").unwrap();

        // (subject, expected) — carol never appears in any grant.
        let check = |store: &SqliteTunnelStore, subject: &str, expected: bool| {
            assert_eq!(
                store.is_authorized(subject, &t.id).unwrap(),
                expected,
                "is_authorized({subject})"
            );
            assert_eq!(
                store.routing_token_if_authorized(subject, &t.id).unwrap().is_some(),
                expected,
                "routing_token_if_authorized({subject}) -- a LIVE gate"
            );
            assert_eq!(
                store.hostname_if_authorized(subject, &t.id).unwrap().is_some(),
                expected,
                "hostname_if_authorized({subject}) -- the other LIVE gate; this tunnel has a \
                 hostname, so `None` here can only mean 'not authorized'"
            );
            assert_eq!(
                store
                    .list_authorized_for_subject(subject)
                    .unwrap()
                    .iter()
                    .any(|(st, _)| st.id == t.id),
                expected,
                "list_authorized_for_subject({subject}) -- the set-shaped fourth copy"
            );
        };

        check(&store, "alice", true); // owner
        check(&store, "bob", true); // grantee
        check(&store, "carol", false); // stranger

        store.revoke_grant("alice", &t.id, "bob").unwrap();
        check(&store, "bob", false); // revoked -- every path must forget together
        check(&store, "alice", true); // and the owner is untouched by a revoke
    }

    #[test]
    fn tunnel_grants_are_owner_managed_and_gate_authorization() {
        // #29 PP1: only the owner manages grants; is_authorized = owner or grantee.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");

        // Owner is authorized; strangers are not.
        assert!(store.is_authorized("alice", &t.id).unwrap(), "owner authorized");
        assert!(!store.is_authorized("bob", &t.id).unwrap());
        assert!(!store.is_authorized("bob", "no-such-tunnel").unwrap());

        // Only the owner may grant — bob (a stranger) cannot.
        assert!(matches!(
            store.grant("bob", &t.id, "carol"),
            Err(GrantError::NotOwner)
        ));
        assert!(matches!(
            store.list_grants("bob", &t.id),
            Err(GrantError::NotOwner),
        ), "non-owner cannot even enumerate grants");
        // The third sibling: `revoke_grant` had the same `owner_of` prologue as the two
        // above and no test asserting it. The three prologues are near-identical, which is
        // exactly the shape that invites being factored out -- and if this one lost its
        // check, the whole suite would still have gone green while any logged-in subject
        // could strip another owner's grantee of access to a shared tunnel. The property is
        // cheap to state and was the only one of the trio left standing on prose alone.
        store.grant("alice", &t.id, "dave").unwrap();
        assert!(matches!(
            store.revoke_grant("bob", &t.id, "dave"),
            Err(GrantError::NotOwner),
        ), "a non-owner must not be able to revoke someone else's grantee");
        assert!(
            store.is_authorized("dave", &t.id).unwrap(),
            "and the refused revoke must not have taken effect anyway"
        );
        assert!(store.revoke_grant("alice", &t.id, "dave").unwrap(), "the owner still can");

        // Owner grants bob -> bob becomes authorized; carol still is not.
        store.grant("alice", &t.id, "bob").unwrap();
        store.grant("alice", &t.id, "bob").unwrap(); // idempotent
        assert!(store.is_authorized("bob", &t.id).unwrap());
        assert!(!store.is_authorized("carol", &t.id).unwrap());
        assert_eq!(store.list_grants("alice", &t.id).unwrap(), vec!["bob".to_string()]);

        // Owner revokes bob's grant -> no longer authorized.
        assert!(store.revoke_grant("alice", &t.id, "bob").unwrap());
        assert!(!store.is_authorized("bob", &t.id).unwrap());
        assert!(!store.revoke_grant("alice", &t.id, "bob").unwrap(), "second revoke is a no-op");

        // Revoking the tunnel clears its grants (no orphans).
        store.grant("alice", &t.id, "bob").unwrap();
        assert!(store.revoke("alice", &t.id, 1_000).unwrap().is_some());
        assert!(!store.is_authorized("bob", &t.id).unwrap(), "grant gone with the tunnel");
        assert!(!store.is_authorized("alice", &t.id).unwrap(), "owner gone with the tunnel");
    }

    #[test]
    fn tunnel_topology_link_is_owner_scoped_and_reversible() {
        // scimbe's own framing: Agent-Fabric channels build a topology, a tunnel gives
        // Browser-Plane access into it -- set_topology_link/topology_link/
        // tunnels_linked_to_topology are the store side of that association.
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "web", None).unwrap().created().expect("hostname is free in this test");

        assert!(!store.set_topology_link("alice", "no-such-tunnel", Some("topo-1")).unwrap());
        assert!(
            !store.set_topology_link("bob", &t.id, Some("topo-1")).unwrap(),
            "non-owner cannot link someone else's tunnel"
        );
        assert_eq!(store.topology_link("alice", &t.id).unwrap(), None, "not linked yet");

        assert!(store.set_topology_link("alice", &t.id, Some("topo-1")).unwrap());
        assert_eq!(store.topology_link("alice", &t.id).unwrap(), Some("topo-1".to_string()));
        assert_eq!(
            store.topology_link("bob", &t.id).unwrap(),
            None,
            "owner-scoped: a non-owner's lookup of someone else's tunnel sees nothing"
        );

        let linked = store.tunnels_linked_to_topology("alice", "topo-1").unwrap();
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].id, t.id);
        assert!(
            store.tunnels_linked_to_topology("bob", "topo-1").unwrap().is_empty(),
            "owner-scoped: bob's own (empty) tunnel list, never alice's"
        );

        assert!(store.set_topology_link("alice", &t.id, None).unwrap(), "unlink");
        assert_eq!(store.topology_link("alice", &t.id).unwrap(), None);
        assert!(store.tunnels_linked_to_topology("alice", "topo-1").unwrap().is_empty());
    }

    #[test]
    fn rename_is_owner_scoped_trims_and_rejects_blank_or_overlong() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "old-name", None).unwrap().created().expect("hostname is free in this test");

        assert!(
            !store.rename("alice", "no-such-tunnel", "new-name").unwrap(),
            "unknown tunnel id"
        );
        assert!(
            !store.rename("bob", &t.id, "stolen-name").unwrap(),
            "non-owner cannot rename someone else's tunnel"
        );

        assert!(store.rename("alice", &t.id, "  padded-name  ").unwrap(), "owner can rename, trims whitespace");
        let (row, _) = store
            .list_authorized_for_subject("alice")
            .unwrap()
            .into_iter()
            .find(|(row, _)| row.id == t.id)
            .expect("tunnel still present");
        assert_eq!(row.name, "padded-name", "whitespace trimmed, non-owner's rename attempt above had no effect");

        assert!(store.rename("alice", &t.id, "   ").is_err(), "whitespace-only name is rejected, not silently cleared");
        let too_long = "x".repeat(61);
        assert!(store.rename("alice", &t.id, &too_long).is_err(), "over the 60-char cap");
        // Neither rejected attempt above changed the stored name.
        let (row, _) = store
            .list_authorized_for_subject("alice")
            .unwrap()
            .into_iter()
            .find(|(row, _)| row.id == t.id)
            .expect("tunnel still present");
        assert_eq!(row.name, "padded-name", "rejected renames leave the prior name intact");
    }

    #[test]
    fn access_policy_round_trips_owner_scoped_and_resolves_by_token_779() {
        use ct_common::access_window::{AccessPolicy, Slot, WeeklySchedule};
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "shop", Some("shop.example.com")).unwrap().created().expect("hostname is free");
        let bobs = store.create("bob", "bobs", Some("bobs.example.com")).unwrap().created().expect("hostname is free");
        let policy = AccessPolicy {
            expires_at: Some(1_789_084_800),
            schedule: Some(WeeklySchedule {
                tz_offset_minutes: 120,
                slots: vec![Slot { day: 0, start_minute: 540, end_minute: 1020 }],
            }),
        };

        // Nothing set: unrestricted everywhere.
        assert_eq!(store.access_policy("alice", &t.id).unwrap(), None);
        assert_eq!(store.access_policy_for_token(&t.routing_token).unwrap(), None);
        assert!(store.access_policies_by_token().unwrap().is_empty());

        // Owner-scoped writes: a stranger and an unknown id both come back `false`.
        assert!(!store.set_access_policy("bob", &t.id, &policy, 1_000).unwrap(), "non-owner cannot set");
        assert!(!store.set_access_policy("alice", "no-such-id", &policy, 1_000).unwrap(), "unknown id");
        assert_eq!(store.access_policy("alice", &t.id).unwrap(), None, "the refused writes left nothing");

        assert!(store.set_access_policy("alice", &t.id, &policy, 1_000).unwrap());
        assert_eq!(store.access_policy("alice", &t.id).unwrap(), Some(policy.clone()), "round-trips");
        assert_eq!(store.access_policy("bob", &t.id).unwrap(), None, "a non-owner reads nothing");
        assert_eq!(store.access_policy_for_token(&t.routing_token).unwrap(), Some(policy.clone()), "resolves by token");
        assert_eq!(store.access_policy_for_token(&bobs.routing_token).unwrap(), None);
        let batch = store.access_policy_batch("alice", &[t.id.as_str(), bobs.id.as_str()]).unwrap();
        assert_eq!(batch.len(), 1, "only alice's own tunnel, even though bob's id was asked for");
        assert_eq!(batch.get(&t.id), Some(&policy));
        let by_token = store.access_policies_by_token().unwrap();
        assert_eq!(by_token.get(&t.routing_token), Some(&policy));

        // Upsert replaces in place.
        let expiry_only = AccessPolicy { expires_at: Some(42), schedule: None };
        assert!(store.set_access_policy("alice", &t.id, &expiry_only, 2_000).unwrap());
        assert_eq!(store.access_policy("alice", &t.id).unwrap(), Some(expiry_only));

        // Clear: owner-scoped and idempotent.
        assert!(!store.clear_access_policy("bob", &t.id).unwrap(), "non-owner cannot clear");
        assert_eq!(store.access_policy("alice", &t.id).unwrap().map(|p| p.expires_at), Some(Some(42)), "still there");
        assert!(store.clear_access_policy("alice", &t.id).unwrap());
        assert_eq!(store.access_policy("alice", &t.id).unwrap(), None);
        assert!(store.clear_access_policy("alice", &t.id).unwrap(), "clearing an already-clear tunnel is fine");
        assert_eq!(store.access_policy_for_token(&t.routing_token).unwrap(), None);

        // A revoked tunnel's leftover row is inert: never joined by token.
        assert!(store.set_access_policy("alice", &t.id, &policy, 3_000).unwrap());
        assert!(store.revoke("alice", &t.id, 3_001).unwrap().is_some());
        assert_eq!(store.access_policy_for_token(&t.routing_token).unwrap(), None);
        assert!(store.access_policies_by_token().unwrap().is_empty());
    }

    #[test]
    fn set_rest_bridge_mode_is_owner_scoped_validates_and_force_enables_require_login() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "agent-1", None).unwrap().created().expect("hostname is free in this test");

        assert!(
            !store.set_rest_bridge_mode("alice", "no-such-tunnel", "permanent").unwrap(),
            "unknown tunnel id"
        );
        assert!(
            !store.set_rest_bridge_mode("bob", &t.id, "permanent").unwrap(),
            "non-owner cannot flip someone else's tunnel"
        );
        assert!(
            store.set_rest_bridge_mode("alice", &t.id, "sideways").is_err(),
            "garbage mode is rejected, not silently stored"
        );
        assert_eq!(store.rest_bridge_mode("alice", &t.id).unwrap(), Some("off".to_string()), "default is off");
        assert_eq!(store.require_login("alice", &t.id).unwrap(), Some(false), "require_login starts off too");

        assert!(store.set_rest_bridge_mode("alice", &t.id, "permanent").unwrap());
        assert_eq!(store.rest_bridge_mode("alice", &t.id).unwrap(), Some("permanent".to_string()));
        assert_eq!(
            store.require_login("alice", &t.id).unwrap(),
            Some(true),
            "enabling the bridge force-enables the login gate atomically"
        );
        assert_eq!(
            store.rest_bridge_mode("bob", &t.id).unwrap(),
            None,
            "owner-scoped: a non-owner's lookup sees nothing, not even \"off\""
        );

        assert!(store.set_rest_bridge_mode("alice", &t.id, "off").unwrap(), "owner can turn it back off");
        assert_eq!(store.rest_bridge_mode("alice", &t.id).unwrap(), Some("off".to_string()));
        assert_eq!(
            store.require_login("alice", &t.id).unwrap(),
            Some(true),
            "turning the bridge off does NOT silently revert require_login -- that's a separate owner choice"
        );
    }

    #[test]
    fn bridge_grant_is_owner_scoped_and_cleared_when_the_bridge_is_turned_off() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "agent-1", None).unwrap().created().expect("hostname is free in this test");

        assert_eq!(store.bridge_grant("alice", &t.id).unwrap(), None, "nothing stored yet");
        assert!(
            !store.set_bridge_grant("bob", &t.id, "deadbeef").unwrap(),
            "non-owner cannot set someone else's tunnel's grant"
        );
        assert!(!store.set_bridge_grant("alice", "no-such-tunnel", "deadbeef").unwrap(), "unknown tunnel id");

        assert!(store.set_rest_bridge_mode("alice", &t.id, "permanent").unwrap());
        assert!(store.set_bridge_grant("alice", &t.id, "deadbeef").unwrap());
        assert_eq!(store.bridge_grant("alice", &t.id).unwrap(), Some("deadbeef".to_string()));
        assert_eq!(
            store.bridge_grant("bob", &t.id).unwrap(),
            None,
            "owner-scoped: a non-owner's lookup sees nothing"
        );

        assert!(store.set_rest_bridge_mode("alice", &t.id, "off").unwrap());
        assert_eq!(
            store.bridge_grant("alice", &t.id).unwrap(),
            None,
            "turning the bridge off clears the stored grant -- a stale grant left behind \
             would otherwise silently keep the bridge identity admitted"
        );
    }

    #[test]
    fn badge_enable_is_idempotent_owner_scoped_and_revocable_778() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "site", Some("site.example")).unwrap().created().expect("hostname free");
        let bobs = store.create("bob", "bobs", None).unwrap().created().expect("hostname free");

        assert_eq!(store.badge_public_id("alice", &t.id).unwrap(), None, "nothing enabled yet");
        assert_eq!(store.enable_badge("bob", &t.id).unwrap(), None, "non-owner cannot enable a foreign badge");
        assert_eq!(store.enable_badge("alice", "no-such-tunnel").unwrap(), None, "unknown tunnel id");
        assert_eq!(store.badge_lookup("ab".repeat(32).as_str()).unwrap(), None, "no row was written by the refusals");

        let first = store.enable_badge("alice", &t.id).unwrap().expect("owner enables");
        assert_eq!(first.len(), 64, "32 random bytes as lowercase hex");
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{first}");
        assert_ne!(first, t.id, "the public id is neither the tunnel id ...");
        assert_ne!(first, t.routing_token, "... nor the routing token");
        let second = store.enable_badge("alice", &t.id).unwrap().expect("owner enables again");
        assert_eq!(first, second, "idempotent: a second enable keeps the id already pasted into READMEs");
        assert_eq!(store.badge_public_id("alice", &t.id).unwrap(), Some(first.clone()));
        assert_eq!(store.badge_public_id("bob", &t.id).unwrap(), None, "owner-scoped read");
        assert_eq!(
            store.badge_lookup(&first).unwrap(),
            Some(("alice".to_string(), t.id.clone())),
            "the public route resolves the id to (subject, tunnel_id)"
        );
        assert_eq!(
            store.routing_token("alice", &t.id).unwrap().as_deref(),
            Some(t.routing_token.as_str()),
            "... and the owner-scoped token lookup with that pair yields the tunnel's token"
        );

        let other = store.enable_badge("bob", &bobs.id).unwrap().expect("bob enables his own");
        assert_ne!(other, first, "ids are per tunnel");

        assert!(!store.disable_badge("bob", &t.id).unwrap(), "non-owner cannot disable alice's badge");
        assert!(store.badge_lookup(&first).unwrap().is_some(), "still resolves after the refused disable");
        assert!(store.disable_badge("alice", &t.id).unwrap());
        assert!(!store.disable_badge("alice", &t.id).unwrap(), "already gone: nothing deleted");
        assert_eq!(store.badge_lookup(&first).unwrap(), None, "the old id resolves to nothing from now on");
        assert_eq!(store.badge_public_id("alice", &t.id).unwrap(), None);
        let third = store.enable_badge("alice", &t.id).unwrap().expect("re-enable");
        assert_ne!(third, first, "re-enabling after a disable mints a NEW id -- the revoked one stays dead");

        // Revoking the tunnel takes its badge with it.
        assert!(store.revoke("alice", &t.id, 1_700_000_000).unwrap().is_some());
        assert_eq!(store.badge_lookup(&third).unwrap(), None, "no badge outlives its tunnel");
        assert_eq!(store.badge_lookup(&other).unwrap().map(|(s, _)| s), Some("bob".to_string()), "bob's is untouched");
    }

    // ===== #780 share links (begin) =====

    fn minted(m: ShareLinkMint) -> (String, String) {
        match m {
            ShareLinkMint::Minted { link_id, token, .. } => (link_id, token),
            other => panic!("expected a minted link, got {other:?}"),
        }
    }

    #[test]
    fn share_link_mint_is_owner_scoped_needs_a_hostname_and_stores_only_the_hash_780() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example")).unwrap().created().expect("hostname free");
        let bare = store.create("alice", "mesh-only", None).unwrap().created().expect("hostname free");
        let now = 1_700_000_000u64;

        assert_eq!(
            store.mint_share_link("bob", &t.id, None, 3600, false, now).unwrap(),
            ShareLinkMint::NotEligible,
            "non-owner cannot mint for alice's tunnel"
        );
        assert_eq!(
            store.mint_share_link("alice", "no-such-tunnel", None, 3600, false, now).unwrap(),
            ShareLinkMint::NotEligible
        );
        assert_eq!(
            store.mint_share_link("alice", &bare.id, None, 3600, false, now).unwrap(),
            ShareLinkMint::NotEligible,
            "a tunnel without a hostname has nothing to share"
        );
        assert!(store.share_links_for("alice", &t.id).unwrap().is_empty(), "refusals wrote nothing");

        let (link_id, token) = match store.mint_share_link("alice", &t.id, Some(" reviewers "), 3600, false, now).unwrap() {
            ShareLinkMint::Minted { link_id, token, hostname } => {
                assert_eq!(hostname, "demo.example", "the mint names the hostname the link is for");
                (link_id, token)
            }
            other => panic!("expected a minted link, got {other:?}"),
        };
        assert_eq!(link_id.len(), 32, "16 random bytes as hex");
        assert_eq!(token.len(), 43, "32 random bytes as unpadded base64url");
        assert!(token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "{token}");

        let rows = store.share_links_for("alice", &t.id).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.id, link_id);
        assert_eq!(row.hostname, "demo.example");
        assert_eq!(row.label.as_deref(), Some("reviewers"), "label is trimmed");
        assert_eq!(row.expires_at, (now + 3600) as i64);
        assert!(!row.single_use);
        assert_eq!(row.used_at, None);
        assert_eq!(row.revoked_at, None);
        assert!(row.is_active(now as i64));
        assert!(store.share_links_for("bob", &t.id).unwrap().is_empty(), "owner-scoped listing");

        // The plaintext token is nowhere in the database.
        let stored: String = store
            .writer
            .lock_safe()
            .query_row("SELECT token_hash FROM share_links WHERE id = ?1", params![link_id], |r| r.get(0))
            .unwrap();
        assert_ne!(stored, token);
        assert_eq!(stored, share_link_token_hash(&token));
    }

    #[test]
    fn share_link_redeem_checks_hash_hostname_expiry_revocation_and_single_use_780() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example")).unwrap().created().expect("hostname free");
        let _other = store.create("bob", "other", Some("other.example")).unwrap().created().expect("hostname free");
        let now = 1_700_000_000u64;

        // Reusable link: redeems as often as wanted until it expires.
        let (multi_id, multi) = minted(store.mint_share_link("alice", &t.id, None, 3600, false, now).unwrap());
        let first = store.redeem_share_link("demo.example", &multi, now + 1).unwrap().expect("valid");
        assert_eq!(first.link_id, multi_id);
        assert_eq!(first.tunnel_id, t.id);
        assert!(!first.single_use);
        assert_eq!(first.expires_at, now + 3600);
        assert!(store.redeem_share_link("demo.example", &multi, now + 2).unwrap().is_some(), "reusable");
        assert!(store.redeem_share_link("DEMO.example", &multi, now + 2).unwrap().is_some(), "#393: hostname is case-insensitive");
        assert_eq!(
            store.share_links_for("alice", &t.id).unwrap()[0].used_at,
            None,
            "a reusable link never records used_at"
        );

        assert!(store.redeem_share_link("other.example", &multi, now + 1).unwrap().is_none(), "hostname mismatch");
        assert!(store.redeem_share_link("demo.example", "not-a-token", now + 1).unwrap().is_none(), "unknown token");
        assert!(store.redeem_share_link("demo.example", &multi, now + 3600).unwrap().is_none(), "expired at exactly expires_at");
        assert!(store.redeem_share_link("demo.example", &multi, now + 3599).unwrap().is_some(), "still valid one second before");

        // Single-use: exactly one redemption.
        let (once_id, once) = minted(store.mint_share_link("alice", &t.id, Some("once"), 3600, true, now).unwrap());
        let redeemed = store.redeem_share_link("demo.example", &once, now + 10).unwrap().expect("first use");
        assert!(redeemed.single_use);
        assert_eq!(redeemed.link_id, once_id);
        assert!(store.redeem_share_link("demo.example", &once, now + 11).unwrap().is_none(), "second use refused");
        let once_row = store.share_links_for("alice", &t.id).unwrap().into_iter().find(|r| r.id == once_id).unwrap();
        assert_eq!(once_row.used_at, Some((now + 10) as i64));
        assert!(!once_row.is_active((now + 11) as i64));
        assert!(
            store.share_link_active(&once_id, "demo.example", now + 11).unwrap(),
            "the session minted from the one redemption stays honored until the link expires"
        );
        assert!(!store.share_link_active(&once_id, "demo.example", now + 3600).unwrap(), "... and not past it");

        // Revoke: owner-scoped, refuses the token and kills live sessions.
        assert!(!store.revoke_share_link("bob", &t.id, &multi_id, now + 20).unwrap(), "non-owner cannot revoke");
        assert!(!store.revoke_share_link("alice", "other-tunnel", &multi_id, now + 20).unwrap(), "wrong tunnel id");
        assert!(store.redeem_share_link("demo.example", &multi, now + 21).unwrap().is_some(), "still valid after the refused revokes");
        assert!(store.revoke_share_link("alice", &t.id, &multi_id, now + 20).unwrap());
        assert!(!store.revoke_share_link("alice", &t.id, &multi_id, now + 22).unwrap(), "already revoked");
        assert!(store.redeem_share_link("demo.example", &multi, now + 21).unwrap().is_none(), "revoked");
        assert!(!store.share_link_active(&multi_id, "demo.example", now + 21).unwrap(), "revoke ends live sessions");
        let multi_row = store.share_links_for("alice", &t.id).unwrap().into_iter().find(|r| r.id == multi_id).unwrap();
        assert_eq!(multi_row.revoked_at, Some((now + 20) as i64));
        assert!(!store.share_link_active("no-such-link", "demo.example", now).unwrap());
        assert!(!store.share_link_active(&once_id, "other.example", now + 11).unwrap(), "session bound to its hostname");
    }

    #[test]
    fn share_links_are_capped_per_tunnel_deleted_with_it_and_pruned_after_seven_days_780() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example")).unwrap().created().expect("hostname free");
        let u = store.create("alice", "second", Some("second.example")).unwrap().created().expect("hostname free");
        let now = 1_700_000_000u64;

        for _ in 0..MAX_ACTIVE_SHARE_LINKS_PER_TUNNEL {
            minted(store.mint_share_link("alice", &t.id, None, 3600, false, now).unwrap());
        }
        assert_eq!(
            store.mint_share_link("alice", &t.id, None, 3600, false, now).unwrap(),
            ShareLinkMint::TooMany,
            "the 51st active link is refused"
        );
        minted(store.mint_share_link("alice", &u.id, None, 3600, false, now).unwrap());
        // Revoking one frees a slot: the cap counts ACTIVE links only.
        let victim = store.share_links_for("alice", &t.id).unwrap()[0].id.clone();
        assert!(store.revoke_share_link("alice", &t.id, &victim, now).unwrap());
        minted(store.mint_share_link("alice", &t.id, None, 3600, false, now).unwrap());

        // Prune: rows expired or revoked more than 7 days ago go, younger ones stay.
        let (_old_id, _) = minted(store.mint_share_link("alice", &u.id, Some("old"), 60, false, now).unwrap());
        let (young_id, _) = minted(store.mint_share_link("alice", &u.id, Some("young"), 60, false, now + 10).unwrap());
        let later = now + 60 + SHARE_LINK_PRUNE_AFTER_SECS + 5;
        let pruned = store.prune_share_links(later).unwrap();
        assert_eq!(pruned, 2, "the link that expired > 7 days ago and the one revoked > 7 days ago, got {pruned}");
        let remaining: Vec<String> = store.share_links_for("alice", &u.id).unwrap().into_iter().map(|r| r.id).collect();
        assert!(remaining.contains(&young_id), "expired only 5 s short of the prune window: kept");
        assert_eq!(remaining.len(), 2, "the untouched 3600 s link and the young one");

        // Deleted with the tunnel.
        assert!(store.revoke("alice", &t.id, now).unwrap().is_some());
        assert!(store.share_links_for("alice", &t.id).unwrap().is_empty(), "no share link outlives its tunnel");
        assert_eq!(store.share_links_for("alice", &u.id).unwrap().len(), 2, "the other tunnel's links are untouched");
    }

    // ===== #780 share links (end) =====

    #[test]
    fn rest_bridges_for_subject_lists_only_the_owners_own_non_off_tunnels_with_their_mode() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let permanent = store.create("alice", "always-on", None).unwrap().created().expect("hostname free");
        let ephemeral = store.create("alice", "session-only", None).unwrap().created().expect("hostname free");
        let untouched = store.create("alice", "plain-tunnel", None).unwrap().created().expect("hostname free");
        let bobs = store.create("bob", "bobs-agent", None).unwrap().created().expect("hostname free");

        store.set_rest_bridge_mode("alice", &permanent.id, "permanent").unwrap();
        store.set_rest_bridge_mode("alice", &ephemeral.id, "ephemeral").unwrap();
        store.set_rest_bridge_mode("bob", &bobs.id, "permanent").unwrap();
        let _ = &untouched; // stays "off", must not appear below

        let alices = store.rest_bridges_for_subject("alice").unwrap();
        let ids: std::collections::HashMap<String, String> =
            alices.into_iter().map(|(t, mode)| (t.id, mode)).collect();
        assert_eq!(ids.len(), 2, "only alice's two enabled bridges, not her plain tunnel or bob's");
        assert_eq!(ids.get(&permanent.id), Some(&"permanent".to_string()));
        assert_eq!(ids.get(&ephemeral.id), Some(&"ephemeral".to_string()));
        assert!(!ids.contains_key(&untouched.id));
        assert!(!ids.contains_key(&bobs.id), "owner-scoped: bob's bridge never appears in alice's list");
    }

    #[test]
    fn issue_then_redeem_binds_public_key() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        let agent = AgentId("agent-1".into());
        let pubkey = [7u8; 32];

        let bound = store.redeem(&token, &agent, pubkey, 1_000).unwrap();
        assert_eq!(bound, tenant());
        assert_eq!(store.binding(&agent).unwrap(), Some((tenant(), pubkey)));
    }

    #[test]
    fn join_token_is_single_use() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        store.redeem(&token, &AgentId("a1".into()), [1u8; 32], 1_000).unwrap();
        let second = store.redeem(&token, &AgentId("a2".into()), [2u8; 32], 1_000);
        assert!(
            matches!(second, Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed))),
            "second redemption rejected"
        );
    }

    /// #663: a leaked-but-unredeemed join token must stop being exploitable
    /// once it's past its TTL, not stay valid forever. Minted at `now = 1_000`
    /// with the default `JOIN_TOKEN_TTL_SECS` (7 days) means `expires_at =
    /// 1_000 + 604_800`; redeeming one second past that must be refused.
    #[test]
    fn redeem_refuses_a_join_token_past_its_expiry() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        let past_expiry = 1_000 + JOIN_TOKEN_TTL_SECS + 1;
        let result = store.redeem(&token, &AgentId("a".into()), [1u8; 32], past_expiry);
        assert!(
            matches!(result, Err(RedeemError::Enroll(EnrollError::Expired))),
            "an expired join token must be refused: {result:?}"
        );
        assert!(
            store.binding(&AgentId("a".into())).unwrap().is_none(),
            "an expired redemption must not bind the agent"
        );
    }

    /// The flip side of the expiry check: still comfortably inside the TTL
    /// window, redemption proceeds exactly as before this fix.
    #[test]
    fn redeem_succeeds_for_a_join_token_still_within_its_ttl() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        let still_valid = 1_000 + JOIN_TOKEN_TTL_SECS - 1;
        let bound = store.redeem(&token, &AgentId("a".into()), [1u8; 32], still_valid).unwrap();
        assert_eq!(bound, tenant());
    }

    /// #663: an expired token is CONSUMED, not left redeemable on retry --
    /// mirrors `SqliteBootstrap::redeem`'s "consume regardless of freshness"
    /// behavior. Without this, an attacker holding an expired-but-unconsumed
    /// token could keep retrying until an operator's clock/TTL assumption
    /// somehow worked in their favor; with it, one redemption attempt (expired
    /// or not) permanently burns the token.
    #[test]
    fn an_expired_join_token_is_consumed_not_left_retryable() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        let past_expiry = 1_000 + JOIN_TOKEN_TTL_SECS + 1;
        assert!(matches!(
            store.redeem(&token, &AgentId("a".into()), [1u8; 32], past_expiry),
            Err(RedeemError::Enroll(EnrollError::Expired))
        ));
        // A second attempt, even well within what would have been the TTL from
        // this exact `now`, sees the token already consumed -- not "expired"
        // again, "already used".
        assert!(matches!(
            store.redeem(&token, &AgentId("b".into()), [2u8; 32], past_expiry),
            Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed))
        ));
    }

    /// #663: a pre-migration row (`expires_at = 0`, the `ensure_column`
    /// default) must be grandfathered -- never treated as expired, regardless
    /// of how far `now` has moved on. Simulated directly via the raw table
    /// (an `INSERT` with no `expires_at` column, hitting the schema default)
    /// since every real `issue_join_token*` call always writes a real,
    /// positive value from here on.
    #[test]
    fn a_pre_migration_join_token_with_no_expiry_never_expires() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        {
            let conn = store.conn.lock_safe();
            conn.execute(
                "INSERT INTO join_tokens (token, tenant, redeemed) VALUES (?1, ?2, 0)",
                params![&[9u8; 32][..], tenant().0],
            )
            .unwrap();
        }
        let far_future = 1_000 + JOIN_TOKEN_TTL_SECS * 100;
        let bound = store
            .redeem(&JoinToken([9u8; 32]), &AgentId("legacy".into()), [1u8; 32], far_future)
            .unwrap();
        assert_eq!(bound, tenant(), "a legacy expires_at=0 row is never expired");
    }

    /// #663: `prune_redeemed_join_tokens` now also removes unredeemed rows
    /// past their expiry, not just already-redeemed ones (#292's original
    /// scope) -- an expired-but-never-redeemed token is exactly the "leaked,
    /// unbounded lifetime" case this whole column exists to close, so
    /// housekeeping should be able to clear it out too.
    #[test]
    fn prune_redeemed_join_tokens_also_removes_unredeemed_expired_rows_663() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let expired = store.issue_join_token(&tenant(), 1_000).unwrap();
        // Minted much later, so its own `expires_at` lands well after the
        // `past_expiry` moment used below to prune -- the two tokens must
        // land on opposite sides of that line, not share the same expiry.
        let live = store.issue_join_token(&tenant(), 600_000).unwrap();
        let past_expiry = 1_000 + JOIN_TOKEN_TTL_SECS + 1;
        assert_eq!(
            store.prune_redeemed_join_tokens(past_expiry).unwrap(),
            1,
            "exactly the expired, still-unredeemed row is pruned"
        );
        assert!(
            matches!(
                store.redeem(&expired, &AgentId("a".into()), [1u8; 32], past_expiry),
                Err(RedeemError::Enroll(EnrollError::UnknownToken))
            ),
            "the pruned row is gone entirely, not just marked expired"
        );
        assert!(
            store.redeem(&live, &AgentId("b".into()), [2u8; 32], 1_000).is_ok(),
            "an unexpired token survives the same prune call"
        );
    }

    #[test]
    fn issue_join_tokens_mints_distinct_independently_redeemable_tokens() {
        // #145 bulk provisioning (frozen): a batch mint yields N DISTINCT tokens, each redeemable
        // exactly once and independent of the others — "provision N agents" in one call.
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let tokens = store.issue_join_tokens(&tenant(), 5, 1_000).unwrap();
        assert_eq!(tokens.len(), 5, "five tokens minted");

        // All distinct.
        let mut seen = std::collections::HashSet::new();
        for t in &tokens {
            assert!(seen.insert(t.0), "each batch token is distinct");
        }

        // Each is a real, independently single-use token: redeem #0, its replay fails, #1 still works.
        assert!(store.redeem(&tokens[0], &AgentId("a0".into()), [10u8; 32], 1_000).is_ok(), "first token redeems");
        assert!(
            matches!(
                store.redeem(&tokens[0], &AgentId("a0b".into()), [11u8; 32], 1_000),
                Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed))
            ),
            "a batch token is single-use like any other"
        );
        assert!(
            store.redeem(&tokens[1], &AgentId("a1".into()), [12u8; 32], 1_000).is_ok(),
            "a different batch token is unaffected — independent tokens"
        );

        // count = 0 yields no tokens (caller/REST layer decides whether that's an error).
        assert!(store.issue_join_tokens(&tenant(), 0, 1_000).unwrap().is_empty(), "zero count mints nothing");
    }

    #[test]
    fn issue_join_tokens_idempotent_replays_the_same_set_without_reminting() {
        // #145 (Marq): a retried batch mint with the same idempotency key returns the SAME tokens and
        // does NOT mint new ones — so a network blip can't create duplicate identities.
        let store = SqliteEnrollment::open_in_memory().unwrap();

        let first = store.issue_join_tokens_idempotent(&tenant(), 3, "req-abc", 1_000).unwrap();
        assert_eq!(first.len(), 3);

        // Replay with the same key → the exact same tokens, no new mint.
        let replay = store.issue_join_tokens_idempotent(&tenant(), 3, "req-abc", 1_000).unwrap();
        assert_eq!(replay, first, "same idempotency key returns the same token set");

        // A DIFFERENT key mints a fresh, distinct set.
        let other = store.issue_join_tokens_idempotent(&tenant(), 3, "req-xyz", 1_000).unwrap();
        assert!(other.iter().all(|t| !first.contains(t)), "a different key mints distinct tokens");

        // The idempotently-minted tokens are real, single-use join tokens.
        assert!(store.redeem(&first[0], &AgentId("a".into()), [1u8; 32], 1_000).is_ok(), "an idempotent token redeems");
        // Replaying the key again AFTER one was redeemed still returns the same set (idempotency is
        // about issuance, not redemption state).
        let replay2 = store.issue_join_tokens_idempotent(&tenant(), 3, "req-abc", 1_000).unwrap();
        assert_eq!(replay2, first, "replay is stable regardless of downstream redemption");
    }

    #[test]
    fn issue_join_tokens_idempotent_rejects_key_reuse_with_mismatched_params() {
        // #145 idem-conflict: an idempotency key names ONE operation. Reusing it with a different
        // `count` or `tenant` must fail loudly (Conflict) instead of silently returning the original
        // set — otherwise a client key-reuse bug could hand tenant-A's tokens to a tenant-B retry.
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let first = store.issue_join_tokens_idempotent(&tenant(), 3, "req-1", 1_000).unwrap();
        assert_eq!(first.len(), 3);

        // Same key, DIFFERENT count → Conflict, and nothing is re-minted.
        let mismatch_count = store.issue_join_tokens_idempotent(&tenant(), 5, "req-1", 1_000);
        assert!(
            matches!(mismatch_count, Err(IssueBatchError::Conflict)),
            "reusing a key with a different count is a Conflict"
        );

        // Same key, DIFFERENT tenant → Conflict (won't leak tenant()'s tokens to another tenant).
        let mismatch_tenant =
            store.issue_join_tokens_idempotent(&TenantId("other-tenant".into()), 3, "req-1", 1_000);
        assert!(
            matches!(mismatch_tenant, Err(IssueBatchError::Conflict)),
            "reusing a key with a different tenant is a Conflict"
        );

        // The original operation still replays cleanly — a rejected mismatch changed nothing.
        let replay = store.issue_join_tokens_idempotent(&tenant(), 3, "req-1", 1_000).unwrap();
        assert_eq!(replay, first, "the matching retry still returns the original set after conflicts");
    }

    #[test]
    fn prune_redeemed_join_tokens_removes_only_redeemed_rows_292() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let live = store.issue_join_token(&tenant(), 1_000).unwrap();
        let redeemed = store.issue_join_token(&tenant(), 1_000).unwrap();
        store.redeem(&redeemed, &AgentId("a".into()), [1u8; 32], 1_000).unwrap();

        assert_eq!(store.prune_redeemed_join_tokens(1_000).unwrap(), 1, "exactly the redeemed row is pruned");
        // A second prune immediately after finds nothing new to remove.
        assert_eq!(store.prune_redeemed_join_tokens(1_000).unwrap(), 0);
        // Pruning the redeemed row never touched the live, unredeemed one.
        assert!(store.redeem(&live, &AgentId("b".into()), [2u8; 32], 1_000).is_ok(), "the live token still redeems");
    }

    #[test]
    fn prune_batch_issuance_ages_out_old_records_but_spares_recent_and_legacy_292() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        // An "old" record (created_at = 1_000) and a "recent" one (created_at = 9_000).
        store.issue_join_tokens_idempotent(&tenant(), 1, "old-key", 1_000).unwrap();
        store.issue_join_tokens_idempotent(&tenant(), 1, "recent-key", 9_000).unwrap();

        // now=10_000, max_age=5_000 -> cutoff=5_000: "old-key" (1_000) ages out, "recent-key" (9_000) doesn't.
        assert_eq!(store.prune_batch_issuance(10_000, 5_000).unwrap(), 1);
        // The pruned key's *next* use mints fresh (no longer replays the original set) --
        // proven indirectly: re-issuing under the same key with a mismatched count would
        // otherwise Conflict against the old record, but here it succeeds as a fresh mint.
        let after_prune = store.issue_join_tokens_idempotent(&tenant(), 2, "old-key", 10_000);
        assert!(after_prune.is_ok(), "a pruned idempotency key is gone, so reuse mints fresh instead of conflicting");

        // A legacy row (created_at defaults to 0 pre-migration) is never matched, however old.
        store
            .conn
            .lock_safe()
            .execute(
                "INSERT INTO batch_issuance (idem_key, tenant, tokens, created_at) VALUES ('legacy', 'x', X'00', 0)",
                [],
            )
            .unwrap();
        assert_eq!(store.prune_batch_issuance(u64::MAX, 0).unwrap(), 0, "created_at=0 legacy rows are never pruned");
    }

    #[test]
    fn unknown_token_is_rejected() {
        let store = SqliteEnrollment::open_in_memory().unwrap();
        let result = store.redeem(&JoinToken([0u8; 32]), &AgentId("a1".into()), [3u8; 32], 1_000);
        assert!(matches!(
            result,
            Err(RedeemError::Enroll(EnrollError::UnknownToken))
        ));
    }

    #[test]
    fn redeem_with_proof_requires_possession_of_the_bound_key() {
        // #88 SEC88c: a redemption must prove it holds the private key for the
        // public key it binds. A valid signature over the join token binds; a
        // proof made with a different key (i.e. binding a key the caller doesn't
        // control) is rejected with BadProof and does NOT consume the token.
        use ed25519_dalek::{Signer, SigningKey};

        let store = SqliteEnrollment::open_in_memory().unwrap();
        let token = store.issue_join_token(&tenant(), 1_000).unwrap();
        let agent = AgentId("agent-1".into());

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let wrong = SigningKey::from_bytes(&[43u8; 32]);

        // Proof signed by the wrong key -> BadProof, token untouched.
        let forged = wrong.sign(&token.0).to_bytes();
        assert!(
            matches!(
                store.redeem_with_proof(&token, &agent, pubkey, &forged, 1_000),
                Err(RedeemError::Enroll(EnrollError::BadProof))
            ),
            "a proof that doesn't match the bound key is rejected"
        );
        assert!(store.binding(&agent).unwrap().is_none(), "nothing bound on a bad proof");

        // Genuine proof by the bound key -> binds, and the token is now single-use.
        let proof = sk.sign(&token.0).to_bytes();
        assert_eq!(store.redeem_with_proof(&token, &agent, pubkey, &proof, 1_000).unwrap(), tenant());
        assert_eq!(store.binding(&agent).unwrap(), Some((tenant(), pubkey)));
        assert!(
            matches!(
                store.redeem_with_proof(&token, &agent, pubkey, &proof, 1_000),
                Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed))
            ),
            "the token is consumed after a successful proven redemption"
        );
    }

    /// The production requirement: state survives a restart. Issue + redeem
    /// against a file-backed store, drop it (simulating a shutdown), reopen the
    /// same file, and confirm the binding persisted and the token stays consumed.
    #[test]
    fn state_survives_reopen() {
        let path = temp_db_path();
        let agent = AgentId("agent-persist".into());
        let token;
        {
            let store = SqliteEnrollment::open(&path).unwrap();
            token = store.issue_join_token(&tenant(), 1_000).unwrap();
            store.redeem(&token, &agent, [9u8; 32], 1_000).unwrap();
        } // store dropped -> connection closed

        let reopened = SqliteEnrollment::open(&path).unwrap();
        assert_eq!(
            reopened.binding(&agent).unwrap(),
            Some((tenant(), [9u8; 32])),
            "binding persisted across reopen"
        );
        let replay = reopened.redeem(&token, &AgentId("other".into()), [1u8; 32], 1_000);
        assert!(
            matches!(replay, Err(RedeemError::Enroll(EnrollError::TokenAlreadyUsed))),
            "token stays consumed across reopen"
        );

        let _ = std::fs::remove_file(&path);
    }

    fn info() -> TunnelInfo {
        TunnelInfo {
            tenant: TenantId("t".into()),
            agent: AgentId("a".into()),
        }
    }

    #[test]
    fn register_then_lookup() {
        let reg = SqliteRegistry::open_in_memory().unwrap();
        let token = RoutingToken([0x5a; 32]);
        reg.register(&token, &info()).unwrap();
        assert_eq!(reg.lookup(&token).unwrap(), Some(info()));
        assert_eq!(reg.lookup(&RoutingToken([0x11; 32])).unwrap(), None, "unknown token");
    }

    #[test]
    fn unregister_removes_and_reregister_overwrites() {
        let reg = SqliteRegistry::open_in_memory().unwrap();
        let token = RoutingToken([0x5a; 32]);
        reg.register(&token, &info()).unwrap();
        reg.unregister(&token).unwrap();
        assert_eq!(reg.lookup(&token).unwrap(), None);
        reg.unregister(&token).unwrap(); // idempotent

        reg.register(&token, &info()).unwrap();
        let other = TunnelInfo {
            tenant: TenantId("t2".into()),
            agent: AgentId("a2".into()),
        };
        reg.register(&token, &other).unwrap();
        assert_eq!(reg.lookup(&token).unwrap(), Some(other), "re-register overwrites");
    }

    #[test]
    fn registry_state_survives_reopen() {
        let path = temp_db_path();
        let token = RoutingToken([0x7c; 32]);
        {
            let reg = SqliteRegistry::open(&path).unwrap();
            reg.register(&token, &info()).unwrap();
        }
        let reopened = SqliteRegistry::open(&path).unwrap();
        assert_eq!(
            reopened.lookup(&token).unwrap(),
            Some(info()),
            "registration persisted across reopen"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ledger_open_credit_debit() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        assert_eq!(ledger.balance(&acct).unwrap(), 0, "new account starts empty");
        assert_eq!(ledger.credit(&acct, 100).unwrap(), 100);
        assert_eq!(ledger.credit(&acct, 50).unwrap(), 150, "top-ups accumulate");
        assert_eq!(ledger.debit(&acct, 30).unwrap(), 120);
        assert_eq!(ledger.balance(&acct).unwrap(), 120);
    }

    #[test]
    fn debit_beyond_balance_is_refused_without_mutation() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 10).unwrap();
        let refused = ledger.debit(&acct, 25);
        assert!(matches!(
            refused,
            Err(LedgerOpError::Ledger(LedgerError::InsufficientCredit { balance: 10, requested: 25 }))
        ));
        assert_eq!(ledger.balance(&acct).unwrap(), 10, "balance intact");
    }

    /// ADR-0025 (admin console): fail-first proof that `debit` — the credit-gated
    /// token-issuance admission path (`billing.rs`'s own doc: "the economic gate on
    /// tunnel creation") — actually refuses a blocked account, and does so BEFORE
    /// the balance check (a funded-but-blocked account gets `AccountBlocked`, not a
    /// misleading `InsufficientCredit`), with no mutation on refusal.
    #[test]
    fn debit_refuses_a_blocked_account_regardless_of_balance() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 100).unwrap();
        ledger.set_blocked(&acct, true).unwrap();
        assert!(
            matches!(ledger.debit(&acct, 1), Err(LedgerOpError::Ledger(LedgerError::AccountBlocked))),
            "a blocked account's debit must be refused even though it can afford it"
        );
        assert_eq!(ledger.balance(&acct).unwrap(), 100, "the refused debit left the balance intact");
    }

    /// Same admission gate, the idempotency-key-carrying sibling call site
    /// (`debit_and_record_issuance`, used by every issuance call that supplies a
    /// retry key).
    #[test]
    fn debit_and_record_issuance_refuses_a_blocked_account() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 100).unwrap();
        ledger.set_blocked(&acct, true).unwrap();
        let err = ledger.debit_and_record_issuance(&acct, 1, &[0x22u8; 32], &[0x33u8; 32], 1_000);
        assert!(matches!(err, Err(LedgerOpError::Ledger(LedgerError::AccountBlocked))));
        assert_eq!(ledger.issuance_for_key(&acct, &[0x22u8; 32]).unwrap(), None, "no issuance was recorded");
    }

    #[test]
    fn unblocking_an_account_restores_its_debit_capability() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 10).unwrap();
        ledger.set_blocked(&acct, true).unwrap();
        assert!(ledger.debit(&acct, 1).is_err(), "blocked: refused");
        ledger.set_blocked(&acct, false).unwrap();
        assert_eq!(ledger.debit(&acct, 1).unwrap(), 9, "unblocked: same ledger, now succeeds");
    }

    #[test]
    fn revoke_clears_hostname_keyed_gate_state_so_a_new_owner_inherits_nothing() {
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let host = "shop.example.org";
        let t = tunnels.create("alice", "shop", Some(host)).unwrap().created().unwrap();
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "friend@example.com", 1).unwrap());
        assert!(tunnels.record_access_request(host, "visitor@example.com", "hi", 1).unwrap());
        let policy = ct_common::access_window::AccessPolicy { expires_at: Some(99), schedule: None };
        assert!(tunnels.set_access_policy("alice", &t.id, &policy, 1).unwrap());

        assert!(tunnels.revoke("alice", &t.id, 2).unwrap().is_some());
        assert!(tunnels.access_policy("alice", &t.id).unwrap().is_none());

        // Another account claims the freed hostname and gates it.
        let t2 = tunnels.create("mallory", "shop", Some(host)).unwrap().created().expect("hostname was freed");
        assert!(tunnels.set_require_login("mallory", &t2.id, true).unwrap());
        assert!(!tunnels.email_allowed_for_hostname(host, "friend@example.com").unwrap(), "old allow-list is gone");
        assert_eq!(tunnels.login_allowlist_list("mallory", &t2.id).unwrap(), Some(vec![]));
        assert_eq!(tunnels.pending_access_requests("mallory", &t2.id).unwrap().map(|v| v.len()), Some(0));
    }

    #[test]
    fn access_requests_are_keyed_on_the_canonical_hostname() {
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let t = tunnels.create("alice", "shop", Some("shop.example.org")).unwrap().created().unwrap();
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        for variant in ["shop.example.org", "SHOP.example.org", "Shop.Example.Org."] {
            assert!(tunnels.record_access_request(variant, "v@example.com", "", 1).unwrap());
        }
        assert_eq!(
            tunnels.pending_access_requests("alice", &t.id).unwrap().map(|v| v.len()),
            Some(1),
            "case/trailing-dot variants collapse into one row (and one cap budget)"
        );
    }

    #[test]
    fn deleting_a_blocked_account_keeps_it_blocked() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let blocked = ledger.account_for_subject("bad").unwrap();
        ledger.set_blocked(&blocked, true).unwrap();
        ledger.delete_account_for_subject("bad").unwrap();
        let again = ledger.account_for_subject("bad").unwrap();
        assert_eq!(again, blocked, "same account row, not a fresh one");
        assert!(ledger.is_blocked(&again).unwrap(), "the block survives deletion + re-login");

        let fine = ledger.account_for_subject("ok").unwrap();
        ledger.delete_account_for_subject("ok").unwrap();
        assert_ne!(ledger.account_for_subject("ok").unwrap(), fine, "an unblocked account is really removed");
    }

    #[test]
    fn is_blocked_defaults_false_for_a_never_blocked_account() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        assert!(!ledger.is_blocked(&acct).unwrap());
    }

    /// ADR-0025 admin console: `GET /admin-ui/accounts`'s data source must
    /// actually reflect every OTHER admin action's real effect (credit,
    /// block, max-tunnels), not a stale/derived snapshot -- proven by mutating
    /// via the same real methods those admin routes call, then reading back
    /// through `list_accounts` alone.
    #[test]
    fn list_accounts_reports_every_subjects_real_balance_block_and_quota_state() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let alice = ledger.account_for_subject("kc-alice").unwrap();
        let bob = ledger.account_for_subject("kc-bob").unwrap();
        ledger.credit(&alice, 500).unwrap();
        ledger.set_max_tunnels(&alice, 5).unwrap();
        ledger.set_blocked(&bob, true).unwrap();

        let rows = ledger.list_accounts().unwrap();
        assert_eq!(rows.len(), 2, "both subjects that have ever logged in appear");

        let alice_row = rows.iter().find(|r| r.subject == "kc-alice").expect("alice present");
        assert_eq!(alice_row.balance, 500);
        assert_eq!(alice_row.max_tunnels, 5);
        assert!(!alice_row.blocked);
        assert_eq!(alice_row.account_hex.len(), 64, "32-byte account id, hex-encoded");

        let bob_row = rows.iter().find(|r| r.subject == "kc-bob").expect("bob present");
        assert!(bob_row.blocked);
        assert_eq!(bob_row.balance, 0);
        assert_ne!(alice_row.account_hex, bob_row.account_hex, "distinct accounts, distinct ids");
    }

    #[test]
    fn list_accounts_is_empty_when_no_subject_has_ever_logged_in() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(ledger.list_accounts().unwrap().is_empty());
    }

    /// The ledger half of an admin-triggered account deletion
    /// (`portal_api::admin_ui_delete_account`): the account row and its subject
    /// mapping are both actually gone, not merely zeroed -- proven by
    /// `account_for_subject` minting a FRESH (different) account id afterward,
    /// which only happens when no `account_subjects` row remains.
    #[test]
    fn delete_account_for_subject_removes_the_row_so_a_later_login_gets_a_fresh_account() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let original = ledger.account_for_subject("kc-gone").unwrap();
        ledger.credit(&original, 42).unwrap();

        ledger.delete_account_for_subject("kc-gone").unwrap();

        let recreated = ledger.account_for_subject("kc-gone").unwrap();
        assert_ne!(recreated.0, original.0, "a fresh account id was minted -- the old row is really gone");
        assert_eq!(ledger.balance(&recreated).unwrap(), 0, "the fresh account starts at zero, not the old balance");
    }

    #[test]
    fn delete_account_for_subject_is_a_no_op_for_a_subject_with_no_account() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(ledger.delete_account_for_subject("kc-never-logged-in").is_ok());
    }

    #[test]
    fn debit_and_record_issuance_is_replayed_from_the_idempotency_key_without_a_second_debit_272() {
        // #272: a caller retrying after a lost response (the debit committed, but the
        // token never reached them) must get back the SAME token, not be charged again.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 10).unwrap();
        let key = [0x11u8; 32];
        let token = [0xAAu8; 32];

        assert_eq!(ledger.issuance_for_key(&acct, &key).unwrap(), None, "nothing recorded yet");
        let bal = ledger.debit_and_record_issuance(&acct, 3, &key, &token, 1_000).unwrap();
        assert_eq!(bal, 7, "debited once");
        assert_eq!(ledger.balance(&acct).unwrap(), 7);

        // The "retry": same key looked up first, exactly what the HTTP handler does.
        assert_eq!(ledger.issuance_for_key(&acct, &key).unwrap(), Some(token), "the same token comes back");
        assert_eq!(ledger.balance(&acct).unwrap(), 7, "looking it up never debits");

        // A genuinely NEW purchase (different key) still debits normally.
        let key2 = [0x22u8; 32];
        let token2 = [0xBBu8; 32];
        ledger.debit_and_record_issuance(&acct, 2, &key2, &token2, 1_001).unwrap();
        assert_eq!(ledger.balance(&acct).unwrap(), 5, "a different key debits again");
        assert_eq!(ledger.issuance_for_key(&acct, &key2).unwrap(), Some(token2));
    }

    #[test]
    fn issuance_for_key_is_scoped_per_account_and_a_cross_account_reuse_is_refused_440() {
        // #440: idempotency_key is free-form client input with no global-uniqueness
        // guarantee -- account B must never get back account A's token for a key
        // collision, and the insert path must refuse rather than silently letting
        // B's own (later) call land under a foreign key.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct_a = ledger.open_account().unwrap();
        let acct_b = ledger.open_account().unwrap();
        ledger.credit(&acct_a, 10).unwrap();
        ledger.credit(&acct_b, 10).unwrap();
        let key = [0x99u8; 32];
        let token_a = [0xAAu8; 32];

        ledger.debit_and_record_issuance(&acct_a, 3, &key, &token_a, 1_000).unwrap();

        // B's lookup under the SAME key must find nothing -- not A's token.
        assert_eq!(
            ledger.issuance_for_key(&acct_b, &key).unwrap(),
            None,
            "B must never see A's issuance for a colliding key"
        );
        assert_eq!(ledger.balance(&acct_b).unwrap(), 10, "B untouched by A's issuance");

        // B then tries to record its own issuance under the same (globally-unique) key
        // -- refused with a distinct error, not silently overwriting A's row or
        // debiting B for nothing.
        let token_b = [0xBBu8; 32];
        let result = ledger.debit_and_record_issuance(&acct_b, 4, &key, &token_b, 1_001);
        assert!(
            matches!(result, Err(LedgerOpError::Ledger(LedgerError::IdempotencyKeyReused))),
            "got {result:?}"
        );
        assert_eq!(ledger.balance(&acct_b).unwrap(), 10, "refused issuance must not debit B");

        // A's own original issuance is untouched throughout.
        assert_eq!(ledger.issuance_for_key(&acct_a, &key).unwrap(), Some(token_a));
        assert_eq!(ledger.balance(&acct_a).unwrap(), 7);
    }

    #[test]
    fn issue_idempotent_replays_the_stored_token_without_a_second_debit_399() {
        // #399: lookup + debit + record are one transaction, so a same-key second call
        // (what a racing duplicate request becomes) returns the FIRST token, debits
        // nothing more, and is not an IdempotencyKeyReused.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.account_for_subject("alice").unwrap();
        ledger.credit(&acct, 10).unwrap();
        let key = [0x55u8; 32];
        let first = ledger.issue_idempotent(&acct, 3, &key, &[0x01u8; 32], 1_000).unwrap();
        assert_eq!(first, [0x01u8; 32]);
        let second = ledger.issue_idempotent(&acct, 3, &key, &[0x02u8; 32], 1_001).unwrap();
        assert_eq!(second, [0x01u8; 32], "the stored token is replayed, not the fresh candidate");
        assert_eq!(ledger.balance(&acct).unwrap(), 7, "debited exactly once");
        // A different account using the same key is still the #440 conflict.
        let other = ledger.account_for_subject("bob").unwrap();
        ledger.credit(&other, 10).unwrap();
        let err = ledger.issue_idempotent(&other, 3, &key, &[0x03u8; 32], 1_002);
        assert!(matches!(err, Err(LedgerOpError::Ledger(LedgerError::IdempotencyKeyReused))));
        assert_eq!(ledger.balance(&other).unwrap(), 10, "the refused cross-account reuse debits nothing");
    }

    #[test]
    fn debit_and_record_issuance_leaves_no_issuance_row_on_insufficient_credit_272() {
        // The debit and the issuance record are one transaction -- a refused debit must
        // not leave a dangling issuance row a later retry could incorrectly match.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 1).unwrap();
        let key = [0x33u8; 32];
        let token = [0xCCu8; 32];

        let refused = ledger.debit_and_record_issuance(&acct, 5, &key, &token, 2_000);
        assert!(matches!(
            refused,
            Err(LedgerOpError::Ledger(LedgerError::InsufficientCredit { balance: 1, requested: 5 }))
        ));
        assert_eq!(ledger.balance(&acct).unwrap(), 1, "balance untouched");
        assert_eq!(ledger.issuance_for_key(&acct, &key).unwrap(), None, "no issuance recorded for the refused debit");
    }

    #[test]
    fn unknown_account_errors() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let ghost = AccountId([9u8; 32]);
        assert!(matches!(
            ledger.balance(&ghost),
            Err(LedgerOpError::Ledger(LedgerError::UnknownAccount))
        ));
        assert!(matches!(
            ledger.debit(&ghost, 1),
            Err(LedgerOpError::Ledger(LedgerError::UnknownAccount))
        ));
    }

    #[test]
    fn payment_confirmation_is_idempotent() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        let payment = ledger.create_intent(&acct, 100).unwrap();

        assert_eq!(ledger.confirm_payment(&payment).unwrap(), 100);
        assert!(
            matches!(
                ledger.confirm_payment(&payment),
                Err(PaymentOpError::Payment(PaymentError::AlreadyConfirmed))
            ),
            "second confirmation rejected"
        );
        assert_eq!(ledger.balance(&acct).unwrap(), 100, "credited exactly once");
    }

    #[test]
    fn create_intent_rejects_credits_above_i64_max() {
        // #83: a credits value above i64::MAX would wrap negative in SQLite and, on
        // confirmation, corrupt the balance (e.g. 0 -> ~u64::MAX). Reject at creation.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();

        assert!(
            ledger.create_intent(&acct, u64::MAX).is_err(),
            "an over-i64::MAX top-up is rejected, not stored as a negative credits row"
        );
        assert!(
            ledger.create_intent(&acct, (i64::MAX as u64) + 1).is_err(),
            "just above i64::MAX is rejected"
        );
        assert_eq!(ledger.balance(&acct).unwrap(), 0, "no intent created, balance untouched");

        // The boundary value i64::MAX is accepted and confirms to the exact amount —
        // no wrap, no corruption.
        let big = ledger.create_intent(&acct, i64::MAX as u64).unwrap();
        assert_eq!(
            ledger.confirm_payment(&big).unwrap(),
            i64::MAX as u64,
            "the maximum valid top-up credits the exact amount"
        );
        assert_eq!(ledger.balance(&acct).unwrap(), i64::MAX as u64);
    }

    #[test]
    fn credit_rejects_amount_above_i64_max_604() {
        // #604: `credit()` had no guard of its own -- only `create_intent` (the one
        // production entry point) had the #83 check. A direct `credit()` call with an
        // over-i64::MAX amount used to wrap NEGATIVE and silently DECREASE the balance
        // instead of erroring.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = ledger.open_account().unwrap();
        ledger.credit(&acct, 100).unwrap();

        assert!(
            matches!(
                ledger.credit(&acct, u64::MAX),
                Err(LedgerOpError::Ledger(LedgerError::CreditAmountTooLarge { amount: u64::MAX }))
            ),
            "an over-i64::MAX credit is rejected with the typed error, not silently wrapped"
        );
        assert_eq!(ledger.balance(&acct).unwrap(), 100, "the balance must be untouched, not decreased");

        assert!(ledger.credit(&acct, (i64::MAX as u64) + 1).is_err(), "just above i64::MAX is rejected");
        assert_eq!(ledger.balance(&acct).unwrap(), 100);

        // The boundary value i64::MAX is still accepted (matches create_intent's own
        // boundary, and doesn't overflow the saturating_add against a small existing balance).
        assert_eq!(ledger.credit(&acct, i64::MAX as u64).unwrap(), i64::MAX as u64);
    }

    /// Production requirement: billing state survives a restart. Open + credit +
    /// confirm against a file-backed ledger, drop it, reopen, and confirm the
    /// balance persisted and the payment stays confirmed (no double-credit).
    #[test]
    fn ledger_state_survives_reopen() {
        let path = temp_db_path();
        let acct;
        let payment;
        {
            let ledger = SqliteLedger::open(&path).unwrap();
            acct = ledger.open_account().unwrap();
            ledger.credit(&acct, 5).unwrap();
            payment = ledger.create_intent(&acct, 3).unwrap();
            ledger.confirm_payment(&payment).unwrap(); // balance -> 8
        }
        let reopened = SqliteLedger::open(&path).unwrap();
        assert_eq!(reopened.balance(&acct).unwrap(), 8, "balance persisted across reopen");
        assert!(
            matches!(
                reopened.confirm_payment(&payment),
                Err(PaymentOpError::Payment(PaymentError::AlreadyConfirmed))
            ),
            "payment stays confirmed across reopen (no double-credit)"
        );
        assert_eq!(reopened.balance(&acct).unwrap(), 8, "no double-credit after reopen");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn account_for_subject_is_idempotent() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let a1 = ledger.account_for_subject("keycloak-sub-1").unwrap();
        let a2 = ledger.account_for_subject("keycloak-sub-1").unwrap();
        assert_eq!(a1, a2, "same subject maps to the same account");
        let b = ledger.account_for_subject("keycloak-sub-2").unwrap();
        assert_ne!(a1, b, "distinct subjects get distinct accounts");
        // The bound account is a real, usable account.
        ledger.credit(&a1, 10).unwrap();
        assert_eq!(ledger.balance(&a1).unwrap(), 10);
    }

    #[test]
    fn device_cap_refuses_a_third_distinct_account_on_the_same_fingerprint() {
        // Anti-abuse (repeat free-account creation): `ct-agent signup` reports a
        // device+user fingerprint; the 3rd DISTINCT account on the same hash is
        // refused once the cap (2, in this test) is already met.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let fp = Some("deadbeef-fingerprint");
        ledger.account_for_subject_with_device_cap("subj-a", fp, 2).unwrap();
        ledger.account_for_subject_with_device_cap("subj-b", fp, 2).unwrap();
        let err = ledger
            .account_for_subject_with_device_cap("subj-c", fp, 2)
            .expect_err("a 3rd distinct account on a cap-2 fingerprint must be refused");
        assert!(
            matches!(err, LedgerOpError::Ledger(LedgerError::DeviceLimitExceeded)),
            "wrong error variant: {err:?}"
        );
    }

    #[test]
    fn device_cap_never_blocks_a_returning_subject() {
        // The cap only gates the creation of a brand-new account -- a subject that
        // already has one (even sharing a fingerprint already at its cap) is never
        // refused by a later call, e.g. `ct-agent signup` invoked again for a
        // second tunnel.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let fp = Some("shared-machine-fingerprint");
        let a1 = ledger.account_for_subject_with_device_cap("subj-a", fp, 1).unwrap();
        // Cap is already 1/1 for this fingerprint -- a fresh subject would be refused...
        assert!(matches!(
            ledger.account_for_subject_with_device_cap("subj-b", fp, 1),
            Err(LedgerOpError::Ledger(LedgerError::DeviceLimitExceeded))
        ));
        // ...but subj-a itself is unaffected, returns the same account, no error.
        let a1_again = ledger.account_for_subject_with_device_cap("subj-a", fp, 1).unwrap();
        assert_eq!(a1, a1_again);
    }

    #[test]
    fn device_cap_skips_the_check_entirely_without_a_fingerprint_or_cap() {
        // No fingerprint reported (any caller that isn't `ct-agent signup`, e.g. the
        // portal browser's `create_tunnel`) or `cap == 0` (not configured): behaves
        // exactly like the plain, uncapped `account_for_subject` -- unlimited
        // distinct accounts, fail-open by design.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        for i in 0..5 {
            ledger
                .account_for_subject_with_device_cap(&format!("subj-{i}"), None, 2)
                .unwrap();
        }
        let fp = Some("cap-disabled-fingerprint");
        for i in 0..5 {
            ledger
                .account_for_subject_with_device_cap(&format!("subj-cap0-{i}"), fp, 0)
                .unwrap();
        }
    }

    #[test]
    fn clear_device_fingerprint_frees_a_slot_without_touching_siblings() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let fp = Some("reset-me-fingerprint");
        let a1 = ledger.account_for_subject_with_device_cap("subj-a", fp, 2).unwrap();
        let a2 = ledger.account_for_subject_with_device_cap("subj-b", fp, 2).unwrap();
        // Cap is 2/2 -- a 3rd is refused.
        assert!(ledger.account_for_subject_with_device_cap("subj-c", fp, 2).is_err());
        // Clearing subj-a's fingerprint frees exactly one slot.
        ledger.clear_device_fingerprint(&a1).unwrap();
        ledger.account_for_subject_with_device_cap("subj-c", fp, 2).unwrap();
        // subj-b's own fingerprint is untouched by clearing subj-a's.
        let rows = ledger.list_accounts().unwrap();
        let b_row = rows.iter().find(|r| r.subject == "subj-b").unwrap();
        assert_eq!(b_row.device_fingerprint.as_deref(), Some("reset-me-fingerprint"));
        let a_row = rows.iter().find(|r| r.subject == "subj-a").unwrap();
        assert_eq!(a_row.device_fingerprint, None);
        let _ = a2;
    }

    #[test]
    fn plan_defaults_to_free_and_is_set_per_account_only() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let a1 = ledger.account_for_subject("plan-a").unwrap();
        let a2 = ledger.account_for_subject("plan-b").unwrap();
        assert_eq!(ledger.plan_for(&a1).unwrap(), None, "Free by default");
        ledger.set_plan(&a1, Some("pro")).unwrap();
        assert_eq!(ledger.plan_for(&a1).unwrap().as_deref(), Some("pro"));
        assert_eq!(ledger.plan_for(&a2).unwrap(), None, "a sibling account is untouched");
        ledger.set_plan(&a1, None).unwrap();
        assert_eq!(ledger.plan_for(&a1).unwrap(), None, "clearing back to Free");
    }

    #[test]
    fn has_paid_accounts_is_true_only_once_someone_actually_has_a_plan() {
        // Paid-tier alerting's qualifier (StatusResp::has_paid_accounts).
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(!ledger.has_paid_accounts().unwrap(), "no accounts at all yet");
        let free_account = ledger.account_for_subject("free-only").unwrap();
        assert!(!ledger.has_paid_accounts().unwrap(), "a Free account alone doesn't count");
        let paid_account = ledger.account_for_subject("paid-user").unwrap();
        ledger.set_plan(&paid_account, Some("starter")).unwrap();
        assert!(ledger.has_paid_accounts().unwrap(), "one paid account is enough");
        ledger.set_plan(&paid_account, None).unwrap();
        assert!(!ledger.has_paid_accounts().unwrap(), "clearing the only paid plan flips it back");
        let _ = free_account;
    }

    #[test]
    fn max_tunnels_defaults_to_one_and_is_raised_per_account_only() {
        // #214 multi-tunnel entitlement: every account starts at the Standard
        // tier's default of 1 (unchanged behavior for everyone who never gets
        // raised); raising it targets ONLY the specified account -- a sibling
        // account's own limit is untouched.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let a1 = ledger.account_for_subject("remote-maintainer").unwrap();
        let a2 = ledger.account_for_subject("someone-else").unwrap();
        assert_eq!(ledger.max_tunnels(&a1).unwrap(), 1, "default is 1, the Standard tier");
        assert_eq!(ledger.max_tunnels(&a2).unwrap(), 1);

        ledger.set_max_tunnels(&a1, 5).unwrap();
        assert_eq!(ledger.max_tunnels(&a1).unwrap(), 5, "raised for the specified account");
        assert_eq!(ledger.max_tunnels(&a2).unwrap(), 1, "a different account's limit is untouched");
    }

    #[test]
    fn max_channels_defaults_to_100_and_is_raised_per_account_only() {
        // #113-ui-limits: same shape as max_tunnels, but channels had NO cap at
        // all before this -- default 100 (not 1) since the Standard tier's own
        // channel entitlement is meant to be generous, unlike the single-tunnel
        // default.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let a1 = ledger.account_for_subject("remote-maintainer").unwrap();
        let a2 = ledger.account_for_subject("someone-else").unwrap();
        assert_eq!(ledger.max_channels(&a1).unwrap(), 100, "default is 100, the Standard tier");
        assert_eq!(ledger.max_channels(&a2).unwrap(), 100);

        ledger.set_max_channels(&a1, 5).unwrap();
        assert_eq!(ledger.max_channels(&a1).unwrap(), 5, "raised (or lowered) for the specified account");
        assert_eq!(ledger.max_channels(&a2).unwrap(), 100, "a different account's limit is untouched");
    }

    #[test]
    fn subject_account_survives_reopen() {
        let path = temp_db_path();
        let acct;
        {
            let ledger = SqliteLedger::open(&path).unwrap();
            acct = ledger.account_for_subject("sub-persist").unwrap();
            ledger.credit(&acct, 7).unwrap();
        }
        let reopened = SqliteLedger::open(&path).unwrap();
        assert_eq!(
            reopened.account_for_subject("sub-persist").unwrap(),
            acct,
            "subject maps to the same account after reopen"
        );
        assert_eq!(reopened.balance(&acct).unwrap(), 7);
        let _ = std::fs::remove_file(&path);
    }

    // --- #72 AF2d: agent-held channel registry ---

    #[test]
    fn channel_register_lookup_and_owner_scoped_membership() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let op = [0x22u8; 32];
        let member = [0x33u8; 32];

        // Alice registers a channel with its operator PUBLIC key; the edge lookup
        // resolves it, and the owner is recorded.
        assert!(s.register_channel(&ch, &op, "alice").unwrap());
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op));
        assert_eq!(s.channel_owner(&ch).unwrap(), Some("alice".to_string()));
        assert_eq!(s.operator_pubkey(&ChannelId([0x99; 32])).unwrap(), None);

        // Non-owner cannot re-key the channel or manage its members.
        assert!(!s.register_channel(&ch, &[0xAAu8; 32], "mallory").unwrap());
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op), "operator key unchanged");
        assert!(!s.add_member(&ch, "mallory", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap());
        assert!(!s.is_member(&ch, &member).unwrap());

        // Owner adds a member (idempotent), then removes it (idempotent).
        assert!(s.add_member(&ch, "alice", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap());
        assert!(s.add_member(&ch, "alice", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap(), "add is idempotent");
        assert!(s.is_member(&ch, &member).unwrap());
        assert!(s.remove_member(&ch, "alice", &member).unwrap());
        assert!(s.remove_member(&ch, "alice", &member).unwrap(), "remove is idempotent");
        assert!(!s.is_member(&ch, &member).unwrap());

        // #747: the owner can NOT silently re-key their own channel through this
        // path any more (it used to INSERT OR REPLACE) -- refused, key unchanged.
        // Rotation needs register_channel_if_under_owned_limit(.., allow_rekey=true).
        assert!(!s.register_channel(&ch, &[0x44u8; 32], "alice").unwrap());
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op), "operator key unchanged (#747)");
        // The same-key re-run stays idempotent.
        assert!(s.register_channel(&ch, &op, "alice").unwrap());
    }

    #[test]
    fn register_channel_if_under_owned_limit_enforces_the_cap_atomically_and_never_blocks_a_re_key() {
        // #113-ui-limits: channels had no cap at all before this. Three things this
        // must get right: (1) the Nth-plus-1 NEW channel is refused once `owner`
        // already owns `max`, (2) re-registering a channel the SAME owner already
        // owns is NEVER blocked by the limit -- only genuinely new channels count
        // against it (#747: a re-key now needs the explicit `allow_rekey` flag, but
        // the flagged re-key is still not a new channel), (3) a different owner's
        // count is untouched.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let op = [0x77u8; 32];

        // Fill alice up to a limit of 2.
        let ch1 = ChannelId([0x01; 32]);
        let ch2 = ChannelId([0x02; 32]);
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch1, &op, "alice", 2, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch2, &op, "alice", 2, false).unwrap(),
            RegisterChannelOutcome::Registered
        );

        // A third NEW channel is refused -- alice already owns 2, the limit.
        let ch3 = ChannelId([0x03; 32]);
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch3, &op, "alice", 2, false).unwrap(),
            RegisterChannelOutcome::OverLimit
        );
        assert_eq!(s.operator_pubkey(&ch3).unwrap(), None, "refused, never created");

        // #747: re-registering an ALREADY-OWNED channel with a DIFFERENT operator is
        // refused without the flag (it used to silently INSERT OR REPLACE), and the
        // refusal is about the mismatch, not the cap -- nothing is written.
        let new_op = [0x88u8; 32];
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch1, &new_op, "alice", 2, false).unwrap(),
            RegisterChannelOutcome::OperatorMismatch,
            "a different operator without allow_rekey is refused (#747)"
        );
        assert_eq!(s.operator_pubkey(&ch1).unwrap(), Some(op), "operator key unchanged (#747)");
        // With the flag the rotation goes through even though alice is at the cap:
        // a re-key is not a NEW channel, so the limit doesn't apply.
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch1, &new_op, "alice", 2, true).unwrap(),
            RegisterChannelOutcome::Rekeyed { previous: op },
            "an explicit re-key of an owned channel is never blocked by the limit"
        );
        assert_eq!(s.operator_pubkey(&ch1).unwrap(), Some(new_op));

        // Owned-by-another still refused the same way as plain register_channel,
        // regardless of the (irrelevant, since it's refused first) limit.
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch1, &op, "mallory", 100, false).unwrap(),
            RegisterChannelOutcome::OwnedByAnother
        );

        // A different owner's own count is untouched by alice's limit/usage.
        let ch4 = ChannelId([0x04; 32]);
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch4, &op, "carol", 1, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
    }

    #[test]
    fn register_channel_if_under_owned_limit_refuses_a_different_operator_without_the_rekey_flag_747() {
        // #747: the channel-hijack / grant-outage vector -- re-registering an owned
        // channel with another operator_pubkey used to INSERT OR REPLACE it with no
        // refusal and no trail. Now: OperatorMismatch, and the row is untouched.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let op = [0x22u8; 32];
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &op, "alice", 100, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &[0x33u8; 32], "alice", 100, false).unwrap(),
            RegisterChannelOutcome::OperatorMismatch
        );
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op), "no write on mismatch");
        assert_eq!(s.channel_owner(&ch).unwrap(), Some("alice".to_string()), "owner untouched");
    }

    #[test]
    fn register_channel_if_under_owned_limit_rotates_the_operator_only_with_the_rekey_flag_even_at_the_cap_747() {
        // #747: with the explicit opt-in the operator IS rotated -- via a guarded
        // UPDATE, reporting the key it replaced -- and the owner's channel cap does
        // not get in the way (a re-key is not a new channel).
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let old = [0x22u8; 32];
        let new = [0x33u8; 32];
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &old, "alice", 1, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
        // alice is now AT the cap of 1.
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ChannelId([0x12; 32]), &old, "alice", 1, true).unwrap(),
            RegisterChannelOutcome::OverLimit,
            "the flag never lets a NEW channel past the cap"
        );
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &new, "alice", 1, true).unwrap(),
            RegisterChannelOutcome::Rekeyed { previous: old }
        );
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(new));
        assert_eq!(s.channel_owner(&ch).unwrap(), Some("alice".to_string()));
        // The flag does NOT let a stranger in: owner check comes first.
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &[0x44u8; 32], "mallory", 100, true).unwrap(),
            RegisterChannelOutcome::OwnedByAnother
        );
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(new));
    }

    #[test]
    fn register_channel_if_under_owned_limit_same_operator_rerun_is_idempotent_747() {
        // #747: `ct-agent channel register` re-run with the SAME key (the documented
        // broker-mediated-channel flow) stays a harmless no-op -- Unchanged, with or
        // without the flag, and even when the owner is at the cap.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let op = [0x22u8; 32];
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &op, "alice", 1, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &op, "alice", 1, false).unwrap(),
            RegisterChannelOutcome::Unchanged
        );
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &op, "alice", 1, true).unwrap(),
            RegisterChannelOutcome::Unchanged,
            "the flag on a same-key re-run is not a re-key"
        );
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op));
    }

    #[test]
    fn register_channel_no_longer_silently_replaces_an_owned_channels_operator_747() {
        // #747: the SECOND silent re-key path -- plain `register_channel` (room_create's
        // former write path, and every test fixture's) -- must refuse a different
        // operator for the same owner too, so no production path can re-key silently.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x11; 32]);
        let op = [0x22u8; 32];
        assert!(s.register_channel(&ch, &op, "alice").unwrap());
        assert!(s.register_channel(&ch, &op, "alice").unwrap(), "same key re-run is idempotent");
        assert!(!s.register_channel(&ch, &[0x33u8; 32], "alice").unwrap(), "different key is refused");
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op), "nothing written");
        assert!(!s.register_channel(&ch, &op, "mallory").unwrap(), "another owner still refused");
    }

    #[test]
    fn holder_visible_to_checks_owned_and_allowlisted_channels_not_just_any_membership_698() {
        // #698 finding 5: "flag an id that isn't a channel member visible to the caller" --
        // reuses the exact owned-OR-allowlisted "account related" relationship
        // topology_edge_channel already established, applied to a holder key instead of a
        // channel id. A holder being a member of SOME channel isn't enough on its own if
        // the caller has no relationship to that channel at all.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let owned = ChannelId([0xa1; 32]);
        let allowlisted = ChannelId([0xb2; 32]);
        let unrelated = ChannelId([0xc3; 32]);
        assert!(s.register_channel(&owned, &[0x11u8; 32], "alice").unwrap());
        assert!(s.register_channel(&allowlisted, &[0x22u8; 32], "carol").unwrap());
        assert!(s.register_channel(&unrelated, &[0x33u8; 32], "carol").unwrap());
        assert!(s.allowlist_add(&allowlisted, "carol", "alice@example.test", 1_000).unwrap());

        let on_owned = [0xd1u8; 32];
        let on_allowlisted = [0xd2u8; 32];
        let on_unrelated = [0xd3u8; 32];
        let nowhere = [0xd4u8; 32];
        assert!(s.add_member(&owned, "alice", &on_owned, &[0u8; 32], &[0u8; 64]).unwrap());
        assert!(s.add_member(&allowlisted, "carol", &on_allowlisted, &[0u8; 32], &[0u8; 64]).unwrap());
        assert!(s.add_member(&unrelated, "carol", &on_unrelated, &[0u8; 32], &[0u8; 64]).unwrap());

        // A member of a channel alice owns: visible.
        assert!(s.holder_visible_to("alice", Some("alice@example.test"), &on_owned).unwrap());
        // A member of a channel alice is only allow-listed (not owner) on: visible too.
        assert!(s.holder_visible_to("alice", Some("alice@example.test"), &on_allowlisted).unwrap());
        // A member of a channel alice has NO relationship to at all: not visible, even
        // though it's a perfectly real member of a perfectly real channel.
        assert!(!s.holder_visible_to("alice", Some("alice@example.test"), &on_unrelated).unwrap());
        // A holder that isn't a member of anything: not visible.
        assert!(!s.holder_visible_to("alice", Some("alice@example.test"), &nowhere).unwrap());
        // No verified e-mail (e.g. a bearer-token caller): only the owned-channel check
        // runs, allow-listed relationships are unreachable without it.
        assert!(s.holder_visible_to("alice", None, &on_owned).unwrap());
        assert!(!s.holder_visible_to("alice", None, &on_allowlisted).unwrap());
    }

    #[test]
    fn channels_owned_by_and_delete_channel_and_remove_allowlist_entries_for_email_drive_account_deletion() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let mine = ChannelId([0x11; 32]);
        let other = ChannelId([0x22; 32]);
        let op = [0x22u8; 32];
        let holder = [0x33u8; 32];
        assert!(s.register_channel(&mine, &op, "alice").unwrap());
        assert!(s.register_channel(&other, &op, "bob").unwrap());
        s.add_member(&mine, "alice", &holder, &[0u8; 32], &[0u8; 64]).unwrap();
        s.allowlist_add(&mine, "alice", "carol@example.com", 100).unwrap();
        s.allowlist_add(&other, "bob", "alice@example.com", 100).unwrap();

        assert_eq!(s.channels_owned_by("alice").unwrap(), vec![mine]);

        assert!(!s.delete_channel("mallory", &mine).unwrap(), "non-owner delete -> no-op");
        s.insert_claim_invite_for_test("pending-invite", 1_000, None);
        s.writer
            .lock_safe()
            .execute(
                "UPDATE channel_claim_invites SET channel = ?1",
                params![&mine.0[..]],
            )
            .unwrap();
        assert!(s.delete_channel("alice", &mine).unwrap());
        for table in CHANNEL_DEPENDENT_TABLES {
            let left: i64 = s
                .writer
                .lock_safe()
                .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE channel = ?1"), params![&mine.0[..]], |r| r.get(0))
                .unwrap();
            assert_eq!(left, 0, "{table} rows outlived the deleted channel");
        }
        assert_eq!(s.channel_owner(&mine).unwrap(), None, "channel gone");
        assert!(!s.is_member(&mine, &holder).unwrap(), "members gone with it");
        assert_eq!(s.allowlist_list(&mine, "alice").unwrap(), None, "channel unknown post-delete");

        // bob's channel is untouched by alice's deletion, but her e-mail is still
        // sitting on its allow-list until the email-scoped cleanup runs.
        assert!(s.allowlist_contains(&other, "alice@example.com").unwrap());
        let stripped = s.remove_allowlist_entries_for_email("alice@example.com").unwrap();
        assert_eq!(stripped, 1);
        assert!(!s.allowlist_contains(&other, "alice@example.com").unwrap());
        assert_eq!(s.channel_owner(&other).unwrap(), Some("bob".to_string()), "bob's channel itself is untouched");
    }

    /// #775 item 8: `channels(owner)` had no index -- `register_channel`'s quota check
    /// and `channels_owned_by` both filtered on it with a full table scan. Proves the
    /// new index is actually used, not just present: `EXPLAIN QUERY PLAN` must show an
    /// index SEARCH, never a bare SCAN, for the exact query `register_channel` runs.
    #[test]
    fn channels_owner_lookup_is_index_seekable_not_a_full_scan_775() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let plan: String = s
            .read()
            .query_row(
                "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM channels WHERE owner = ?1",
                params!["alice"],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("INDEX idx_channels_owner"),
            "expected an index seek, got: {plan}"
        );
        assert!(!plan.to_uppercase().contains("SCAN CHANNELS"), "must not be a full table scan: {plan}");
    }

    /// #514: grant deposit is owner- and member-scoped, idempotent, and the member's
    /// SUBJECT (recorded at claim time) can re-fetch it any number of times -- the
    /// storage half of the persistent grant-delivery flow that replaces demo-side
    /// one-shot delivery (the sort#26 class).
    #[test]
    fn grant_deposit_is_scoped_and_refetchable_by_the_claiming_subject_514() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x77u8; 32]);
        let holder = [0xabu8; 32];
        assert!(s.register_channel(&ch, &[0x11u8; 32], "alice").unwrap());
        assert!(s.allowlist_add(&ch, "alice", "nat@example.com", 1_000).unwrap());

        // Deposit before membership: refused as NotAMember (a deposit-for-stranger
        // must not sit undetected); non-owner deposit: refused as NotOwner.
        assert_eq!(
            s.deposit_grant(&ch, "alice", &holder, "aa", 1_500).unwrap(),
            GrantDepositOutcome::NotAMember
        );
        assert!(s
            .claim_via_allowlist(&ch, "nat@example.com", &holder, &[0xcdu8; 32], &[0u8; 64], 2_000, Some("subj-nat"))
            .unwrap().claimed());
        assert_eq!(
            s.deposit_grant(&ch, "mallory", &holder, "aa", 2_100).unwrap(),
            GrantDepositOutcome::NotOwner
        );

        // Before any deposit the claimed identity is visible with grant: None -- the
        // "waiting for your grant" state.
        assert_eq!(s.deposited_grants_for_subject(&ch, "subj-nat").unwrap(), vec![(holder, None)]);

        assert_eq!(
            s.deposit_grant(&ch, "alice", &holder, "deadbeef01", 2_200).unwrap(),
            GrantDepositOutcome::Deposited
        );
        assert_eq!(
            s.deposited_grants_for_subject(&ch, "subj-nat").unwrap(),
            vec![(holder, Some("deadbeef01".to_string()))],
            "the claiming subject re-fetches the deposited grant"
        );
        // Re-deposit replaces (grant rotation), other subjects see nothing.
        assert_eq!(
            s.deposit_grant(&ch, "alice", &holder, "deadbeef02", 2_300).unwrap(),
            GrantDepositOutcome::Deposited
        );
        assert_eq!(
            s.deposited_grants_for_subject(&ch, "subj-nat").unwrap(),
            vec![(holder, Some("deadbeef02".to_string()))]
        );
        assert!(s.deposited_grants_for_subject(&ch, "subj-other").unwrap().is_empty());
    }

    /// Removing a member is a COMPLETE revocation: it pulls the membership row AND the
    /// holder's deposited grant AND its subject->holder claim link, so a revoked member
    /// can no longer re-fetch its grant. A sibling holder the SAME subject claimed on the
    /// SAME channel (the real two-identity case: an account that re-claimed with a fresh
    /// persistent browser identity) must survive untouched.
    /// #577: an allow-listed member cannot take over ANOTHER member's holder.
    ///
    /// The attack this refuses, reproduced end to end below: the allow-list authorizes an
    /// *email*, but the row written is keyed on `(channel, holder)` and `holder` arrives from
    /// the caller. The upstream attestation check stops a forged key, not a replayed one --
    /// and every member legitimately receives the other members' `(noise_pubkey,
    /// attestation)` from the edge's authorize response. So Mallory, who is on the same
    /// allow-list, could re-submit Alice's earlier attested key and `INSERT OR REPLACE`
    /// Alice's pinned key back to a value Alice had rotated away from; the same write also
    /// replaced the subject link, redirecting Alice's deposited grant to Mallory.
    ///
    /// Both halves are asserted, because closing only the key half would leave the grant
    /// redirect standing and the test would still look green.
    #[test]
    fn an_allow_listed_member_cannot_take_over_another_members_holder_577() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0xa7u8; 32]);
        let alice = [0x01u8; 32];
        let old_key = [0xc0u8; 32]; // what Alice rotated away from -- assume it leaked
        let new_key = [0xc9u8; 32]; // Alice's current key
        assert!(s.register_channel(&ch, &[0x11u8; 32], "owner").unwrap());
        assert!(s.allowlist_add(&ch, "owner", "alice@example.com", 1_000).unwrap());
        assert!(s.allowlist_add(&ch, "owner", "mallory@example.com", 1_000).unwrap());

        assert!(s
            .claim_via_allowlist(&ch, "alice@example.com", &alice, &old_key, &[0u8; 64], 2_000, Some("subj-alice"))
            .unwrap()
            .claimed());
        assert!(
            s.claim_via_allowlist(&ch, "alice@example.com", &alice, &new_key, &[0u8; 64], 2_100, Some("subj-alice"))
                .unwrap()
                .claimed(),
            "Alice rotating her own key must keep working -- the guard binds the holder to a \
             subject, it does not freeze the key"
        );

        // Mallory is genuinely allow-listed, so this is NOT a membership refusal.
        assert_eq!(
            s.claim_via_allowlist(&ch, "mallory@example.com", &alice, &old_key, &[0u8; 64], 2_200, Some("subj-mallory"))
                .unwrap(),
            ClaimOutcome::HolderClaimedByAnother,
            "an allow-listed stranger must not be able to re-pin another member's key"
        );

        assert_eq!(
            s.member_noise_key(&ch, &alice).unwrap(),
            Some(new_key),
            "Alice's pinned key must still be the one she rotated TO -- a successful rollback \
             here is what would let a leaked static key complete handshakes as Alice"
        );
        assert!(
            s.deposited_grants_for_subject(&ch, "subj-mallory").unwrap().is_empty(),
            "and the subject link must not have moved: it is what scopes deposited-grant \
             pickup, so taking it over redirects the victim's own grant"
        );
    }

    #[test]
    fn remove_member_is_a_complete_revocation_and_spares_siblings() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0xe2u8; 32]);
        let stale = [0x8au8; 32]; // the redacted first identity
        let good = [0xdeu8; 32]; // the persistent re-claim, same subject
        assert!(s.register_channel(&ch, &[0x11u8; 32], "owner").unwrap());
        assert!(s.allowlist_add(&ch, "owner", "tester@example.com", 1_000).unwrap());
        // One subject claims BOTH holders on this channel.
        assert!(s
            .claim_via_allowlist(&ch, "tester@example.com", &stale, &[0xc1u8; 32], &[0u8; 64], 2_000, Some("subj-t"))
            .unwrap().claimed());
        assert!(s
            .claim_via_allowlist(&ch, "tester@example.com", &good, &[0xc2u8; 32], &[0u8; 64], 2_100, Some("subj-t"))
            .unwrap().claimed());
        assert_eq!(s.deposit_grant(&ch, "owner", &stale, "aaaa", 2_200).unwrap(), GrantDepositOutcome::Deposited);
        assert_eq!(s.deposit_grant(&ch, "owner", &good, "bbbb", 2_300).unwrap(), GrantDepositOutcome::Deposited);
        // Both fetchable before revocation.
        let mut before = s.deposited_grants_for_subject(&ch, "subj-t").unwrap();
        before.sort();
        // sorted ascending by holder bytes: stale (0x8a) precedes good (0xde)
        assert_eq!(before, vec![(stale, Some("aaaa".to_string())), (good, Some("bbbb".to_string()))]);

        // Non-owner cannot revoke (and writes nothing).
        assert!(!s.remove_member(&ch, "mallory", &stale).unwrap());
        assert_eq!(s.deposited_grants_for_subject(&ch, "subj-t").unwrap().len(), 2, "a rejected revoke is a no-op");

        // Owner revokes the stale identity: membership, deposit, AND subject link all gone.
        assert!(s.remove_member(&ch, "owner", &stale).unwrap());
        assert!(!s.is_member(&ch, &stale).unwrap());
        // The revoked holder can no longer re-fetch its grant; the sibling survives whole.
        assert_eq!(
            s.deposited_grants_for_subject(&ch, "subj-t").unwrap(),
            vec![(good, Some("bbbb".to_string()))],
            "revoked holder's deposit + subject link are gone; the sibling identity is untouched"
        );
        assert!(s.is_member(&ch, &good).unwrap(), "the sibling holder is still a member");
    }

    #[test]
    fn allowlist_is_owner_scoped_case_insensitive_and_claim_adds_the_member_248() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x55; 32]);
        let op = [0x22u8; 32];
        let holder = [0x66u8; 32];
        let noise = [0x77u8; 32];
        let attest = [0x88u8; 64];
        assert!(s.register_channel(&ch, &op, "alice").unwrap());

        // Non-owner can't manage the allow-list.
        assert!(!s.allowlist_add(&ch, "mallory", "nat@example.com", 1_000).unwrap());
        assert_eq!(s.allowlist_list(&ch, "mallory").unwrap(), None, "mallory isn't the owner");

        // Owner adds an email (idempotent), case-insensitively stored/matched.
        assert!(s.allowlist_add(&ch, "alice", "Nat@Example.com", 1_000).unwrap());
        assert!(s.allowlist_add(&ch, "alice", "nat@example.com", 2_000).unwrap(), "re-add is idempotent");
        assert_eq!(s.allowlist_list(&ch, "alice").unwrap(), Some(vec!["nat@example.com".to_string()]));
        assert!(s.allowlist_contains(&ch, "NAT@EXAMPLE.COM").unwrap(), "lookup is case-insensitive too");
        assert!(!s.allowlist_contains(&ch, "someone-else@example.com").unwrap());

        // An email NOT on the allow-list can't claim.
        assert!(!s.claim_via_allowlist(&ch, "stranger@example.com", &holder, &noise, &attest, 3_000, None).unwrap().claimed());
        assert!(!s.is_member(&ch, &holder).unwrap());

        // The allow-listed email claims successfully (owner never involved in this call).
        assert!(s.claim_via_allowlist(&ch, "nat@example.com", &holder, &noise, &attest, 3_000, None).unwrap().claimed());
        assert!(s.is_member(&ch, &holder).unwrap());

        // Owner removes the email; a FUTURE claim by a new holder is refused, but the
        // already-claimed membership above is untouched (allow-list ≠ membership).
        assert!(!s.allowlist_remove(&ch, "mallory", "nat@example.com").unwrap(), "non-owner can't remove");
        assert!(s.allowlist_remove(&ch, "alice", "nat@example.com").unwrap());
        assert!(s.allowlist_remove(&ch, "alice", "nat@example.com").unwrap(), "remove is idempotent");
        assert_eq!(s.allowlist_list(&ch, "alice").unwrap(), Some(vec![]));
        assert!(s.is_member(&ch, &holder).unwrap(), "de-listing doesn't revoke an existing member");
        let another_holder = [0x99u8; 32];
        assert!(!s.claim_via_allowlist(&ch, "nat@example.com", &another_holder, &noise, &attest, 4_000, None).unwrap().claimed());

        // An unknown channel's allow-list is always empty -> claim always false.
        let unknown = ChannelId([0xAB; 32]);
        assert!(!s.claim_via_allowlist(&unknown, "nat@example.com", &holder, &noise, &attest, 4_000, None).unwrap().claimed());
    }

    #[test]
    fn channels_for_email_reports_claim_status_and_stays_self_scoped() {
        // Self-service discoverability (2026-08-01): the query behind the portal
        // account page's "Your Channels" section. An allow-listed-but-not-yet-
        // claimed entry shows claimed_at = None; a claim stamps it; a different
        // email (or channel) is never conflated with this one.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch_a = ChannelId([0x11; 32]);
        let ch_b = ChannelId([0x22; 32]);
        let op = [0x55u8; 32];
        let holder = [0x66u8; 32];
        let noise = [0x77u8; 32];
        let attest = [0x88u8; 64];
        assert!(s.register_channel(&ch_a, &op, "alice").unwrap());
        assert!(s.register_channel(&ch_b, &op, "alice").unwrap());

        // Nothing yet -> empty.
        assert_eq!(s.channels_for_email("nat@example.com").unwrap(), vec![]);

        // Allow-listed on both channels, claimed on neither yet.
        assert!(s.allowlist_add(&ch_a, "alice", "nat@example.com", 1_000).unwrap());
        assert!(s.allowlist_add(&ch_b, "alice", "Nat@Example.com", 1_100).unwrap());
        let listed = s.channels_for_email("NAT@EXAMPLE.COM").unwrap();
        assert_eq!(listed.len(), 2, "case-insensitive lookup, both channels");
        assert!(listed.iter().all(|(_, claimed_at)| claimed_at.is_none()));

        // Claim on ch_a only -> that one shows claimed_at, ch_b still pending.
        assert!(s.claim_via_allowlist(&ch_a, "nat@example.com", &holder, &noise, &attest, 5_000, None).unwrap().claimed());
        let listed = s.channels_for_email("nat@example.com").unwrap();
        let a_status = listed.iter().find(|(c, _)| *c == ch_a).unwrap().1;
        let b_status = listed.iter().find(|(c, _)| *c == ch_b).unwrap().1;
        assert_eq!(a_status, Some(5_000), "ch_a claim stamped");
        assert_eq!(b_status, None, "ch_b still pending");

        // A different email sees nothing -- self-scoped, no cross-user leakage.
        assert_eq!(s.channels_for_email("someone-else@example.com").unwrap(), vec![]);
    }

    #[test]
    fn channel_authorize_holder_yields_operator_key_only_for_members() {
        // #81 SEC81c: the broker's `authorize(channel, holder)` production source.
        // Returns the operator key iff the holder is a current member — folding the
        // gap-2 membership/revocation check into the key lookup so a stolen/forged
        // grant for a non-member (or a removed member) is refused at the edge gate.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0xC0; 32]);
        let op = [0xEEu8; 32];
        let member = [0x33u8; 32];
        let stranger = [0x44u8; 32];

        // Unknown channel -> None (even for any holder).
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), None);

        // Registered channel, but holder not yet a member -> None (no key leaked).
        assert!(s.register_channel(&ch, &op, "alice").unwrap());
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), None, "non-member gets no key");

        // Member -> the operator key; a different holder still gets None.
        assert!(s.add_member(&ch, "alice", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap());
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), Some(op), "member resolves the key");
        assert_eq!(s.authorize_holder(&ch, &stranger).unwrap(), None);

        // Revocation: removing the member immediately denies the key at the gate.
        assert!(s.remove_member(&ch, "alice", &member).unwrap());
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), None, "revoked member refused");

        // Re-key tracks through: a re-added member resolves the NEW operator key.
        // #747: plain register_channel no longer re-keys (refused, key unchanged);
        // the rotation has to be the explicit `allow_rekey` path.
        assert!(s.add_member(&ch, "alice", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap());
        assert!(!s.register_channel(&ch, &[0x55u8; 32], "alice").unwrap(), "silent re-key refused (#747)");
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), Some(op), "gate still hands out the OLD key");
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ch, &[0x55u8; 32], "alice", u32::MAX, true).unwrap(),
            RegisterChannelOutcome::Rekeyed { previous: op }
        );
        assert_eq!(s.authorize_holder(&ch, &member).unwrap(), Some([0x55u8; 32]));
    }

    #[test]
    fn channel_pooled_authorize_holder_runs_concurrently_while_unpooled_serializes_398() {
        // #398: same proof shape as #344's cda587a test -- `authorize_holder` (the
        // production source for `/internal/channel/authorize`'s per-connection admission
        // gate, already wrapped in its own spawn_blocking after the #140/#231 lock-wait-
        // stall incident) now takes a connection from `readers` instead of `writer`, so N
        // concurrent slow lookups should overlap instead of queuing. File-backed `open()`
        // store (pooled) vs. in-memory (`readers: None`, falls back to `writer`) proves the
        // speedup is attributable to the pool.
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const N: usize = 8;
        const SLEEP: Duration = Duration::from_millis(100);

        fn run_n_concurrent_slow_reads(store: &Arc<SqliteChannelStore>, n: usize) -> Duration {
            let started = Instant::now();
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let store = Arc::clone(store);
                    std::thread::spawn(move || {
                        let _conn = store.read();
                        std::thread::sleep(SLEEP);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            started.elapsed()
        }

        let path = temp_db_path();
        let pooled = Arc::new(SqliteChannelStore::open(&path).unwrap());
        let pooled_elapsed = run_n_concurrent_slow_reads(&pooled, N);

        let unpooled = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let unpooled_elapsed = run_n_concurrent_slow_reads(&unpooled, N);

        assert!(
            pooled_elapsed < SLEEP * 3,
            "pooled reads should run concurrently (~1x SLEEP), not serialize: {pooled_elapsed:?} for \
             {N} reads of {SLEEP:?} each"
        );
        assert!(
            unpooled_elapsed >= SLEEP * (N as u32) / 2,
            "unpooled (in-memory) reads should still serialize through the writer mutex \
             (~{N}x SLEEP): got only {unpooled_elapsed:?} for {N} reads of {SLEEP:?} each"
        );

        drop(pooled);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn channel_concurrent_member_adds_and_authorize_reads_all_succeed_398() {
        // #398: real concurrent `authorize_holder` reads (the pool) mixed with a real
        // concurrent `add_member` write workload on one shared, already-registered channel
        // (distinct holder keys per writer thread, so no row clash), asserting neither
        // errors and every concurrently-added member is durably present at the end.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const WRITERS: usize = 4;
        const MEMBERS_PER_WRITER: usize = 25;
        const READERS: usize = 4;

        let path = temp_db_path();
        let store = Arc::new(SqliteChannelStore::open(&path).unwrap());
        let ch = ChannelId([0x9au8; 32]);
        let op = [0x1cu8; 32];
        store.register_channel(&ch, &op, "owner-0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));

        let reader_handles: Vec<_> = (0..READERS)
            .map(|_| {
                let store = Arc::clone(&store);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut reads = 0u32;
                    let probe = [0x00u8; 32];
                    while !stop.load(Ordering::Relaxed) {
                        store
                            .authorize_holder(&ch, &probe)
                            .expect("a concurrent authorize_holder must not error while members are landing");
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        let writer_handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let store = Arc::clone(&store);
                let ch = ch;
                std::thread::spawn(move || {
                    for i in 0..MEMBERS_PER_WRITER {
                        let mut holder = [0u8; 32];
                        holder[0] = w as u8;
                        holder[1..5].copy_from_slice(&(i as u32).to_be_bytes());
                        assert!(
                            store
                                .add_member(&ch, "owner-0", &holder, &[0xd4u8; 32], &[0u8; 64])
                                .expect("a concurrent add_member must succeed within the 5s busy_timeout"),
                            "the shared channel stays owned by owner-0 throughout"
                        );
                    }
                })
            })
            .collect();

        for h in writer_handles {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total_reads: u32 = reader_handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(total_reads > 0, "readers actually ran concurrently with the writers, not sequentially after");

        assert_eq!(
            store.members_of(&ch, "owner-0").unwrap().unwrap().len(),
            WRITERS * MEMBERS_PER_WRITER,
            "every concurrent add_member() across every writer thread landed exactly once"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn channel_member_noise_key_round_trips_and_reflects_revocation() {
        // #72 AF4: the registry carries each member's X25519 Noise static key so a
        // peer can pin it for the direct-path handshake. It is set on add, updated on
        // re-add, and gone after revocation.
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0xC7; 32]);
        let member = [0x33u8; 32];
        let k1 = [0xa1u8; 32];
        let k2 = [0xb2u8; 32];

        assert!(s.register_channel(&ch, &[0xEEu8; 32], "alice").unwrap());
        assert_eq!(s.member_noise_key(&ch, &member).unwrap(), None, "non-member has no key");
        assert!(s.add_member(&ch, "alice", &member, &k1, &[0u8; 64]).unwrap());
        assert_eq!(s.member_noise_key(&ch, &member).unwrap(), Some(k1), "key round-trips");
        // Re-adding the same member updates the pinned key.
        assert!(s.add_member(&ch, "alice", &member, &k2, &[0u8; 64]).unwrap());
        assert_eq!(s.member_noise_key(&ch, &member).unwrap(), Some(k2), "re-add updates the key");
        // Revocation removes the member and its key.
        assert!(s.remove_member(&ch, "alice", &member).unwrap());
        assert_eq!(s.member_noise_key(&ch, &member).unwrap(), None, "revoked member: no key");
        assert!(!s.is_member(&ch, &member).unwrap());
    }

    #[test]
    fn channel_registry_survives_reopen() {
        let path = temp_db_path();
        let ch = ChannelId([0x55; 32]);
        let op = [0x66u8; 32];
        let member = [0x77u8; 32];
        {
            let s = SqliteChannelStore::open(&path).unwrap();
            assert!(s.register_channel(&ch, &op, "alice").unwrap());
            assert!(s.add_member(&ch, "alice", &member, &[0xd4u8; 32], &[0u8; 64]).unwrap());
        }
        let reopened = SqliteChannelStore::open(&path).unwrap();
        assert_eq!(reopened.operator_pubkey(&ch).unwrap(), Some(op), "operator key persists");
        assert!(reopened.is_member(&ch, &member).unwrap(), "membership persists");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn agent_directory_upserts_and_searches_by_exact_role_and_skill() {
        // #144 ②: agents self-register their card URL + advertised roles/skills; peers search by
        // role/skill to discover whom to fetch + verify. Re-registering upserts; matching is by
        // EXACT token (not substring); role+skill compose (AND).
        let dir = SqliteAgentDirectory::open_in_memory().unwrap();
        dir.register("aa", "https://source-1.agents.z/.well-known/agent-card.json",
            &["source".to_string()], &["transfer".to_string()], 100).unwrap();
        dir.register("bb", "https://sink-1.agents.z/.well-known/agent-card.json",
            &["sink".to_string(), "reviewer".to_string()], &["verify".to_string()], 100).unwrap();

        assert_eq!(dir.search(None, None).unwrap().len(), 2, "no filter -> whole directory");

        let sources = dir.search(Some("source"), None).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].holder_pubkey, "aa");
        assert_eq!(sources[0].role_tags, vec!["source".to_string()]);
        assert_eq!(sources[0].card_url, "https://source-1.agents.z/.well-known/agent-card.json");

        assert_eq!(dir.search(None, Some("verify")).unwrap()[0].holder_pubkey, "bb", "by skill");
        assert!(dir.search(Some("sourc"), None).unwrap().is_empty(), "exact token, not substring");
        assert!(dir.search(Some("source"), Some("verify")).unwrap().is_empty(), "role AND skill");
        assert_eq!(dir.search(Some("source"), Some("transfer")).unwrap().len(), 1, "role AND skill match");

        // Re-register aa: new URL + an added role — upsert, not a duplicate.
        dir.register("aa", "https://new.z/.well-known/agent-card.json",
            &["source".to_string(), "coordinator".to_string()], &["transfer".to_string()], 200).unwrap();
        assert_eq!(dir.search(None, None).unwrap().len(), 2, "re-register upserts (no dupe)");
        let updated = dir.search(Some("coordinator"), None).unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].card_url, "https://new.z/.well-known/agent-card.json", "URL updated");
        assert_eq!(updated[0].registered_at, 200, "timestamp updated");

        // Token-injection is rejected at the door (source's review finding): a newline in a facet
        // would smuggle an extra advertised role, and the row must NOT be written.
        let injected = dir.register(
            "cc", "https://x/.well-known/agent-card.json",
            &["source\nadmin".to_string()], &[], 100,
        );
        assert!(matches!(injected, Err(AgentDirectoryError::InvalidToken(_))), "newline token rejected");
        assert!(dir.search(Some("admin"), None).unwrap().is_empty(), "the injected facet never landed");
        assert!(dir.search(None, None).unwrap().iter().all(|e| e.holder_pubkey != "cc"), "no partial row for the rejected register");
    }

    #[test]
    fn agent_directory_search_filters_in_sql_and_escapes_like_wildcards_347() {
        // #347: search's WHERE clause matches role_tags/skill_ids via LIKE, so a token containing
        // LIKE's own wildcard characters (`%`, `_`) must still be matched EXACTLY -- not widened
        // into a substring/wildcard match -- or the exact-token guarantee this store's own doc
        // comment promises would quietly break for any agent that self-asserts such a token.
        let dir = SqliteAgentDirectory::open_in_memory().unwrap();
        dir.register("aa", "https://a.z/.well-known/agent-card.json",
            &["role%wild".to_string()], &["skill_under".to_string()], 100).unwrap();
        dir.register("bb", "https://b.z/.well-known/agent-card.json",
            &["roleXwild".to_string()], &["skillAunder".to_string()], 100).unwrap();

        // A literal "%" in the stored token must not act as a SQL wildcard: searching for the
        // exact literal token matches only "aa", never "bb" (which would match if % were live).
        let by_percent = dir.search(Some("role%wild"), None).unwrap();
        assert_eq!(by_percent.len(), 1, "% in a token must be matched literally, not as a wildcard");
        assert_eq!(by_percent[0].holder_pubkey, "aa");

        let by_underscore = dir.search(None, Some("skill_under")).unwrap();
        assert_eq!(by_underscore.len(), 1, "_ in a token must be matched literally, not as a wildcard");
        assert_eq!(by_underscore[0].holder_pubkey, "aa");

        // The unrelated entries never match a pattern-shaped query for the other holder's token.
        assert!(dir.search(Some("roleXwild"), None).unwrap().iter().all(|e| e.holder_pubkey == "bb"));

        assert_eq!(dir.count().unwrap(), 2, "count() matches the real row count");
    }

    #[test]
    fn agent_directory_pooled_searches_run_concurrently_while_unpooled_serializes_398() {
        // #398: same proof shape as #344's cda587a test for SqliteTunnelStore -- `search`
        // (the `GET /registry/agents` discovery scan) now takes a connection from `readers`
        // via `Self::read` instead of the single `writer` `Mutex<Connection>` every
        // non-migrated store still uses, so N concurrent slow searches should overlap
        // instead of queuing. Proven two ways in one test, identical workload: a file-backed
        // `open()` store (pooled, ~1x SLEEP) vs. an in-memory store (`readers: None`, per its
        // own struct doc -- falls back to `writer`) that still serializes every search
        // (~N x SLEEP) -- so the speedup is attributable to the pool, not test noise.
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const N: usize = 8;
        const SLEEP: Duration = Duration::from_millis(100);

        fn run_n_concurrent_slow_reads(dir: &Arc<SqliteAgentDirectory>, n: usize) -> Duration {
            let started = Instant::now();
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let dir = Arc::clone(dir);
                    std::thread::spawn(move || {
                        // Hold a real connection from `Self::read` for the sleep duration --
                        // exercises the exact guard `search`/`count` actually use.
                        let _conn = dir.read();
                        std::thread::sleep(SLEEP);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            started.elapsed()
        }

        let path = temp_db_path();
        let pooled = Arc::new(SqliteAgentDirectory::open(&path).unwrap());
        let pooled_elapsed = run_n_concurrent_slow_reads(&pooled, N);

        let unpooled = Arc::new(SqliteAgentDirectory::open_in_memory().unwrap());
        let unpooled_elapsed = run_n_concurrent_slow_reads(&unpooled, N);

        assert!(
            pooled_elapsed < SLEEP * 3,
            "pooled reads should run concurrently (~1x SLEEP), not serialize: {pooled_elapsed:?} for \
             {N} reads of {SLEEP:?} each"
        );
        assert!(
            unpooled_elapsed >= SLEEP * (N as u32) / 2,
            "unpooled (in-memory) reads should still serialize through the writer mutex \
             (~{N}x SLEEP): got only {unpooled_elapsed:?} for {N} reads of {SLEEP:?} each"
        );

        drop(pooled);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn agent_directory_concurrent_registers_and_searches_all_succeed_398() {
        // #398: the correctness question the migration raises -- pooled reader connections
        // now run against the SAME on-disk file WHILE `writer` is actively landing
        // `register` writes. `register` still funnels through the single `writer`
        // connection unchanged, so concurrent registers can never race EACH OTHER; what
        // this test exercises is real concurrent `search` reads (the pool) mixed with a
        // real concurrent `register` write workload, asserting neither errors and the
        // durable end state has exactly the rows every writer thread registered.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const WRITERS: usize = 4;
        const REGISTERS_PER_WRITER: usize = 25;
        const READERS: usize = 4;

        let path = temp_db_path();
        let dir = Arc::new(SqliteAgentDirectory::open(&path).unwrap());
        let stop = Arc::new(AtomicBool::new(false));

        let reader_handles: Vec<_> = (0..READERS)
            .map(|_| {
                let dir = Arc::clone(&dir);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut reads = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        dir.search(None, None)
                            .expect("a concurrent search must not error while registers are landing");
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        let writer_handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let dir = Arc::clone(&dir);
                std::thread::spawn(move || {
                    for i in 0..REGISTERS_PER_WRITER {
                        dir.register(
                            &format!("writer-{w}-agent-{i}"),
                            "https://example.invalid/.well-known/agent-card.json",
                            &["peer".to_string()],
                            &[],
                            100,
                        )
                        .expect("a concurrent register must succeed within the 5s busy_timeout");
                    }
                })
            })
            .collect();

        for h in writer_handles {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total_reads: u32 = reader_handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(total_reads > 0, "readers actually ran concurrently with the writers, not sequentially after");

        assert_eq!(
            dir.search(None, None).unwrap().len(),
            WRITERS * REGISTERS_PER_WRITER,
            "every concurrent register() across every writer thread landed exactly once"
        );

        drop(dir);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    #[test]
    fn ping_fails_when_the_database_can_no_longer_be_read_541() {
        // The readiness probe claims "the database is reachable". #541: `SELECT 1` cannot
        // test that -- it reads no page of the file, so it is answered from the expression
        // itself and stays Ok no matter what happened to the data.
        //
        // Scope, established by experiment rather than assumed: a file corrupted *before
        // startup* is already caught, because `open` applies the schema and fails outright
        // ("file is not a database"), so the process never comes up. What no amount of
        // startup checking covers is a database that stops being readable **while the
        // process runs** -- an I/O error on read, or the store being replaced or emptied
        // underneath a live connection, as a botched restore or a remounted volume does.
        // That is what this test models, and it is the case the old probe reported ready for.
        let path = std::env::temp_dir()
            .join(format!("ct-cp-ping-{}.db", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_file(&path);

        let ledger = SqliteLedger::open(&path).expect("a fresh ledger opens");
        ledger
            .ping()
            .expect("an intact but empty ledger is ready -- no rows is not a failure");

        // Pull the ledger's own table out from under the live connection.
        {
            let other = rusqlite::Connection::open(&path).expect("second connection");
            other
                .execute("DROP TABLE accounts", [])
                .expect("drop the table this process needs");
        }

        let err = ledger
            .ping()
            .expect_err("a ledger whose accounts table is gone must not report ready");
        assert!(
            err.to_string().contains("no such table"),
            "the failure names what is actually missing: {err}"
        );

        drop(ledger);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
    }

    // ===== ADR-0025: disabled_hostnames (SqliteTunnelStore) =====

    /// Fail-first proof: an ordinary hostname must NOT read as disabled --
    /// otherwise every other assertion in this group would pass vacuously.
    #[test]
    fn a_hostname_nobody_ever_disabled_is_not_disabled() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        assert!(!store.is_hostname_disabled("never-touched.example").unwrap());
    }

    #[test]
    fn disable_hostname_is_visible_via_is_hostname_disabled_and_reversible_via_enable() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.disable_hostname("evil.example", "admin@example.com", 1000).unwrap();
        assert!(store.is_hostname_disabled("evil.example").unwrap());

        let removed = store.enable_hostname("evil.example").unwrap();
        assert!(removed, "enable_hostname must report the row it just removed");
        assert!(!store.is_hostname_disabled("evil.example").unwrap());
    }

    #[test]
    fn enable_hostname_on_a_never_disabled_host_is_a_harmless_no_op() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        assert!(!store.enable_hostname("never-disabled.example").unwrap());
    }

    #[test]
    fn disable_hostname_is_idempotent_and_refreshes_who_and_when() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.disable_hostname("host.example", "first-admin@example.com", 100).unwrap();
        store.disable_hostname("host.example", "second-admin@example.com", 200).unwrap();
        let rows = store.list_disabled_hostnames().unwrap();
        assert_eq!(rows.len(), 1, "re-disabling must not duplicate the row");
        assert_eq!(rows[0].disabled_by, "second-admin@example.com");
        assert_eq!(rows[0].disabled_at, 200);
    }

    #[test]
    fn list_disabled_hostnames_is_newest_first() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        store.disable_hostname("a.example", "admin@example.com", 100).unwrap();
        store.disable_hostname("b.example", "admin@example.com", 200).unwrap();
        let rows = store.list_disabled_hostnames().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].hostname, "b.example", "newest first");
        assert_eq!(rows[1].hostname, "a.example");
    }

    // ===== ADR-0025: SqliteManagedDomains =====

    #[test]
    fn add_zone_then_zone_round_trips_and_a_second_add_is_a_no_op() {
        let store = SqliteManagedDomains::open_in_memory().unwrap();
        assert!(store.add_zone("example.org", "admin@example.com", 1000, "active").unwrap());
        // Re-adding the same zone must not error or overwrite -- "already onboarded".
        assert!(!store.add_zone("example.org", "someone-else@example.com", 2000, "active").unwrap());

        let row = store.zone("example.org").unwrap().expect("zone exists");
        assert_eq!(row.added_by.as_deref(), Some("admin@example.com"), "the FIRST add wins");
        assert_eq!(row.added_at, 1000);
        assert_eq!(row.status, "active");
    }

    #[test]
    fn zone_is_none_for_a_never_registered_domain() {
        let store = SqliteManagedDomains::open_in_memory().unwrap();
        assert_eq!(store.zone("never-onboarded.example").unwrap(), None);
    }

    #[test]
    fn list_zones_is_newest_first() {
        let store = SqliteManagedDomains::open_in_memory().unwrap();
        store.add_zone("a.example", "admin@example.com", 100, "active").unwrap();
        store.add_zone("b.example", "admin@example.com", 200, "active").unwrap();
        let rows = store.list_zones().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].zone, "b.example");
        assert_eq!(rows[1].zone, "a.example");
    }

    #[test]
    fn record_hostname_cert_round_trips_and_upserts_on_reissue() {
        let store = SqliteManagedDomains::open_in_memory().unwrap();
        store
            .record_hostname_cert("app.example.org", "example.org", "/certs/managed/app.example.org", "admin@example.com", 1000)
            .unwrap();
        let rows = store.list_hostname_certs().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].zone, "example.org");
        assert_eq!(rows[0].cert_dir, "/certs/managed/app.example.org");

        // Re-issuance (e.g. renewal) upserts, not duplicates.
        store
            .record_hostname_cert("app.example.org", "example.org", "/certs/managed/app.example.org", "admin@example.com", 2000)
            .unwrap();
        let rows = store.list_hostname_certs().unwrap();
        assert_eq!(rows.len(), 1, "re-issuing the same hostname's cert must not duplicate the row");
        assert_eq!(rows[0].issued_at, 2000);
    }

    #[test]
    fn probe_from_result_extracts_only_what_the_fleet_page_may_cache_781() {
        // `bridge/status`: the version string, nothing else; missing/blank/non-string -> None.
        let status = serde_json::json!({ "version": " 0.7.26 ", "bridge_gated": true, "uptime_secs": 12 });
        assert_eq!(probe_from_result("bridge/status", &status), Some(ProbeUpdate::Version("0.7.26".to_string())));
        assert_eq!(probe_from_result("bridge/status", &serde_json::json!({ "bridge_gated": true })), None);
        assert_eq!(probe_from_result("bridge/status", &serde_json::json!({ "version": "" })), None);
        assert_eq!(probe_from_result("bridge/status", &serde_json::json!({ "version": 7 })), None);
        let long = "9".repeat(200);
        assert_eq!(
            probe_from_result("bridge/status", &serde_json::json!({ "version": long })),
            Some(ProbeUpdate::Version("9".repeat(64))),
            "an oversized agent-supplied string is capped, never stored whole"
        );

        // `bridge/config`: only boolean/string fields under the allow-listed key shapes.
        let config = serde_json::json!({
            "role": "serve",
            "cp_url_configured": true,
            "oidc_credential": "none",
            "manifest_registry_configured": false,
            "docker_available": false,
            "manifest_install_disabled": true,
            "manifest_work_dir": "/srv/agent/work",
            "cp_url": "https://cp.example",
            "tools": ["bridge/status", "bridge/config"],
            "nested_configured": { "x": 1 },
            "count_configured": 3
        });
        let Some(ProbeUpdate::Readiness(readiness)) = probe_from_result("bridge/config", &config) else {
            panic!("config must yield a readiness update");
        };
        let mut keys: Vec<&str> = readiness.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "cp_url_configured",
                "docker_available",
                "manifest_install_disabled",
                "manifest_registry_configured",
                "oidc_credential",
                "role",
            ],
            "paths, URLs, tool lists and non-scalar/numeric fields never reach the cache"
        );
        assert_eq!(readiness["oidc_credential"], serde_json::json!("none"));
        assert_eq!(readiness["docker_available"], serde_json::json!(false));
        assert_eq!(probe_from_result("bridge/config", &serde_json::json!("not an object")), None);
        assert_eq!(
            probe_from_result("bridge/config", &serde_json::json!({ "cp_url": "x" })),
            Some(ProbeUpdate::Readiness(serde_json::Map::new())),
            "an object without any readiness flag records an empty set (reads as 'all ok')"
        );

        // Every other tool is ignored.
        assert_eq!(probe_from_result("bridge/channel-members", &serde_json::json!({ "version": "1" })), None);
        assert_eq!(probe_from_result("bridge/manifest-list", &serde_json::json!([])), None);
    }

    #[test]
    fn bridge_probe_cache_round_trips_and_is_owner_scoped_and_deleted_with_the_tunnel_781() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "agent-1", None).unwrap().created().expect("hostname free");
        assert_eq!(store.bridge_probe("alice", &t.id).unwrap(), None, "nothing cached yet");

        // A status probe stores the version and the probe time.
        let status = serde_json::json!({ "version": "0.7.26", "bridge_gated": true });
        assert!(store.record_bridge_probe("alice", &t.id, "bridge/status", &status, 1_000).unwrap());
        assert_eq!(
            store.bridge_probe("alice", &t.id).unwrap(),
            Some(BridgeProbe { agent_version: Some("0.7.26".to_string()), readiness: None, probed_at: 1_000 })
        );

        // A config probe stores only the allowed keys, keeps the version, bumps the time.
        let config = serde_json::json!({
            "role": "serve",
            "cp_url_configured": true,
            "oidc_credential": "none",
            "docker_available": false,
            "manifest_work_dir": "/srv/agent/work",
            "tools": ["bridge/status"]
        });
        assert!(store.record_bridge_probe("alice", &t.id, "bridge/config", &config, 2_000).unwrap());
        let probe = store.bridge_probe("alice", &t.id).unwrap().expect("cached");
        assert_eq!(probe.agent_version.as_deref(), Some("0.7.26"), "the status half survives a config probe");
        assert_eq!(probe.probed_at, 2_000);
        assert_eq!(
            probe.readiness,
            Some(serde_json::json!({
                "role": "serve",
                "cp_url_configured": true,
                "oidc_credential": "none",
                "docker_available": false
            })),
            "paths and tool lists never reach the cache"
        );

        // A newer status probe replaces the version, keeps the readiness half.
        let newer = serde_json::json!({ "version": "0.7.27" });
        assert!(store.record_bridge_probe("alice", &t.id, "bridge/status", &newer, 3_000).unwrap());
        let probe = store.bridge_probe("alice", &t.id).unwrap().expect("cached");
        assert_eq!(probe.agent_version.as_deref(), Some("0.7.27"));
        assert_eq!(probe.probed_at, 3_000);
        assert!(probe.readiness.is_some(), "the config half survives a status probe");

        // Tools the cache doesn't track are ignored and leave the row untouched.
        assert!(!store
            .record_bridge_probe("alice", &t.id, "bridge/channel-members", &serde_json::json!([]), 4_000)
            .unwrap());
        assert_eq!(store.bridge_probe("alice", &t.id).unwrap().unwrap().probed_at, 3_000);

        // Owner-scoped both ways: a stranger neither reads nor writes it.
        assert_eq!(store.bridge_probe("bob", &t.id).unwrap(), None, "foreign subject reads None");
        assert!(!store.record_bridge_probe("bob", &t.id, "bridge/status", &newer, 5_000).unwrap());
        assert_eq!(store.bridge_probe("alice", &t.id).unwrap().unwrap().probed_at, 3_000, "bob's write was refused");
        assert!(!store.record_bridge_probe("alice", "no-such-tunnel", "bridge/status", &newer, 5_000).unwrap());

        // Deleted with the tunnel.
        assert!(store.revoke("alice", &t.id, 6_000).unwrap().is_some());
        assert_eq!(store.bridge_probe("alice", &t.id).unwrap(), None, "the cache row goes with the tunnel");
    }

    #[test]
    fn all_with_subject_and_bridge_probe_versions_feed_the_admin_agents_overview() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let a = store.create("alice", "agent-a", None).unwrap().created().unwrap();
        let b = store.create("bob", "agent-b", None).unwrap().created().unwrap();
        let _c = store.create("bob", "agent-c", None).unwrap().created().unwrap();
        let all = store.all_with_subject().unwrap();
        assert_eq!(all.len(), 3);
        let owner_of = |id: &str| all.iter().find(|(_, t)| t.id == id).map(|(s, _)| s.clone());
        assert_eq!(owner_of(&a.id).as_deref(), Some("alice"));
        assert_eq!(owner_of(&b.id).as_deref(), Some("bob"));
        // Same tunnels as `all()`.
        assert_eq!(all.iter().map(|(_, t)| t.clone()).collect::<Vec<_>>(), store.all().unwrap());

        assert!(store.bridge_probe_versions().unwrap().is_empty(), "nothing probed yet");
        // Readiness-only probe has no version -> absent; a status probe adds one.
        let config = serde_json::json!({ "role": "serve" });
        assert!(store.record_bridge_probe("bob", &b.id, "bridge/config", &config, 1_000).unwrap());
        assert!(store.bridge_probe_versions().unwrap().is_empty());
        let status = serde_json::json!({ "version": "0.7.26" });
        assert!(store.record_bridge_probe("alice", &a.id, "bridge/status", &status, 2_000).unwrap());
        let v = store.bridge_probe_versions().unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v.get(&a.id).map(String::as_str), Some("0.7.26"));
    }

    // ===== admin tunnel transfer =====

    fn ok_target() -> rusqlite::Result<bool> {
        Ok(true)
    }

    fn transferred(o: TransferTunnelOutcome) -> TransferReport {
        match o {
            TransferTunnelOutcome::Transferred(r) => r,
            other => panic!("expected Transferred, got {other:?}"),
        }
    }

    #[test]
    fn transfer_tunnel_moves_ownership_and_everything_owner_scoped_but_keeps_hostname_and_token() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();
        let other = store.create("alice", "other", Some("other.example.org")).unwrap().created().unwrap();
        store.set_require_login("alice", &t.id, true).unwrap();
        store.set_topology_link("alice", &t.id, Some("alice-topo")).unwrap();
        store.login_allowlist_add("alice", &t.id, "friend@example.org", 100).unwrap();
        let badge = store.enable_badge("alice", &t.id).unwrap().expect("badge");
        store.upsert_alert("alice", &t.id, "https://hooks.example.org/x", 300, 100).unwrap();
        store.grant("alice", &t.id, "carol").unwrap();
        store.grant("alice", &t.id, "bob").unwrap();
        store.record_bridge_probe("alice", &t.id, "bridge/status", &serde_json::json!({ "version": "1" }), 100).unwrap();
        let link = store.mint_share_link("alice", &t.id, Some("l"), 3600, false, 100).unwrap();
        assert!(matches!(link, ShareLinkMint::Minted { .. }), "{link:?}");

        let report = transferred(store.transfer_tunnel(&t.id, "alice", "bob", ok_target).unwrap());
        assert_eq!(report.tunnel.routing_token, t.routing_token, "routing token unchanged");
        assert_eq!(report.tunnel.hostname, t.hostname, "hostname unchanged");
        assert_eq!(report.cleared_topology_id.as_deref(), Some("alice-topo"));
        assert_eq!(report.target_owned_after, 1);

        // Appears for bob, gone for alice (her other tunnel stays).
        let bob: Vec<_> = store.list_for_subject("bob").unwrap().into_iter().map(|x| x.id).collect();
        assert_eq!(bob, vec![t.id.clone()]);
        let alice: Vec<_> = store.list_for_subject("alice").unwrap().into_iter().map(|x| x.id).collect();
        assert_eq!(alice, vec![other.id.clone()]);
        assert_eq!(store.routing_token("bob", &t.id).unwrap().as_deref(), Some(t.routing_token.as_str()));
        assert_eq!(store.routing_token("alice", &t.id).unwrap(), None);
        assert_eq!(store.routing_token_for_hostname("demo.example.org").unwrap().as_deref(), Some(t.routing_token.as_str()));

        // Owner-scoped satellites follow the tunnel.
        assert_eq!(store.badge_public_id("bob", &t.id).unwrap().as_deref(), Some(badge.as_str()));
        assert_eq!(store.badge_public_id("alice", &t.id).unwrap(), None);
        assert!(store.alert_for("bob", &t.id).unwrap().is_some());
        assert!(store.alert_for("alice", &t.id).unwrap().is_none());
        assert!(store.bridge_probe("bob", &t.id).unwrap().is_some());
        assert_eq!(store.share_links_for("bob", &t.id).unwrap().len(), 1);
        assert!(store.share_links_for("alice", &t.id).unwrap().is_empty());

        // Tunnel-owned config stays; topology link cleared; redundant grant to the new owner dropped.
        assert_eq!(store.require_login("bob", &t.id).unwrap(), Some(true));
        assert_eq!(store.topology_link("bob", &t.id).unwrap(), None);
        assert_eq!(store.login_allowlist_list("bob", &t.id).unwrap(), Some(vec!["friend@example.org".to_string()]));
        assert!(store.is_authorized("carol", &t.id).unwrap(), "other grantees keep access");
        assert_eq!(store.list_authorized_for_subject("bob").unwrap().len(), 1, "no duplicate row from the dropped grant");

        // The alert is deletable by the NEW owner only, i.e. it is not orphaned.
        assert!(!store.delete_alert("alice", &t.id).unwrap());
        assert!(store.delete_alert("bob", &t.id).unwrap());
    }

    #[test]
    fn transfer_tunnel_wrong_owner_unknown_id_and_repeat_are_distinguished_and_write_nothing() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();

        assert_eq!(store.transfer_tunnel(&t.id, "mallory", "bob", ok_target).unwrap(), TransferTunnelOutcome::OwnerMismatch);
        assert_eq!(store.transfer_tunnel("nope", "alice", "bob", ok_target).unwrap(), TransferTunnelOutcome::NotFound);
        assert!(store.owns("alice", &t.id).unwrap(), "refusals changed nothing");

        transferred(store.transfer_tunnel(&t.id, "alice", "bob", ok_target).unwrap());
        // Repeating the same request is a no-op, not an error and not a second move.
        match store.transfer_tunnel(&t.id, "alice", "bob", ok_target).unwrap() {
            TransferTunnelOutcome::AlreadyOwnedByTarget(x) => assert_eq!(x.routing_token, t.routing_token),
            other => panic!("{other:?}"),
        }
        // A DIFFERENT stale request (old owner -> third party) is still refused.
        assert_eq!(store.transfer_tunnel(&t.id, "alice", "carol", ok_target).unwrap(), TransferTunnelOutcome::OwnerMismatch);
        assert!(store.owns("bob", &t.id).unwrap());
    }

    #[test]
    fn transfer_tunnel_refuses_inside_the_transaction_when_the_target_is_gone() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let t = store.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();
        let out = store.transfer_tunnel(&t.id, "alice", "ghost", || Ok(false)).unwrap();
        assert_eq!(out, TransferTunnelOutcome::TargetMissing);
        assert!(store.owns("alice", &t.id).unwrap(), "nothing moved");
    }

    #[test]
    fn transfer_tunnel_ignores_the_targets_owned_tunnel_limit() {
        let store = SqliteTunnelStore::open_in_memory().unwrap();
        let mine = store.create_if_under_owned_limit("bob", "mine", Some("mine.example.org"), 1).unwrap();
        assert!(matches!(mine, CreateTunnelOutcome::Created(_)));
        let t = store.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();
        let r = transferred(store.transfer_tunnel(&t.id, "alice", "bob", ok_target).unwrap());
        assert_eq!(r.target_owned_after, 2, "admin override: bob is now above his limit of 1");
        assert!(matches!(
            store.create_if_under_owned_limit("bob", "x", Some("x.example.org"), 1).unwrap(),
            CreateTunnelOutcome::OverLimit
        ));
    }

    #[test]
    fn concurrent_transfers_of_one_tunnel_have_exactly_one_winner() {
        let dir = std::env::temp_dir().join(format!("ct-transfer-{}-{:x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let store = std::sync::Arc::new(SqliteTunnelStore::open(path.to_str().unwrap()).unwrap());
        let t = store.create("alice", "demo", Some("demo.example.org")).unwrap().created().unwrap();
        let targets = ["bob", "carol", "dave", "erin"];
        let handles: Vec<_> = targets
            .iter()
            .map(|to| {
                let (store, id, to) = (store.clone(), t.id.clone(), to.to_string());
                std::thread::spawn(move || (to.clone(), store.transfer_tunnel(&id, "alice", &to, ok_target).unwrap()))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, o)| matches!(o, TransferTunnelOutcome::Transferred(_)))
            .map(|(to, _)| to.clone())
            .collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(results
            .iter()
            .filter(|(to, _)| *to != winners[0])
            .all(|(_, o)| *o == TransferTunnelOutcome::OwnerMismatch));
        assert!(store.owns(&winners[0], &t.id).unwrap());
        let owners: usize = targets.iter().filter(|s| store.owns(s, &t.id).unwrap()).count();
        assert_eq!(owners, 1, "exactly one owner afterwards");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===== admin channel transfer =====

    fn channel_rows(s: &SqliteChannelStore, ch: &ChannelId) -> Vec<i64> {
        CHANNEL_DEPENDENT_TABLES
            .iter()
            .map(|t| {
                s.writer
                    .lock_safe()
                    .query_row(&format!("SELECT COUNT(*) FROM {t} WHERE channel = ?1"), params![&ch.0[..]], |r| r.get(0))
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn transfer_channel_moves_only_the_owner_and_leaves_operator_members_and_grants_working() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x41; 32]);
        let other = ChannelId([0x42; 32]);
        let op = [0x51u8; 32];
        let (m1, m2) = ([0xa1u8; 32], [0xa2u8; 32]);
        assert!(s.register_channel(&ch, &op, "alice").unwrap());
        assert!(s.register_channel(&other, &[0x52u8; 32], "alice").unwrap());
        assert!(s.add_member(&ch, "alice", &m1, &[0xb1u8; 32], &[0u8; 64]).unwrap());
        assert!(s.allowlist_add(&ch, "alice", "nat@example.com", 1_000).unwrap());
        assert!(s.claim_via_allowlist(&ch, "nat@example.com", &m2, &[0xb2u8; 32], &[0u8; 64], 2_000, Some("subj-nat")).unwrap().claimed());
        assert_eq!(s.deposit_grant(&ch, "alice", &m2, "aa", 2_100).unwrap(), GrantDepositOutcome::Deposited);
        assert_eq!(s.revoke_grant(&ch, &[0x77u8; 32], 9_999_999_999, 2_200).unwrap(), Some(true));
        let (token, _) = s.mint_claim_invite(&ch, "alice", &[0xa3u8; 32], &[0xb3u8; 32], &[0u8; 64], Some("l"), 2_300).unwrap().unwrap();
        // A member taken out again leaves its removal mark behind (the last dependent table).
        assert!(s.add_member(&ch, "alice", &[0xa5u8; 32], &[0u8; 32], &[0u8; 64]).unwrap());
        assert!(s.remove_member(&ch, "alice", &[0xa5u8; 32]).unwrap());
        let before = channel_rows(&s, &ch);
        assert!(before.iter().all(|n| *n >= 1), "fixture fills every dependent table: {before:?}");

        let out = s.transfer_channel(&ch, "alice", "bob", || Ok(true)).unwrap();
        assert_eq!(
            out,
            TransferChannelOutcome::Transferred(ChannelTransferReport { member_count: 2, target_owned_after: 1 })
        );

        // Owner flipped; her other channel stays hers.
        assert_eq!(s.channel_owner(&ch).unwrap().as_deref(), Some("bob"));
        assert_eq!(s.channels_owned_by("bob").unwrap(), vec![ch.clone()]);
        assert_eq!(s.channels_owned_by("alice").unwrap(), vec![other]);
        // Operator key and admission unchanged (the edge's lookup).
        assert_eq!(s.operator_pubkey(&ch).unwrap(), Some(op));
        assert_eq!(s.authorize_holder(&ch, &m1).unwrap(), Some(op));
        assert_eq!(s.authorize_holder(&ch, &m2).unwrap(), Some(op));
        // Every dependent table byte-for-byte the same row counts; history not rewritten.
        assert_eq!(channel_rows(&s, &ch), before);
        assert_eq!(s.deposited_grants_for_subject(&ch, "subj-nat").unwrap(), vec![(m2, Some("aa".to_string()))]);
        // A pending invite minted by the old owner is still redeemable.
        assert!(matches!(s.claim_invite(&token, 2_400).unwrap(), ClaimInviteLookup::Valid(_)));
        // Owner-gated operations moved with the owner.
        assert!(!s.add_member(&ch, "alice", &[0xa4u8; 32], &[0u8; 32], &[0u8; 64]).unwrap());
        assert!(s.add_member(&ch, "bob", &[0xa4u8; 32], &[0u8; 32], &[0u8; 64]).unwrap());
        assert_eq!(s.members_of(&ch, "alice").unwrap(), None);
        assert_eq!(s.members_of(&ch, "bob").unwrap().map(|m| m.len()), Some(3));
        assert_eq!(s.deposit_grant(&ch, "alice", &m1, "bb", 3_000).unwrap(), GrantDepositOutcome::NotOwner);
        assert_eq!(s.deposit_grant(&ch, "bob", &m1, "bb", 3_000).unwrap(), GrantDepositOutcome::Deposited);
    }

    #[test]
    fn transfer_channel_wrong_owner_unknown_target_missing_and_repeat_write_nothing() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x43; 32]);
        assert!(s.register_channel(&ch, &[0x53u8; 32], "alice").unwrap());
        assert_eq!(s.transfer_channel(&ch, "mallory", "bob", || Ok(true)).unwrap(), TransferChannelOutcome::OwnerMismatch);
        assert_eq!(s.transfer_channel(&ChannelId([9; 32]), "alice", "bob", || Ok(true)).unwrap(), TransferChannelOutcome::NotFound);
        assert_eq!(s.transfer_channel(&ch, "alice", "ghost", || Ok(false)).unwrap(), TransferChannelOutcome::TargetMissing);
        assert_eq!(s.channel_owner(&ch).unwrap().as_deref(), Some("alice"), "refusals changed nothing");

        assert!(matches!(s.transfer_channel(&ch, "alice", "bob", || Ok(true)).unwrap(), TransferChannelOutcome::Transferred(_)));
        assert_eq!(s.transfer_channel(&ch, "alice", "bob", || Ok(true)).unwrap(), TransferChannelOutcome::AlreadyOwnedByTarget);
        // The target check is not even consulted for an idempotent repeat.
        assert_eq!(s.transfer_channel(&ch, "alice", "bob", || Ok(false)).unwrap(), TransferChannelOutcome::AlreadyOwnedByTarget);
        // A different stale request (old owner -> third party) is still refused.
        assert_eq!(s.transfer_channel(&ch, "alice", "carol", || Ok(true)).unwrap(), TransferChannelOutcome::OwnerMismatch);
        assert_eq!(s.channel_owner(&ch).unwrap().as_deref(), Some("bob"));
    }

    #[test]
    fn transfer_channel_ignores_the_targets_owned_channel_limit() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let mine = ChannelId([0x44; 32]);
        let ch = ChannelId([0x45; 32]);
        assert_eq!(
            s.register_channel_if_under_owned_limit(&mine, &[1u8; 32], "bob", 1, false).unwrap(),
            RegisterChannelOutcome::Registered
        );
        assert!(s.register_channel(&ch, &[2u8; 32], "alice").unwrap());
        match s.transfer_channel(&ch, "alice", "bob", || Ok(true)).unwrap() {
            TransferChannelOutcome::Transferred(r) => assert_eq!(r.target_owned_after, 2, "admin override above limit 1"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            s.register_channel_if_under_owned_limit(&ChannelId([0x46; 32]), &[3u8; 32], "bob", 1, false).unwrap(),
            RegisterChannelOutcome::OverLimit
        );
    }

    #[test]
    fn concurrent_transfers_of_one_channel_have_exactly_one_winner() {
        let dir = std::env::temp_dir().join(format!("ct-chtransfer-{}-{:x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.db");
        let store = std::sync::Arc::new(SqliteChannelStore::open(path.to_str().unwrap()).unwrap());
        let ch = ChannelId([0x47; 32]);
        assert!(store.register_channel(&ch, &[4u8; 32], "alice").unwrap());
        assert!(store.add_member(&ch, "alice", &[0xa1u8; 32], &[0u8; 32], &[0u8; 64]).unwrap());
        let targets = ["bob", "carol", "dave", "erin"];
        let handles: Vec<_> = targets
            .iter()
            .map(|to| {
                let (store, ch, to) = (store.clone(), ch.clone(), to.to_string());
                std::thread::spawn(move || (to.clone(), store.transfer_channel(&ch, "alice", &to, || Ok(true)).unwrap()))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, o)| matches!(o, TransferChannelOutcome::Transferred(_)))
            .map(|(to, _)| to.clone())
            .collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(results.iter().filter(|(to, _)| *to != winners[0]).all(|(_, o)| *o == TransferChannelOutcome::OwnerMismatch));
        assert_eq!(store.channel_owner(&ch).unwrap().as_deref(), Some(winners[0].as_str()));
        assert!(store.is_member(&ch, &[0xa1u8; 32]).unwrap(), "member untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn topology_edge_db(tag: &str) -> String {
        let dir = std::env::temp_dir().join(format!("ct-topo-{tag}-{}-{:x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("t.db").to_string_lossy().into_owned()
    }

    fn edges_of(path: &str) -> Vec<(String, String, String)> {
        let c = Connection::open(path).unwrap();
        let mut st = c.prepare("SELECT topology, a, b FROM topology_edges ORDER BY topology, a, b").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(|r| r.unwrap()).collect()
    }

    /// A start with nothing to migrate must not rewrite the edge table (it used to DELETE and
    /// re-INSERT every row at every start), and a migration that fails halfway must leave the
    /// edges as they were instead of an empty table.
    #[test]
    fn topology_edge_case_migration_runs_only_when_needed_and_is_all_or_nothing() {
        let path = topology_edge_db("mig");
        {
            let s = SqliteTopologyStore::open(&path).unwrap();
            let w = s.writer.lock_safe();
            w.execute("INSERT INTO topology_edges (topology, a, b) VALUES ('t1', 'aa', 'bb')", []).unwrap();
        }
        // Nothing to migrate: a trigger that aborts every INSERT/DELETE proves the table is not touched.
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TRIGGER no_ins BEFORE INSERT ON topology_edges BEGIN SELECT RAISE(ABORT, 'rewritten'); END;
                 CREATE TRIGGER no_del BEFORE DELETE ON topology_edges BEGIN SELECT RAISE(ABORT, 'rewritten'); END;",
            )
            .unwrap();
        }
        SqliteTopologyStore::open(&path).expect("an already-lowercase table is left alone");
        assert_eq!(edges_of(&path), vec![("t1".into(), "aa".into(), "bb".into())]);

        // Mixed case + a failure inside the migration: nothing is lost.
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "DROP TRIGGER no_del; DROP TRIGGER no_ins;
                 INSERT INTO topology_edges (topology, a, b) VALUES ('t1', 'Cc', 'dd');
                 CREATE TRIGGER no_ins BEFORE INSERT ON topology_edges BEGIN SELECT RAISE(ABORT, 'rewritten'); END;",
            )
            .unwrap();
        }
        assert!(SqliteTopologyStore::open(&path).is_err(), "the INSERT half aborts");
        assert_eq!(
            edges_of(&path),
            vec![("t1".into(), "Cc".into(), "dd".into()), ("t1".into(), "aa".into(), "bb".into())],
            "rolled back, the edges are all still there"
        );

        // Without the failure the migration still normalises and de-duplicates.
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("DROP TRIGGER no_ins; INSERT INTO topology_edges (topology, a, b) VALUES ('t1', 'AA', 'BB');").unwrap();
        }
        SqliteTopologyStore::open(&path).unwrap();
        assert_eq!(edges_of(&path), vec![("t1".into(), "aa".into(), "bb".into()), ("t1".into(), "cc".into(), "dd".into())]);
    }

    /// F19: a damaged policy row must not read as "unrestricted".
    #[test]
    fn an_unparsable_access_policy_fails_closed_everywhere_it_is_read() {
        let t = SqliteTunnelStore::open_in_memory().unwrap();
        let tun = t.create("alice", "site", Some("a.example")).unwrap().created().unwrap();
        t.writer
            .lock_safe()
            .execute(
                "INSERT INTO tunnel_access_policies (tunnel_id, subject, policy_json, updated_at) VALUES (?1, 'alice', '{broken', 1)",
                params![tun.id],
            )
            .unwrap();
        let p = t.access_policy("alice", &tun.id).unwrap().expect("a damaged row is a policy, not an absence");
        assert!(p.is_expired(1_000_000), "closed: {p:?}");
        assert!(t.access_policy_batch("alice", &[tun.id.as_str()]).unwrap().get(&tun.id).unwrap().is_expired(1_000_000));
        assert!(t.access_policy_for_token(&tun.routing_token).unwrap().unwrap().is_expired(1_000_000));
        assert!(t.access_policies_by_token().unwrap().get(&tun.routing_token).unwrap().is_expired(1_000_000));
        // The owner can still clear it (and then it is unrestricted again).
        assert!(t.clear_access_policy("alice", &tun.id).unwrap());
        assert!(t.access_policy("alice", &tun.id).unwrap().is_none());
    }

    /// F18: the capped list inserts refuse only NEW entries.
    #[test]
    fn allow_list_and_grant_caps_refuse_only_new_entries() {
        let t = SqliteTunnelStore::open_in_memory().unwrap();
        let a = t.create("alice", "one", Some("one.example")).unwrap().created().unwrap();
        let b = t.create("alice", "two", Some("two.example")).unwrap().created().unwrap();
        // Per tunnel.
        assert_eq!(t.login_allowlist_add_capped("alice", &a.id, "x@e.com", 1, 2, 10).unwrap(), AddOutcome::Added);
        assert_eq!(t.login_allowlist_add_capped("alice", &a.id, "y@e.com", 1, 2, 10).unwrap(), AddOutcome::Added);
        assert_eq!(t.login_allowlist_add_capped("alice", &a.id, "z@e.com", 1, 2, 10).unwrap(), AddOutcome::OverLimit);
        assert_eq!(t.login_allowlist_add_capped("alice", &a.id, "X@E.com", 2, 2, 10).unwrap(), AddOutcome::Added, "a listed address is refreshed");
        assert_eq!(t.login_allowlist_add_capped("alice", &a.id, "svc-account", 1, 0, 10).unwrap(), AddOutcome::OverLimit);
        // Per owner, across tunnels.
        assert_eq!(t.login_allowlist_add_capped("alice", &b.id, "p@e.com", 1, 5, 2).unwrap(), AddOutcome::OverLimit);
        assert_eq!(t.login_allowlist_add_capped("alice", &b.id, "x@e.com", 1, 5, 2).unwrap(), AddOutcome::OverLimit, "listed on another tunnel is still new HERE");
        assert_eq!(t.login_allowlist_add_capped("alice", &b.id, "p@e.com", 1, 5, 3).unwrap(), AddOutcome::Added, "room again under a higher owner cap");
        // Someone else's tunnel.
        assert_eq!(t.login_allowlist_add_capped("mallory", &a.id, "m@e.com", 1, 9, 9).unwrap(), AddOutcome::NotOwner);

        // Grants.
        assert_eq!(t.grant_capped("alice", &a.id, "g1", 2).unwrap(), AddOutcome::Added);
        assert_eq!(t.grant_capped("alice", &a.id, "g2", 2).unwrap(), AddOutcome::Added);
        assert_eq!(t.grant_capped("alice", &a.id, "g3", 2).unwrap(), AddOutcome::OverLimit);
        assert_eq!(t.grant_capped("alice", &a.id, "g1", 0).unwrap(), AddOutcome::Added, "re-granting never counts");
        assert_eq!(t.grant_capped("mallory", &a.id, "g9", 9).unwrap(), AddOutcome::NotOwner);
    }

    /// Portal 14: viewing the Install page repeatedly leaves a bounded number of tokens.
    #[test]
    fn join_tokens_minted_per_page_view_are_bounded_and_redeemed_ones_untouched() {
        let e = SqliteEnrollment::open_in_memory().unwrap();
        let tenant = TenantId("alice".into());
        let first = e.issue_join_token_keeping_newest(&tenant, 1_000, 3).unwrap();
        for _ in 0..5 {
            e.issue_join_token_keeping_newest(&tenant, 1_000, 3).unwrap();
        }
        let n: i64 = e.conn.lock_safe().query_row("SELECT COUNT(*) FROM join_tokens WHERE tenant = 'alice'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 3);
        let still_there: i64 = e
            .conn
            .lock_safe()
            .query_row("SELECT COUNT(*) FROM join_tokens WHERE token = ?1", params![&first.0[..]], |r| r.get(0))
            .unwrap();
        assert_eq!(still_there, 0, "the oldest unredeemed token was dropped");
    }

    /// F2/F12: the all-or-nothing room registration and the per-owner caps.
    #[test]
    fn room_registration_is_all_or_nothing_and_caps_only_new_rows() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let op = [7u8; 32];
        let ids: Vec<ChannelId> = (0..3u8).map(|i| ChannelId([i + 1; 32])).collect();
        assert_eq!(s.register_channels_all_or_nothing(&ids, &op, "alice", 2).unwrap(), RoomRegisterOutcome::OverLimit);
        assert!(s.channels_owned_by("alice").unwrap().is_empty(), "nothing written when over the cap");
        assert_eq!(s.register_channels_all_or_nothing(&ids, &op, "alice", 3).unwrap(), RoomRegisterOutcome::Registered);
        // Replay above the cap (cap lowered later): nothing is new, so it still passes.
        assert_eq!(s.register_channels_all_or_nothing(&ids, &op, "alice", 1).unwrap(), RoomRegisterOutcome::Registered);
        // One pair is foreign: nothing of the request is written.
        let mixed = vec![ChannelId([9; 32]), ids[0].clone()];
        assert_eq!(s.register_channels_all_or_nothing(&mixed, &op, "bob", 10).unwrap(), RoomRegisterOutcome::OwnedByAnother(1));
        assert!(s.channels_owned_by("bob").unwrap().is_empty());
        assert_eq!(s.register_channels_all_or_nothing(&ids[..1], &[8u8; 32], "alice", 10).unwrap(), RoomRegisterOutcome::OperatorMismatch(0));
    }

    #[test]
    fn topologies_and_networks_are_capped_per_owner_but_existing_ones_stay_usable() {
        let t = SqliteTopologyStore::open_in_memory().unwrap();
        assert_eq!(t.create_topology_capped("alice", "t1", "n1", 2).unwrap(), TopologyCreate::Created);
        assert_eq!(t.create_topology_capped("alice", "t2", "n2", 2).unwrap(), TopologyCreate::Created);
        assert_eq!(t.create_topology_capped("alice", "t3", "n3", 2).unwrap(), TopologyCreate::OverLimit);
        assert_eq!(t.create_topology_capped("alice", "t1", "n9", 2).unwrap(), TopologyCreate::Clash);
        assert_eq!(t.create_topology_capped("bob", "t3", "n3", 2).unwrap(), TopologyCreate::Created, "the cap is per owner");
        assert_eq!(t.list_topologies("alice").unwrap().len(), 2);

        let n = SqliteNetworkStore::open_in_memory().unwrap();
        let net = ct_common::policy::Network::default();
        assert!(n.put_capped("alice", "a", &net, 1).unwrap());
        assert!(!n.put_capped("alice", "b", &net, 1).unwrap(), "a second network is over the cap");
        assert!(n.put_capped("alice", "a", &net, 1).unwrap(), "replacing the one they have is always allowed");
        assert!(n.put_capped("alice", "a", &net, 0).unwrap(), "even above a cap lowered later");
    }

    #[test]
    fn removed_means_removed_also_through_the_allow_list_and_with_a_new_key() {
        let s = SqliteChannelStore::open_in_memory().unwrap();
        let ch = ChannelId([0x61; 32]);
        let (k1, k2, k3) = ([0xa1u8; 32], [0xa2u8; 32], [0xa3u8; 32]);
        let n = [0xb1u8; 32];
        assert!(s.register_channel(&ch, &[0x71u8; 32], "owner").unwrap());
        assert!(s.allowlist_add(&ch, "owner", "Nat@Example.com", 1_000).unwrap());
        assert!(s.allowlist_add(&ch, "owner", "other@example.com", 1_000).unwrap());
        assert!(s.claim_via_allowlist(&ch, "nat@example.com", &k1, &n, &[0u8; 64], 2_000, Some("subj-nat")).unwrap().claimed());
        assert_eq!(s.member_claim_email(&ch, &k1).unwrap().as_deref(), Some("nat@example.com"));

        // Removing the member takes the allow-list entry it came through with it.
        assert!(s.remove_member(&ch, "owner", &k1).unwrap());
        assert!(!s.allowlist_contains(&ch, "nat@example.com").unwrap(), "the allow-list entry goes too");
        assert!(s.allowlist_contains(&ch, "other@example.com").unwrap(), "other entries stay");

        // Same key, a NEW key of the same account, a new key with the same e-mail on a new account:
        // all refused, even though the e-mail is put back on the list by someone else's route
        // (simulated by a direct row, as the owner's own add would clear the mark).
        s.writer.lock_safe().execute(
            "INSERT INTO channel_allowlist (channel, email, added_by, added_at) VALUES (?1, 'nat@example.com', 'owner', 1)",
            params![&ch.0[..]],
        ).unwrap();
        for (holder, subject) in [(&k1, Some("subj-nat")), (&k2, Some("subj-nat")), (&k2, Some("subj-other")), (&k3, None)] {
            assert_eq!(
                s.claim_via_allowlist(&ch, "nat@example.com", holder, &n, &[0u8; 64], 3_000, subject).unwrap(),
                ClaimOutcome::RemovedByOwner,
                "{holder:?} {subject:?}"
            );
            assert!(!s.is_member(&ch, holder).unwrap());
        }
        // Somebody else on the list is unaffected.
        assert!(s.claim_via_allowlist(&ch, "other@example.com", &k3, &n, &[0u8; 64], 3_000, Some("subj-o")).unwrap().claimed());

        // The same account, other e-mail on the list, new key: refused by the account.
        assert!(s.allowlist_add(&ch, "owner", "nat2@example.com", 4_000).unwrap());
        assert_eq!(
            s.claim_via_allowlist(&ch, "nat2@example.com", &k2, &n, &[0u8; 64], 4_100, Some("subj-nat")).unwrap(),
            ClaimOutcome::RemovedByOwner
        );

        // Only the owner's deliberate act clears it: adding the e-mail again ...
        assert!(s.allowlist_add(&ch, "owner", "nat@example.com", 5_000).unwrap());
        assert!(s.claim_via_allowlist(&ch, "nat@example.com", &k2, &n, &[0u8; 64], 5_100, Some("subj-nat")).unwrap().claimed());
        // ... or adding the member (here a removed holder without any known account).
        assert!(s.add_member(&ch, "owner", &k3, &n, &[0u8; 64]).unwrap());
        assert!(s.remove_member(&ch, "owner", &k3).unwrap());
        assert!(s.removal_blocks_claim(&ch, &k3, None, None, None).unwrap());
        assert!(s.add_member(&ch, "owner", &k3, &n, &[0u8; 64]).unwrap());
        assert!(!s.removal_blocks_claim(&ch, &k3, None, None, None).unwrap());
        // `since`: an invitation minted after the removal is the owner's own decision.
        assert!(s.remove_member(&ch, "owner", &k3).unwrap());
        assert!(s.removal_blocks_claim(&ch, &k3, None, None, Some(1)).unwrap());
        assert!(!s.removal_blocks_claim(&ch, &k3, None, None, Some(u32::MAX as u64)).unwrap());
    }
}

/// ADR-0030: the key origin of a ct-wrap web application host, claimed with it.
#[cfg(test)]
mod key_host_tests {
    use super::*;

    fn created(o: rusqlite::Result<CreateTunnelOutcome>) -> SubjectTunnel {
        o.unwrap().created().expect("claimed")
    }

    fn refused(o: rusqlite::Result<CreateTunnelOutcome>) -> String {
        match o.unwrap() {
            CreateTunnelOutcome::HostnameRefused(why) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_web_application_host_claims_its_key_host_in_the_same_row_and_releases_it_with_the_row() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let t = created(s.create_wrap_host("alice", "app", "app.example.org", Some(1)));
        // Same row: same owner, same routing token, same lifetime.
        assert_eq!(s.key_host_of(&t.id).unwrap().as_deref(), Some("app-keys.example.org"));
        assert_eq!(s.routing_token_for_name("app-keys.example.org").unwrap().as_deref(), Some(t.routing_token.as_str()));
        assert_eq!(s.routing_token_for_name("app.example.org").unwrap(), s.routing_token_for_name("app-keys.example.org").unwrap());
        assert_eq!(s.app_host_of_key_host("app-keys.example.org").unwrap().as_deref(), Some("app.example.org"));
        assert_eq!(s.tunnel_host_of_name("app-keys.example.org").unwrap(), "app.example.org");
        assert_eq!(s.tunnel_host_of_name("app.example.org").unwrap(), "app.example.org");
        assert_eq!(s.key_hosts_by_token().unwrap().get(&t.routing_token).map(String::as_str), Some("app-keys.example.org"));
        // The limit still counts one tunnel, not two.
        assert!(matches!(s.create_wrap_host("alice", "b", "b.example.org", Some(1)), Ok(CreateTunnelOutcome::OverLimit)));
        // Nobody can take the name, as an ordinary tunnel either, even its own owner.
        for who in ["alice", "bob"] {
            assert!(matches!(s.create(who, "x", Some("app-keys.example.org")), Ok(CreateTunnelOutcome::HostnameTaken)), "{who}");
        }
        // Revoke releases both: the names are free again, for another account.
        s.revoke("alice", &t.id, 1).unwrap().unwrap();
        assert!(s.key_hosts_by_token().unwrap().is_empty());
        assert_eq!(s.app_host_of_key_host("app-keys.example.org").unwrap(), None);
        created(s.create_wrap_host("bob", "app", "app.example.org", None));
    }

    #[test]
    fn nobody_claims_the_key_origin_of_somebody_elses_host_or_the_host_of_somebody_elses_key_origin() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        created(s.create("alice", "x", Some("x.example.org")));
        // <x>-keys while <x> belongs to somebody else: as an ordinary tunnel, as an application host.
        assert!(refused(s.create("bob", "k", Some("x-keys.example.org"))).contains("x.example.org"));
        assert!(refused(s.create_if_under_owned_limit("bob", "k", Some("x-keys.example.org"), 5)).contains("another account"));
        assert!(refused(s.create_wrap_host("bob", "k", "x-keys.example.org", None)).contains("another account"));
        // The reverse: <x> while <x>-keys belongs to somebody else (nothing on the owner's side
        // needs to be a web application host: the name is what is reserved).
        created(s.create("bob", "y-k", Some("y-keys.example.org")));
        assert!(refused(s.create("alice", "y", Some("y.example.org"))).contains("y-keys.example.org"));
        assert!(refused(s.create_wrap_host("alice", "y", "y.example.org", None)).contains("another account"));
        // The key origin of a claimed wrap host, claimed by a third account: refused as a
        // pair, not only as a taken name.
        created(s.create_wrap_host("alice", "w", "w.example.org", None));
        assert!(matches!(s.create("bob", "k", Some("w-keys.example.org")), Ok(CreateTunnelOutcome::HostnameTaken)));
        // The managed-domain path (no tunnel claim) asks the same question.
        assert!(s.pair_refusal("x-keys.example.org").unwrap().is_some());
        assert!(s.pair_refusal("w-keys.example.org").unwrap().is_some());
        assert!(s.pair_refusal("unrelated.example.org").unwrap().is_none());
        // Other zones and other labels are unaffected.
        created(s.create("bob", "z", Some("x-keys.example.net")));
        created(s.create("bob", "z2", Some("xx-keys.example.org")));
    }

    #[test]
    fn the_same_account_may_hold_both_names_of_an_ordinary_pair_but_not_make_one_a_key_origin() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        created(s.create("alice", "k", Some("x-keys.example.org")));
        // x cannot be claimed as a web application host: its key origin is a tunnel's hostname.
        let why = refused(s.create_wrap_host("alice", "x2", "x.example.org", None));
        assert!(why.contains("x-keys.example.org"), "{why}");
        assert_eq!(s.list_for_subject("alice").unwrap().len(), 1, "nothing was claimed");
        // As an ordinary tunnel it is fine for the same account, and cannot become one afterwards.
        created(s.create("alice", "x", Some("x.example.org")));
        let id = s.list_for_subject("alice").unwrap().iter().find(|t| t.hostname.as_deref() == Some("x.example.org")).unwrap().id.clone();
        match s.add_key_host(&id, Some("alice")).unwrap() {
            AddKeyHost::Refused(why) => assert!(why.contains("already the hostname of a tunnel"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(s.key_host_of(&id).unwrap(), None);
    }

    #[test]
    fn labels_that_cannot_have_a_key_origin_are_refused_for_web_application_hosts_with_the_reason() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let why = refused(s.create_wrap_host("alice", "k", "my-keys.example.org", None));
        assert!(why.contains("-keys"), "{why}");
        let long = format!("{}.example.org", "a".repeat(59));
        let why = refused(s.create_wrap_host("alice", "l", &long, None));
        assert!(why.contains("58"), "{why}");
        let why = refused(s.create_wrap_host("alice", "s", "localhost", None));
        assert!(why.contains("parent domain"), "{why}");
        assert_eq!(s.list_for_subject("alice").unwrap().len(), 0, "nothing was claimed");
        // 58 characters is the longest that fits; an ordinary tunnel is not subject to the rule.
        created(s.create_wrap_host("alice", "ok", &format!("{}.example.org", "a".repeat(58)), None));
        created(s.create("alice", "long", Some(&long)));
    }

    #[test]
    fn a_tunnel_that_is_already_called_keys_keeps_working_and_only_its_partner_name_is_reserved() {
        let dir = std::env::temp_dir().join(format!("ct-keyhost-{}-{:x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let token = {
            let s = SqliteTunnelStore::open(path.to_str().unwrap()).unwrap();
            // A row from before the rule: written without it (the same INSERT the old code ran).
            s.writer
                .lock_safe()
                .execute(
                    "INSERT INTO subject_tunnels (id, subject, name, hostname, created_at, routing_token)
                     VALUES ('old', 'alice', 'old-keys', 'old-keys.example.org', 1, 'tok-old')",
                    [],
                )
                .unwrap();
            "tok-old".to_string()
        };
        // Reopened (the boot report runs, non-fatal): the tunnel is untouched and resolves as before.
        let s = SqliteTunnelStore::open(path.to_str().unwrap()).unwrap();
        assert_eq!(s.routing_token_for_hostname("old-keys.example.org").unwrap(), Some(token.clone()));
        assert_eq!(s.require_login_for_hostname("old-keys.example.org").unwrap(), false);
        assert_eq!(s.key_host_of("old").unwrap(), None);
        assert_eq!(s.tunnel_host_of_name("old-keys.example.org").unwrap(), "old-keys.example.org");
        // Its partner name is reserved for its owner.
        assert!(refused(s.create("bob", "o", Some("old.example.org"))).contains("old-keys.example.org"));
        created(s.create("alice", "o", Some("old.example.org")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adding_the_key_origin_to_an_existing_host_is_owner_scoped_and_idempotent() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let t = created(s.create("alice", "app", Some("app.example.org")));
        assert_eq!(s.key_host_of(&t.id).unwrap(), None);
        assert_eq!(s.add_key_host(&t.id, Some("bob")).unwrap(), AddKeyHost::NotFound, "not the owner's");
        assert_eq!(s.add_key_host("nope", None).unwrap(), AddKeyHost::NotFound);
        assert_eq!(s.add_key_host(&t.id, Some("alice")).unwrap(), AddKeyHost::Added("app-keys.example.org".into()));
        assert_eq!(s.add_key_host(&t.id, Some("alice")).unwrap(), AddKeyHost::AlreadyHad("app-keys.example.org".into()));
        assert_eq!(s.add_key_host(&t.id, None).unwrap(), AddKeyHost::AlreadyHad("app-keys.example.org".into()), "the operator's repeat too");
        assert_eq!(s.key_host_of(&t.id).unwrap().as_deref(), Some("app-keys.example.org"));
        // Taken in between by somebody else: the name was reserved by the pair rule all along.
        let u = created(s.create("alice", "b", Some("b.example.org")));
        assert!(matches!(s.create("bob", "k", Some("b-keys.example.org")), Ok(CreateTunnelOutcome::HostnameRefused(_))));
        assert_eq!(s.add_key_host(&u.id, None).unwrap(), AddKeyHost::Added("b-keys.example.org".into()));
        s.clear_key_host(&u.id).unwrap();
        assert_eq!(s.key_host_of(&u.id).unwrap(), None);
        // A tunnel without a hostname, and one whose label cannot have a key origin.
        let m = created(s.create("alice", "mesh", None));
        assert!(matches!(s.add_key_host(&m.id, None).unwrap(), AddKeyHost::Refused(_)));
        let k = created(s.create("alice", "k", Some("c-keys.example.org")));
        assert!(matches!(s.add_key_host(&k.id, None).unwrap(), AddKeyHost::Refused(why) if why.contains("-keys")));
    }

    #[test]
    fn transfer_and_rename_keep_the_key_origin_with_its_tunnel() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let t = created(s.create_wrap_host("alice", "app", "app.example.org", None));
        // Rename is the display name only: the hostname and the key origin do not move.
        assert!(s.rename("alice", &t.id, "renamed").unwrap());
        assert_eq!(s.key_host_of(&t.id).unwrap().as_deref(), Some("app-keys.example.org"));
        // Transfer moves the owner and nothing the data plane keys on: the key origin follows
        // (it is the same row), the token is the same, so both names serve the new owner.
        let moved = s.transfer_tunnel(&t.id, "alice", "bob", || Ok(true)).unwrap();
        assert!(matches!(moved, TransferTunnelOutcome::Transferred(_)));
        assert!(s.owns("bob", &t.id).unwrap() && !s.owns("alice", &t.id).unwrap());
        assert_eq!(s.key_host_of(&t.id).unwrap().as_deref(), Some("app-keys.example.org"));
        assert_eq!(s.routing_token_for_name("app-keys.example.org").unwrap().as_deref(), Some(t.routing_token.as_str()));
        // The previous owner gets nothing back by claiming the pair: it is bob's.
        assert!(matches!(s.create("alice", "x", Some("app-keys.example.org")), Ok(CreateTunnelOutcome::HostnameTaken)));
    }

    #[test]
    fn the_registry_compares_tokens_over_the_whole_pair() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let t = created(s.create_wrap_host("alice", "app", "app.example.org", None));
        let other = created(s.create("bob", "o", Some("o.example.org")));
        for name in ["app.example.org", "app-keys.example.org"] {
            assert_eq!(s.routing_tokens_pairing(name).unwrap(), vec![t.routing_token.clone()], "{name}");
        }
        // A name that is not registered as a key origin but pairs with a host is covered too.
        assert_eq!(s.routing_tokens_pairing("o-keys.example.org").unwrap(), vec![other.routing_token.clone()]);
        assert!(s.routing_tokens_pairing("free.example.org").unwrap().is_empty());
    }

    #[test]
    fn the_schema_refuses_what_the_claim_paths_would_have_refused() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        created(s.create_wrap_host("alice", "app", "app.example.org", None));
        created(s.create("alice", "o", Some("o.example.org")));
        let w = s.writer.lock_safe();
        // A hostname equal to a key origin; a key origin equal to a hostname; two equal key origins.
        for sql in [
            "INSERT INTO subject_tunnels (id, subject, name, hostname, created_at, routing_token) VALUES ('1','m','n','app-keys.example.org',1,'t1')",
            "INSERT INTO subject_tunnels (id, subject, name, hostname, created_at, routing_token, key_host) VALUES ('2','m','n','p.example.org',1,'t2','o.example.org')",
            "INSERT INTO subject_tunnels (id, subject, name, hostname, created_at, routing_token, key_host) VALUES ('3','m','n','q.example.org',1,'t3','app-keys.example.org')",
            "UPDATE subject_tunnels SET key_host = 'o.example.org' WHERE hostname = 'app.example.org'",
        ] {
            let e = w.execute(sql, []).unwrap_err().to_string();
            assert!(e.contains("collide") || e.contains("UNIQUE"), "{sql}: {e}");
        }
        assert_eq!(w.query_row("SELECT COUNT(*) FROM subject_tunnels", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    }

    #[test]
    fn two_claimants_of_one_pair_have_exactly_one_winner() {
        let dir = std::env::temp_dir().join(format!("ct-keyhost-race-{}-{:x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = std::sync::Arc::new(SqliteTunnelStore::open(dir.join("t.db").to_str().unwrap()).unwrap());
        // Each round: A claims <x> as a web application host, B claims <x>-keys as an ordinary
        // tunnel, C claims <x> too; started together. One may win, the rest are refused, and the
        // names end up with one owner.
        for round in 0..40 {
            let (app, keys) = (format!("r{round}.example.org"), format!("r{round}-keys.example.org"));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
            let spawn = |who: &'static str, host: String, wrap: bool| {
                let (s, b) = (s.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    let o = if wrap { s.create_wrap_host(who, "n", &host, None) } else { s.create(who, "n", Some(&host)) };
                    (who, o.unwrap())
                })
            };
            let hs = [spawn("alice", app.clone(), true), spawn("bob", keys.clone(), false), spawn("carol", app.clone(), false)];
            let results: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
            let winners: Vec<_> = results.iter().filter(|(_, o)| matches!(o, CreateTunnelOutcome::Created(_))).map(|(w, _)| *w).collect();
            // bob and alice's (or carol's) pair collide; alice and carol take the same name.
            assert_eq!(winners.len(), 1, "round {round}: {results:?}");
            let owners: std::collections::HashSet<String> = ["alice", "bob", "carol"]
                .iter()
                .filter(|who| s.list_for_subject(who).unwrap().iter().any(|t| t.hostname.as_deref() == Some(app.as_str()) || t.hostname.as_deref() == Some(keys.as_str())))
                .map(|w| w.to_string())
                .collect();
            assert_eq!(owners.len(), 1, "round {round}: the pair has one owner");
            // A web application host that won has its key origin; nobody else holds a name of the pair.
            let rows: Vec<_> = s.all().unwrap().into_iter().filter(|t| t.hostname.as_deref().is_some_and(|h| h == app || h == keys)).collect();
            assert_eq!(rows.len(), 1, "round {round}: one row for the whole pair");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_account_with_an_ordinary_pair_authorizes_each_name_by_its_own_token_and_a_transfer_cannot_split_it() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let x = created(s.create("alice", "x", Some("x.example.org")));
        let k = created(s.create("alice", "k", Some("x-keys.example.org")));
        assert_eq!(s.routing_tokens_pairing("x.example.org").unwrap(), vec![x.routing_token.clone()]);
        assert_eq!(s.routing_tokens_pairing("x-keys.example.org").unwrap(), vec![k.routing_token.clone()]);
        let ok = || Ok(true);
        assert_eq!(s.transfer_tunnel(&x.id, "alice", "bob", ok).unwrap(), TransferTunnelOutcome::PairConflict);
        assert_eq!(s.list_for_subject("alice").unwrap().len(), 2, "nothing moved");
        // Both together are fine, one after the other only if the partner is not left behind.
        let y = created(s.create("alice", "y", Some("y.example.org")));
        assert!(matches!(s.transfer_tunnel(&y.id, "alice", "bob", ok).unwrap(), TransferTunnelOutcome::Transferred(_)));
    }

    #[test]
    fn the_pair_of_a_name_is_known_under_either_name_and_only_for_a_key_host_tunnel() {
        let s = SqliteTunnelStore::open_in_memory().unwrap();
        let w = created(s.create_wrap_host("alice", "app", "app.example.org", None));
        created(s.create("alice", "o", Some("o.example.org")));
        for name in ["app.example.org", "app-keys.example.org", "APP.example.org"] {
            assert_eq!(
                s.pair_of_name(name).unwrap(),
                Some((w.routing_token.clone(), "app.example.org".to_string(), "app-keys.example.org".to_string())),
                "{name}"
            );
        }
        assert_eq!(s.pair_of_name("o.example.org").unwrap(), None, "an ordinary tunnel has no pair");
        assert_eq!(s.pair_of_name("nothing.example.org").unwrap(), None);
    }
}
