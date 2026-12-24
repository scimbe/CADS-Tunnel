//! The mailbox: sealed reports of the agents, kept as a ring in a file of its own so that a
//! burst of reports never holds the writer of the main database.
//!
//! The provider sees who reported (the holder key, a pseudonym it already knows from the
//! admission list) and when; it never opens a report. Order is **arrival order**: the
//! sequence number is the database's, never a number from inside a sealed object, so a report
//! that claims a high serial displaces nothing. A holder's ring holds `per_holder` reports and a
//! topology's `per_topology`; the oldest of the sender goes first, so one holder can only push
//! out its own reports.

use rusqlite::{params, Connection};
use std::sync::Mutex;

pub struct Mailbox {
    conn: Mutex<Connection>,
}

/// One stored report, as the owner side reads it.
pub struct Stored {
    pub seq: i64,
    pub holder: [u8; 32],
    pub at: i64,
    pub sealed: Vec<u8>,
}

impl Mailbox {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        // The file is made readable by its owner only, before SQLite writes a byte to it, and
        // runs in WAL mode like the control plane's own database: reports are sealed, but who
        // deposited how many, and when, is not for other users of the machine.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let mb = Self::init(conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [path.to_string(), format!("{path}-wal"), format!("{path}-shm")] {
                if std::path::Path::new(&p).exists() {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        Ok(mb)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS topo2_reports (
                 seq      INTEGER PRIMARY KEY AUTOINCREMENT,
                 topology BLOB NOT NULL,
                 holder   BLOB NOT NULL,
                 at       INTEGER NOT NULL,
                 sealed   BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_topo2_reports_holder ON topo2_reports (topology, holder, seq);",
        )?;
        Ok(Mailbox { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Deposit one report. Returns its sequence number.
    pub fn put(&self, topology: &[u8; 32], holder: &[u8; 32], sealed: &[u8], at: i64, per_holder: i64, per_topology: i64) -> rusqlite::Result<i64> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO topo2_reports (topology, holder, at, sealed) VALUES (?1, ?2, ?3, ?4)", params![&topology[..], &holder[..], at, sealed])?;
        let seq = tx.last_insert_rowid();
        // The sender's own ring first, then the topology's.
        tx.execute(
            "DELETE FROM topo2_reports WHERE topology = ?1 AND holder = ?2 AND seq NOT IN \
             (SELECT seq FROM topo2_reports WHERE topology = ?1 AND holder = ?2 ORDER BY seq DESC LIMIT ?3)",
            params![&topology[..], &holder[..], per_holder],
        )?;
        tx.execute(
            "DELETE FROM topo2_reports WHERE topology = ?1 AND holder != ?2 AND seq NOT IN \
             (SELECT seq FROM topo2_reports WHERE topology = ?1 ORDER BY seq DESC LIMIT ?3)",
            params![&topology[..], &holder[..], per_topology],
        )?;
        tx.commit()?;
        Ok(seq)
    }

    /// Reports after `since` (a sequence number the reader holds), oldest first.
    pub fn since(&self, topology: &[u8; 32], since: i64, limit: i64) -> rusqlite::Result<Vec<Stored>> {
        let conn = self.lock();
        let mut q = conn.prepare("SELECT seq, holder, at, sealed FROM topo2_reports WHERE topology = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3")?;
        let rows = q.query_map(params![&topology[..], since, limit], |r| {
            let holder: Vec<u8> = r.get(1)?;
            Ok(Stored { seq: r.get(0)?, holder: <[u8; 32]>::try_from(holder.as_slice()).unwrap_or([0; 32]), at: r.get(2)?, sealed: r.get(3)? })
        })?;
        rows.collect()
    }

    /// A topology went away: so do its reports.
    pub fn forget(&self, topology: &[u8; 32]) -> rusqlite::Result<()> {
        self.lock().execute("DELETE FROM topo2_reports WHERE topology = ?1", params![&topology[..]])?;
        Ok(())
    }
}
