//! Erasure: what leaves when a topology or an account goes.
//!
//! This file is in every build, with or without the cargo feature, and needs no crate beyond
//! SQLite: an account deletion has to remove the rows of format 2 even when the switch
//! `CT_CP_TOPOLOGY_V2` is off again, or when the running build does not know the feature but
//! the database has seen it. It looks at the tables only if they exist.
//!
//! Gone: the channel rows the topology wrote (owner tag `topo2:<id>`) with every member,
//! removal mark and grant revocation behind them, the chain, the admission list, the sealed
//! parts, claims, drafts, enrolments and events. What stays is a tombstone: the id, and the fact
//! that it was used, so that it is never handed out again. The tombstone holds no owner, no
//! genesis (it names the owner's key), no key and no time of the account.
//!
//! Reports are kept in a file of their own (`mailbox.db`) that this build may not be able to
//! open; they are swept the next time the module starts (see `Mailbox::sweep_deleted`). They
//! carry holder keys and ciphertext and, after this, no link to an account.

use rusqlite::{params, Connection, OptionalExtension};

/// Tables with a `channel` column that belong to the classic channel registry. The rows of a
/// channel that goes away leave all of them. `tests::the_channel_table_list_covers_every_table`
/// compares this list with the schema, so a table a later version adds cannot be forgotten.
pub(crate) const CHANNEL_DEPENDENT_TABLES: [&str; 7] = [
    "channel_removed_members",
    "channel_grant_revocations",
    "channel_members",
    "channel_allowlist",
    "channel_member_subjects",
    "channel_grant_deposits",
    "channel_claim_invites",
];

/// Tables keyed by `topology` that the topology's rows are removed from.
const TOPOLOGY_TABLES: [&str; 14] = [
    "topo2_lease",
    "topo2_staged",
    "topo2_staged_gen",
    "topo2_invites",
    "topo2_pending_delete",
    "topo2_authors",
    "topo2_log",
    "topo2_admissions",
    "topo2_channels",
    "topo2_revoked",
    "topo2_slices",
    "topo2_slots",
    "topo2_claims",
    "topo2_drafts",
];

/// The synthetic owner of the channel rows of one topology. It is not a login subject, so no
/// account's classic routes act on those rows.
pub fn owner_tag(id: &[u8; 32]) -> String {
    format!("topo2:{}", ct_common::hex::encode(id))
}

fn has_table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    Ok(conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", params![name], |_| Ok(())).optional()?.is_some())
}

/// Erase one topology inside the caller's transaction; leaves the tombstone.
pub(crate) fn purge_topology(tx: &Connection, id: &[u8; 32]) -> rusqlite::Result<()> {
    if !has_table(tx, "topo2")? {
        return Ok(());
    }
    let tag = owner_tag(id);
    let mut q = tx.prepare("SELECT channel FROM topo2_channels WHERE topology = ?1")?;
    let channels: Vec<Vec<u8>> = q.query_map(params![&id[..]], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    drop(q);
    for c in channels {
        // Only the rows this topology wrote: a channel row that someone else owns is not touched.
        let ours = tx.query_row("SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2", params![&c[..], &tag], |_| Ok(())).optional()?.is_some();
        if ours {
            for t in CHANNEL_DEPENDENT_TABLES {
                tx.execute(&format!("DELETE FROM {t} WHERE channel = ?1"), params![&c[..]])?;
            }
            tx.execute("DELETE FROM channels WHERE channel = ?1 AND owner = ?2", params![&c[..], &tag])?;
        }
    }
    for t in TOPOLOGY_TABLES {
        if !has_table(tx, t)? {
            continue;
        }
        tx.execute(&format!("DELETE FROM {t} WHERE topology = ?1"), params![&id[..]])?;
    }
    tx.execute("DELETE FROM topo2_events WHERE topology = ?1", params![&id[..]])?;
    tx.execute(
        "UPDATE topo2 SET state = 'deleted', owner = '', genesis = x'', issuer_deleg = NULL, grant_key = NULL, \
         lease_head = NULL, lease_until = 0, created_at = 0 WHERE id = ?1",
        params![&id[..]],
    )?;
    Ok(())
}

/// The file of the sealed reports: next to the control plane's database, as
/// `Config::production` opens it. `None` for an in-memory database.
fn mailbox_file(conn: &Connection) -> Option<std::path::PathBuf> {
    conn.path().filter(|p| !p.is_empty()).map(|p| std::path::Path::new(p).with_file_name("mailbox.db"))
}

/// Delete the sealed reports of every erased topology (a tombstone in `topo2`), from the file of
/// the reports, if that file and its table exist; it creates nothing. Idempotent and independent
/// of the operator switch: it is what makes the erasure of an account repeatable, since a
/// crash between the two files leaves a tombstone whose reports a later run (the next erasure of
/// any account, or the start of the control plane) removes. Returns the rows deleted.
pub(crate) fn sweep_reports(main: &Connection) -> rusqlite::Result<usize> {
    let Some(file) = mailbox_file(main) else { return Ok(0) };
    if !file.exists() || !has_table(main, "topo2")? {
        return Ok(0);
    }
    let mut q = main.prepare("SELECT id FROM topo2 WHERE state = 'deleted'")?;
    let ids: Vec<Vec<u8>> = q.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    drop(q);
    let mut mb = Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    mb.busy_timeout(std::time::Duration::from_secs(5))?;
    if !has_table(&mb, "topo2_reports")? {
        return Ok(0);
    }
    let tx = mb.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut n = 0;
    for id in ids {
        n += tx.execute("DELETE FROM topo2_reports WHERE topology = ?1", params![id])?;
    }
    tx.commit()?;
    Ok(n)
}

/// The live topologies of format 2 that `subject` owns (none when there is no such table).
pub(crate) fn topologies_of(conn: &Connection, subject: &str) -> rusqlite::Result<Vec<[u8; 32]>> {
    if !has_table(conn, "topo2")? {
        return Ok(Vec::new());
    }
    let mut q = conn.prepare("SELECT id FROM topo2 WHERE owner = ?1 AND state = 'active' ORDER BY id")?;
    let ids: Vec<Vec<u8>> = q.query_map(params![subject], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    Ok(ids.into_iter().filter_map(|i| <[u8; 32]>::try_from(i.as_slice()).ok()).collect())
}

/// The database part of an erasure: every topology of format 2 that `subject` owns, in one
/// transaction. Returns how many. A database that has no such table has nothing to erase.
pub(crate) fn erase_rows(conn: &mut Connection, subject: &str) -> rusqlite::Result<usize> {
    if !has_table(conn, "topo2")? {
        return Ok(0);
    }
    let tx = crate::storage::write_tx(conn)?;
    let mut q = tx.prepare("SELECT id FROM topo2 WHERE owner = ?1")?;
    let ids: Vec<Vec<u8>> = q.query_map(params![subject], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    drop(q);
    let mut n = 0;
    for id in ids {
        if let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) {
            purge_topology(&tx, &id)?;
            n += 1;
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Erase every topology of format 2 that `subject` owns and the sealed reports of every erased
/// topology: first the rows (one transaction), then the reports (another file, another
/// transaction). The second step is [`sweep_reports`], which works from the tombstones, so if the
/// process stops between the two, or the second fails and the caller retries, the next call (or
/// the start of the control plane) finishes it. Returns the number of topologies erased now.
pub(crate) fn purge_subject(conn: &mut Connection, subject: &str) -> rusqlite::Result<usize> {
    let n = erase_rows(conn, subject)?;
    sweep_reports(conn)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database that never had the module's tables (every build without the switch): nothing
    /// to erase, nothing created, no error.
    #[test]
    fn a_database_without_the_tables_has_nothing_to_erase() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(purge_subject(&mut conn, "anyone").unwrap(), 0);
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "no table was created by looking");
    }
}
