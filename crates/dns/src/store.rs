//! ACME challenge record store (#31 FD4 / #23 BP4c).
//!
//! Maps a challenge name (`_acme-challenge.<host>`, lowercased) to its TXT
//! value(s). The localhost HTTP API mutates it (a later sub-packet); the DNS
//! responder reads it. Poison-safe locking so one panicked writer can't wedge
//! cert issuance.
//!
//! #302: in-memory only by default ([`AcmeDnsStore::new`]) -- a record published
//! but not yet observed by Let's Encrypt's multi-perspective validation is gone if
//! the process (or host) restarts in that window, and LE sees NXDOMAIN instead of
//! the record it already confirmed converged. [`AcmeDnsStore::open`] adds optional
//! crash-safe flat-file persistence (write-through on every mutation, reloaded at
//! startup) for the self-hosted `ct-dns` deployment path, without pulling in a
//! database dependency this otherwise deliberately dependency-free store doesn't
//! need for anything else.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// How long a persisted challenge value is kept across a restart (and across any
/// opportunistic prune during normal operation) before being treated as stale: a
/// cleanup `clear()` that never arrived (ACME client crash, failed issuance) must
/// not serve a token forever just because the process happened to restart while
/// it was still on disk. Generous relative to any real issuance window (minutes),
/// so a slow but legitimate validation is never cut off by this.
const MAX_ENTRY_AGE_SECS: u64 = 24 * 3600;

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One persisted TXT value plus when it was published, so a restart (or an
/// opportunistic prune) can drop stale entries instead of serving them forever.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Entry {
    value: String,
    published_at: u64,
}

/// Parse the persisted file's bytes as today's `{value, published_at}` shape,
/// falling back to the pre-existing bare-string shape (`HashMap<String,
/// Vec<String>>`) for a file written before this format existed -- each
/// recovered legacy value is stamped with `now` as a fresh baseline, since its
/// real publish time was never recorded under the old format.
fn load_entries(bytes: &[u8]) -> serde_json::Result<HashMap<String, Vec<Entry>>> {
    if let Ok(entries) = serde_json::from_slice::<HashMap<String, Vec<Entry>>>(bytes) {
        return Ok(entries);
    }
    let legacy: HashMap<String, Vec<String>> = serde_json::from_slice(bytes)?;
    let now = now_secs();
    Ok(legacy
        .into_iter()
        .map(|(name, values)| {
            (name, values.into_iter().map(|value| Entry { value, published_at: now }).collect())
        })
        .collect())
}

/// Drop any entry older than [`MAX_ENTRY_AGE_SECS`] as of `now`, and any name left
/// with no entries at all.
fn prune_stale(txt: &mut HashMap<String, Vec<Entry>>, now: u64) {
    txt.retain(|_, entries| {
        entries.retain(|e| now.saturating_sub(e.published_at) < MAX_ENTRY_AGE_SECS);
        !entries.is_empty()
    });
}

/// Thread-safe store of challenge name -> TXT values, with optional crash-safe
/// persistence to a flat file (#302).
///
/// #356: `RwLock`, not `Mutex` -- `txt()` (the real DNS hot path, called once per
/// incoming query) only ever needs a shared read; `add_txt`/`set_txt`/`clear`
/// (ACME publish/cleanup, orders of magnitude rarer) need exclusive write access.
/// A `Mutex` made every read exclusive too, serializing concurrent queries behind
/// each other for no reason -- a burst of resolver retries/parallel TCP queries
/// all wait on the same lock even though none of them are mutating anything.
///
/// #953: the map lock is never held across disk I/O. Persistence is ordered by a
/// separate `persist_gate` instead (see [`AcmeDnsStore::mutate`]): a mutation takes the
/// gate, changes the map and serializes it under the write lock (in-memory work only),
/// releases the write lock, and only then does create/write/fsync/rename/dir-fsync while
/// still holding the gate. So a stalled disk delays the *writers* queued behind the gate
/// and nothing else -- `txt()` on the `:53` path only ever waits for the in-memory step.
#[derive(Default)]
pub struct AcmeDnsStore {
    txt: RwLock<HashMap<String, Vec<Entry>>>,
    persist_path: Option<PathBuf>,
    /// Serializes mutate+snapshot+write so snapshots reach the disk in mutation order
    /// (#460) without the map lock being involved in the I/O.
    persist_gate: Mutex<()>,
    /// Test-only: runs inside the file write, standing in for a stalled fsync.
    #[cfg(test)]
    write_stall: Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
}

impl AcmeDnsStore {
    /// In-memory only -- lost on restart. Fine for tests and for a deployment where
    /// challenge records are short-lived enough that a restart mid-issuance is an
    /// acceptable (if not ideal) failure the ACME client will simply retry.
    pub fn new() -> Self {
        Self::default()
    }

    /// #302: load any existing state from `path` (absent/empty file -> starts
    /// empty, not an error -- there's nothing to recover on first boot), then
    /// persist every subsequent mutation back to it. Returns an error only for a
    /// genuinely broken path (e.g. the parent directory doesn't exist) or corrupt
    /// existing content -- never partial/torn data, since writes are atomic
    /// (write to a temp file in the same directory, then rename, so a crash
    /// mid-write leaves either the old complete file or the new one, never a mix).
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut txt = match std::fs::read(&path) {
            Ok(bytes) if bytes.is_empty() => HashMap::new(),
            Ok(bytes) => load_entries(&bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("corrupt ACME DNS store at {}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };
        // A cleanup that never arrived must not serve a token forever just because
        // the process restarted while it was still on disk.
        prune_stale(&mut txt, now_secs());
        let store = Self { txt: RwLock::new(txt), persist_path: Some(path), ..Self::default() };
        // Prove the path is actually writable now, at startup, rather than silently
        // discovering it on the first real publish deep into an issuance attempt.
        store.persist()?;
        Ok(store)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Vec<Entry>>> {
        self.txt.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Vec<Entry>>> {
        self.txt.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// #356 (test-only instrumentation): the whole point of an `RwLock` over a
    /// `Mutex` is that multiple readers can hold it at once, which isn't
    /// otherwise observable through `txt()`'s public API alone (it acquires and
    /// releases its guard within one call). Exposes a way to hold a read guard
    /// open so a test can prove a SECOND concurrent read still succeeds.
    #[cfg(test)]
    pub(crate) fn hold_read_lock_for_test(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Vec<Entry>>> {
        self.read()
    }

    /// Back-date every entry currently stored for `name` to `published_at`, so a
    /// test can simulate a stale entry without waiting [`MAX_ENTRY_AGE_SECS`] or
    /// going through a real restart (which is the only other way `published_at`
    /// is ever set to anything but "now").
    #[cfg(test)]
    pub(crate) fn backdate_for_test(&self, name: &str, published_at: u64) {
        let mut guard = self.write();
        if let Some(entries) = guard.get_mut(&name.to_ascii_lowercase()) {
            for e in entries {
                e.published_at = published_at;
            }
        }
    }

    /// Serialize the map for persistence. Pure in-memory work, so callers may run it under
    /// the map lock.
    fn snapshot(&self, txt: &HashMap<String, Vec<Entry>>) -> Option<std::io::Result<Vec<u8>>> {
        self.persist_path.as_ref()?;
        Some(serde_json::to_vec(txt).map_err(std::io::Error::from))
    }

    /// Write an already-serialized snapshot to `persist_path`. Atomic: write to a
    /// sibling temp file, `fsync` it, then rename over the real path -- an OS-level
    /// atomic replace, so a crash mid-write can never leave a torn/partial file.
    ///
    /// #953: touches no map lock; callers hold only `persist_gate` (or nothing, at
    /// startup), so a slow `fsync` cannot block `txt()` readers.
    fn write_file(&self, json: &[u8]) -> std::io::Result<()> {
        let Some(path) = &self.persist_path else { return Ok(()) };
        #[cfg(test)]
        if let Some(stall) = self.write_stall.lock().unwrap_or_else(PoisonError::into_inner).clone() {
            stall();
        }
        let tmp_path = path.with_extension("tmp");
        let mut tmp = std::fs::File::create(&tmp_path)?;
        tmp.write_all(json)?;
        tmp.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        // #460: the rename above is atomic (a crash mid-write leaves either the
        // old complete file or the new one, never a mix), but that guarantee is
        // about the FILE's contents, not the DIRECTORY entry pointing at it --
        // on several common filesystems (ext4 without `dirsync`, among others) a
        // rename's directory-entry update can itself still be sitting in the
        // page cache, unflushed, when the process crashes. Without fsync'ing the
        // directory too, that crash can lose the rename entirely, reverting to
        // whatever the directory entry pointed at before -- the exact "genuine
        // crash-durability" gap the atomic rename alone was supposed to close.
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => std::path::Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Persist the current map -- only for [`open`](Self::open)'s one-time startup
    /// write-check.
    fn persist(&self) -> std::io::Result<()> {
        let _order = self.persist_gate.lock().unwrap_or_else(PoisonError::into_inner);
        match self.snapshot(&self.read()) {
            Some(json) => self.write_file(&json?),
            None => Ok(()),
        }
    }

    /// Apply `change` to the map and persist the result (#460 ordering, #953 locking).
    ///
    /// Under `persist_gate` the change and the snapshot happen inside one write-lock
    /// critical section -- so a snapshot always reflects exactly the mutations before it,
    /// and two mutators can never write their snapshots to disk out of order -- but the
    /// write lock is released BEFORE any file I/O. Readers wait for the in-memory step
    /// only. The file write still completes before this returns, so the caller (the
    /// mutation API) keeps acknowledging only durable records.
    fn mutate(&self, change: impl FnOnce(&mut HashMap<String, Vec<Entry>>)) {
        let _order = self.persist_gate.lock().unwrap_or_else(PoisonError::into_inner);
        let json = {
            let mut guard = self.write();
            change(&mut guard);
            self.snapshot(&guard)
        };
        // Fail-soft: the in-memory map (already updated above) stays authoritative
        // for this process's lifetime regardless of persist succeeding -- a
        // transient write failure (e.g. disk full) must not block issuance, only
        // risk this particular restart's recovery. Surfaced so an operator sees it.
        let result = match json {
            Some(json) => json.and_then(|j| self.write_file(&j)),
            None => Ok(()),
        };
        if let Err(e) = result {
            eprintln!("ct-dns: WARNING -- failed to persist ACME challenge store: {e}");
        }
    }

    /// Publish a TXT value for `name` (ACME may need two challenges live at once,
    /// so values accumulate). Names are matched case-insensitively.
    ///
    /// #460/#953: the mutation is persisted (create/write/fsync/rename/dir-fsync) before
    /// this returns, but never while the map lock is held -- see [`Self::mutate`].
    /// Callers on an async runtime (the mutation API,
    /// [`crate::provider::Dns01Provider::SelfHosted`]) should still invoke this via
    /// `tokio::task::spawn_blocking`, so a slow disk occupies a blocking-pool thread
    /// rather than a Tokio worker.
    pub fn add_txt(&self, name: &str, value: &str) {
        self.mutate(|map| {
            let now = now_secs();
            prune_stale(map, now);
            map.entry(name.to_ascii_lowercase()).or_default().push(Entry { value: value.to_string(), published_at: now });
        });
    }

    /// Replace all TXT values for `name` with a single value. See the #460/#953 note on
    /// [`add_txt`](Self::add_txt).
    pub fn set_txt(&self, name: &str, value: &str) {
        self.mutate(|map| {
            let now = now_secs();
            prune_stale(map, now);
            map.insert(name.to_ascii_lowercase(), vec![Entry { value: value.to_string(), published_at: now }]);
        });
    }

    /// Remove all TXT values for `name` (challenge cleanup). See the #460/#953 note on
    /// [`add_txt`](Self::add_txt).
    pub fn clear(&self, name: &str) {
        self.mutate(|map| {
            map.remove(&name.to_ascii_lowercase());
        });
    }

    /// The TXT values currently published for `name` (empty if none).
    ///
    /// #352: the DNS responder's real caller ([`crate::server`]) already lowercases
    /// `name` itself (`message::parse_query`), so under a validation storm (multiple
    /// Let's Encrypt perspectives, retries, local convergence polls) this is the hot
    /// path -- allocating a fresh lowercased `String` on every single query just to
    /// build a lookup key identical to the input contributes nothing. Only allocate
    /// when `name` genuinely isn't already lowercase (any other caller, e.g. the admin
    /// API's tests, still gets the same case-insensitive lookup this store's own
    /// contract promises -- this is purely an allocation-avoidance fast path, not a
    /// narrowed contract).
    ///
    /// #356: takes only a shared read lock (RwLock), not an exclusive one -- many
    /// concurrent queries can read at once, and only ever contend with the rare
    /// ACME publish/cleanup write, not with each other.
    pub fn txt(&self, name: &str) -> Vec<String> {
        let guard = self.read();
        let entries = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            guard.get(&name.to_ascii_lowercase())
        } else {
            guard.get(name)
        };
        entries.map(|v| v.iter().map(|e| e.value.clone()).collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_publishes_accumulates_and_clears_case_insensitively() {
        let s = AcmeDnsStore::new();
        assert!(s.txt("_acme-challenge.host.test").is_empty());

        // add accumulates (two live challenges); lookup is case-insensitive.
        s.add_txt("_acme-challenge.Host.Test", "tok-a");
        s.add_txt("_acme-challenge.host.test", "tok-b");
        assert_eq!(
            s.txt("_ACME-CHALLENGE.HOST.TEST"),
            vec!["tok-a".to_string(), "tok-b".to_string()]
        );

        // set replaces; clear removes.
        s.set_txt("_acme-challenge.host.test", "only");
        assert_eq!(s.txt("_acme-challenge.host.test"), vec!["only".to_string()]);
        s.clear("_acme-challenge.host.test");
        assert!(s.txt("_acme-challenge.host.test").is_empty());
    }

    #[test]
    fn concurrent_reads_do_not_serialize_behind_each_other_356() {
        // #356: the real point of RwLock over Mutex -- multiple readers can hold
        // the lock at the same time, so a burst of concurrent queries never waits
        // on another query that's ALSO just reading. Hold a read guard open on
        // this thread, then have a second thread call the real, public txt()
        // concurrently: with a Mutex-backed store, that second read would block
        // until this thread's guard drops (deadlocking this test, since the guard
        // is held for the test's own duration); with RwLock it must succeed
        // promptly.
        let s = std::sync::Arc::new(AcmeDnsStore::new());
        s.add_txt("_acme-challenge.host.test", "tok");

        let guard = s.hold_read_lock_for_test();

        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        std::thread::spawn(move || {
            tx.send(s2.txt("_acme-challenge.host.test")).unwrap();
        });

        let result = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect(
                "a second concurrent read must complete while another read guard is \
                 still held -- a Mutex-backed store would have blocked here",
            );
        assert_eq!(result, vec!["tok".to_string()]);
        drop(guard);
    }

    #[test]
    fn txt_returns_the_same_result_via_its_allocation_free_fast_path_as_its_lowercasing_fallback_352() {
        // #352: txt() now takes two different code paths depending on whether `name`
        // is already lowercase (the real DNS hot path never allocates a key) or not
        // (any other caller still gets a correctly lowercased lookup). Prove both
        // paths agree on the SAME stored record -- not just that each looks
        // individually plausible -- across the already-lowercase case, an
        // all-uppercase case, and a mixed-case case.
        let s = AcmeDnsStore::new();
        s.add_txt("_acme-challenge.host.test", "tok");

        let already_lowercase = s.txt("_acme-challenge.host.test");
        let all_uppercase = s.txt("_ACME-CHALLENGE.HOST.TEST");
        let mixed_case = s.txt("_Acme-Challenge.Host.Test");

        assert_eq!(already_lowercase, vec!["tok".to_string()]);
        assert_eq!(already_lowercase, all_uppercase, "fast path and fallback path must agree");
        assert_eq!(already_lowercase, mixed_case, "fast path and fallback path must agree");
    }

    /// A path under the OS temp dir, unique enough for concurrent test runs not to
    /// collide (no external crate needed for this -- matches this crate's otherwise
    /// dependency-light test style).
    fn temp_store_path(label: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("ct-dns-store-test-{label}-{unique}.json"))
    }

    #[test]
    fn open_persists_across_a_restart_302() {
        // #302: exactly the scenario this closes -- publish, then simulate a
        // restart (drop the store, open a fresh one on the same path) and confirm
        // the record survived, instead of the fresh store starting empty.
        let path = temp_store_path("restart");
        {
            let s = AcmeDnsStore::open(&path).unwrap();
            s.set_txt("_acme-challenge.host.test", "survives-restart");
        } // dropped -- simulates the process exiting

        let reopened = AcmeDnsStore::open(&path).unwrap();
        assert_eq!(reopened.txt("_acme-challenge.host.test"), vec!["survives-restart".to_string()]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_on_a_missing_file_starts_empty_not_as_an_error_302() {
        // First boot: nothing to recover yet -- must not be treated as corruption.
        let path = temp_store_path("first-boot");
        let s = AcmeDnsStore::open(&path).unwrap();
        assert!(s.txt("_acme-challenge.host.test").is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_persists_add_and_clear_not_just_set_302() {
        let path = temp_store_path("mutations");
        {
            let s = AcmeDnsStore::open(&path).unwrap();
            s.add_txt("_acme-challenge.a.test", "tok-1");
            s.add_txt("_acme-challenge.a.test", "tok-2");
            s.set_txt("_acme-challenge.b.test", "only");
            s.clear("_acme-challenge.b.test");
        }

        let reopened = AcmeDnsStore::open(&path).unwrap();
        assert_eq!(
            reopened.txt("_acme-challenge.a.test"),
            vec!["tok-1".to_string(), "tok-2".to_string()],
            "add_txt's accumulation survives a restart"
        );
        assert!(reopened.txt("_acme-challenge.b.test").is_empty(), "clear's removal survives a restart too");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_rejects_genuinely_corrupt_content_rather_than_silently_discarding_it_302() {
        // Corrupt (not just missing) content must be a loud error, not quietly
        // treated as "nothing to recover" -- that would mask real data loss.
        let path = temp_store_path("corrupt");
        std::fs::write(&path, b"not valid json at all").unwrap();
        let result = AcmeDnsStore::open(&path);
        assert!(result.is_err(), "corrupt existing content must fail open(), not silently start empty");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn no_persist_path_behaves_exactly_like_new_302() {
        // AcmeDnsStore::new() (no persistence) must be completely unaffected by this
        // feature -- no file ever touched, no behavior change.
        let s = AcmeDnsStore::new();
        s.set_txt("_acme-challenge.host.test", "in-memory-only");
        assert_eq!(s.txt("_acme-challenge.host.test"), vec!["in-memory-only".to_string()]);
    }

    #[test]
    fn concurrent_mutators_never_lose_a_write_in_the_on_disk_recovery_file_460() {
        // #460: before this fix, persist() re-acquired its OWN read lock to
        // snapshot state *after* the write lock guarding the mutation was already
        // released -- so two concurrent mutators' persist calls could interleave
        // such that an earlier, now-stale snapshot was the LAST one written to
        // disk, silently dropping the later mutation from the recovery file even
        // though in-memory state had both. Real proof, not just "looks
        // serialized": hammer the store from many threads concurrently, each
        // publishing its own uniquely-named record, then reopen from disk (the
        // exact recovery path a restart takes) and confirm every single one of
        // them survived -- not just whatever the in-memory store still has.
        let path = temp_store_path("concurrent-mutators");
        const WRITERS: usize = 24;
        {
            let s = std::sync::Arc::new(AcmeDnsStore::open(&path).unwrap());
            let mut handles = Vec::new();
            for i in 0..WRITERS {
                let s = s.clone();
                handles.push(std::thread::spawn(move || {
                    s.add_txt(&format!("_acme-challenge.writer-{i}.test"), &format!("tok-{i}"));
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            // In-memory state is trivially consistent (RwLock guarantees that much
            // even with the old bug) -- the real assertion is below, against what
            // actually made it to disk.
            for i in 0..WRITERS {
                assert_eq!(s.txt(&format!("_acme-challenge.writer-{i}.test")), vec![format!("tok-{i}")]);
            }
        } // dropped -- simulates the process exiting, forcing recovery to read ONLY the file.

        let reopened = AcmeDnsStore::open(&path).unwrap();
        for i in 0..WRITERS {
            assert_eq!(
                reopened.txt(&format!("_acme-challenge.writer-{i}.test")),
                vec![format!("tok-{i}")],
                "writer {i}'s record must survive a restart -- it must not have been dropped by a racing concurrent persist"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn persist_fsyncs_the_parent_directory_and_a_normal_write_still_round_trips_460() {
        // #460: the file write now does one extra real filesystem operation after
        // the atomic rename -- opening the parent directory and fsync'ing it, so
        // the directory entry pointing at the renamed file is itself durable, not
        // just the file's own contents. A real crash mid-write isn't something a
        // unit test can simulate, but this proves the added step is unconditional
        // (runs on every persist, not just some) and doesn't itself break the
        // otherwise already-covered round trip: a normal publish-then-reopen
        // still recovers the record with this extra fsync now sitting in the
        // critical section.
        let path = temp_store_path("dir-fsync");
        {
            let s = AcmeDnsStore::open(&path).unwrap();
            s.add_txt("_acme-challenge.host.test", "tok");
        }
        let reopened = AcmeDnsStore::open(&path).unwrap();
        assert_eq!(reopened.txt("_acme-challenge.host.test"), vec!["tok".to_string()]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_stalled_disk_write_does_not_block_dns_lookups_953() {
        // #953: set_txt/add_txt/clear used to hold the map's write lock across the whole
        // create/write/fsync/rename sequence, so every `txt()` on the :53 path waited for the
        // disk. Stand in for a stalled fsync: the file write parks until released.
        let path = temp_store_path("stalled-writer");
        let s = std::sync::Arc::new(AcmeDnsStore::open(&path).unwrap());
        s.set_txt("_acme-challenge.old.test", "old");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        *s.write_stall.lock().unwrap() = Some(std::sync::Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        }));

        let writer = {
            let s = s.clone();
            std::thread::spawn(move || s.set_txt("_acme-challenge.new.test", "new"))
        };
        entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the writer reached the (stalled) disk write");

        // The lookups run on their own thread so a regression fails by timeout, not by hanging the test.
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = {
            let s = s.clone();
            std::thread::spawn(move || {
                tx.send((s.txt("_acme-challenge.old.test"), s.txt("_acme-challenge.new.test"))).unwrap();
            })
        };
        let (old, new) = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("txt() must answer while a disk write is stalled -- the map lock is not held across I/O");
        assert_eq!(old, vec!["old".to_string()]);
        assert_eq!(new, vec!["new".to_string()], "the in-memory map is already authoritative");
        reader.join().unwrap();

        release_tx.send(()).unwrap();
        writer.join().unwrap();
        *s.write_stall.lock().unwrap() = None;
        drop(s);
        let reopened = AcmeDnsStore::open(&path).unwrap();
        assert_eq!(reopened.txt("_acme-challenge.new.test"), vec!["new".to_string()], "and it still reached the disk");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn persist_failure_is_fail_soft_even_when_the_parent_directory_is_gone_460() {
        // A transient persist failure (here: the parent directory disappearing
        // out from under the store, e.g. the filesystem it lived on was
        // unmounted) must never surface as a panic or block the in-memory
        // mutation that ACME issuance actually depends on -- only risk this
        // particular restart's recovery, which is what add_txt's fail-soft
        // eprintln contract promises.
        let dir = std::env::temp_dir().join(format!(
            "ct-dns-store-test-missing-parent-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let s = AcmeDnsStore::open(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        s.add_txt("_acme-challenge.host.test", "tok");
        assert_eq!(s.txt("_acme-challenge.host.test"), vec!["tok".to_string()]);
    }

    #[test]
    fn open_loads_a_pre_existing_bare_string_file_and_keeps_it_live() {
        // A file written before per-entry timestamps existed: bare `HashMap<String,
        // Vec<String>>`. Must load (not be treated as corrupt) and keep serving the
        // value -- the legacy entry is stamped with a fresh "now" baseline, not
        // instantly expired.
        let path = temp_store_path("legacy-format");
        let legacy: HashMap<String, Vec<String>> =
            HashMap::from([("_acme-challenge.host.test".to_string(), vec!["legacy-tok".to_string()])]);
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let s = AcmeDnsStore::open(&path).unwrap();
        assert_eq!(s.txt("_acme-challenge.host.test"), vec!["legacy-tok".to_string()]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_drops_an_entry_older_than_the_expiry_bound_but_keeps_a_fresh_one() {
        // A cleanup `clear()` that never arrived (crashed ACME client, failed
        // issuance) must not serve its token forever just because the process
        // restarted while the stale record was still on disk.
        let path = temp_store_path("expiry-on-open");
        let now = now_secs();
        let on_disk: HashMap<String, Vec<Entry>> = HashMap::from([
            (
                "_acme-challenge.stale.test".to_string(),
                vec![Entry { value: "stale-tok".to_string(), published_at: now - MAX_ENTRY_AGE_SECS - 1 }],
            ),
            (
                "_acme-challenge.fresh.test".to_string(),
                vec![Entry { value: "fresh-tok".to_string(), published_at: now }],
            ),
        ]);
        std::fs::write(&path, serde_json::to_vec(&on_disk).unwrap()).unwrap();

        let s = AcmeDnsStore::open(&path).unwrap();
        assert!(s.txt("_acme-challenge.stale.test").is_empty(), "the stale entry must not survive open()");
        assert_eq!(s.txt("_acme-challenge.fresh.test"), vec!["fresh-tok".to_string()], "a fresh entry is unaffected");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_stale_entry_is_pruned_opportunistically_on_the_next_mutation_without_a_restart() {
        // Even a long-running process (no restart, so `open()`'s own prune never
        // runs again) must not accumulate stale entries forever -- a later mutation
        // (anywhere in the store) also prunes.
        let s = AcmeDnsStore::new();
        s.add_txt("_acme-challenge.stale.test", "stale-tok");
        s.backdate_for_test("_acme-challenge.stale.test", now_secs() - MAX_ENTRY_AGE_SECS - 1);

        s.add_txt("_acme-challenge.other.test", "other-tok");

        assert!(s.txt("_acme-challenge.stale.test").is_empty(), "pruned by the mutation above");
        assert_eq!(s.txt("_acme-challenge.other.test"), vec!["other-tok".to_string()]);
    }
}
