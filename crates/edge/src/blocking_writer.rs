//! A bounded, ordered hand-off from async code to ONE blocking writer thread.
//!
//! The registration path used to run SQLite (a durable session row plus signed
//! receipts, an audit row) on tokio worker threads, partly while holding the global
//! `registration_lock`; a handful of concurrent registrations parked every worker. This
//! moves that work to a dedicated thread: callers [`submit`](BlockingWriter::submit) an
//! item without blocking, and the thread applies the items strictly in submission order,
//! so every receipt chain and every open/close pairing is exactly what the inline code
//! would have produced.
//!
//! The queue is bounded. When the writer is that far behind, new items are **dropped and
//! counted** (`ct_edge_deferred_writes_dropped_total{store}`) rather than blocking the
//! caller or growing memory without limit; accepted items are never lost or reordered.
//! That only happens under a flood, and the metric is how an operator sees it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Mutex;

enum Msg<T> {
    Item(T),
    Barrier(SyncSender<()>),
}

/// See the module doc.
pub struct BlockingWriter<T: Send + 'static> {
    tx: Option<SyncSender<Msg<T>>>,
    name: &'static str,
    dropped: AtomicU64,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

static DROPPED_BY_STORE: Mutex<Option<HashMap<&'static str, u64>>> = Mutex::new(None);

/// `ct_edge_deferred_writes_dropped_total`: `(store, count)`, sorted.
pub fn dropped_totals() -> Vec<(&'static str, u64)> {
    let mut v: Vec<_> = DROPPED_BY_STORE
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
        .into_iter()
        .collect();
    v.sort_unstable_by_key(|(n, _)| *n);
    v
}

impl<T: Send + 'static> BlockingWriter<T> {
    /// Start the writer thread; `apply` runs once per item, in order, off the runtime.
    pub fn new(
        name: &'static str,
        capacity: usize,
        mut apply: impl FnMut(T) + Send + 'static,
    ) -> Self {
        let (tx, rx): (SyncSender<Msg<T>>, Receiver<Msg<T>>) = sync_channel(capacity);
        let handle = std::thread::Builder::new()
            .name(format!("ct-edge-{name}-writer"))
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        Msg::Item(t) => apply(t),
                        Msg::Barrier(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            })
            .expect("spawn writer thread");
        Self {
            tx: Some(tx),
            name,
            dropped: AtomicU64::new(0),
            handle: Mutex::new(Some(handle)),
        }
    }

    /// Queue `item`; never blocks. `false` = the queue was full and the item was dropped.
    pub fn submit(&self, item: T) -> bool {
        let Some(tx) = &self.tx else { return false };
        match tx.try_send(Msg::Item(item)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut g) = DROPPED_BY_STORE.lock() {
                    *g.get_or_insert_with(HashMap::new)
                        .entry(self.name)
                        .or_insert(0) += 1;
                }
                false
            }
        }
    }

    /// Items dropped by this writer.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Block until everything submitted before this call has been applied (shutdown,
    /// tests). Must not be called from an async task that the writer's work depends on.
    pub fn flush(&self) {
        let Some(tx) = &self.tx else { return };
        let (done_tx, done_rx) = sync_channel(1);
        if tx.send(Msg::Barrier(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }
}

impl<T: Send + 'static> Drop for BlockingWriter<T> {
    fn drop(&mut self) {
        self.tx = None; // ends the thread after it has drained the queue
        if let Some(h) = self.handle.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn applies_in_submission_order_and_flush_waits() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let w = BlockingWriter::new("t-order", 1024, move |n: u32| {
            std::thread::sleep(std::time::Duration::from_micros(50));
            s.lock().unwrap().push(n);
        });
        for n in 0..200 {
            assert!(w.submit(n));
        }
        w.flush();
        assert_eq!(*seen.lock().unwrap(), (0..200).collect::<Vec<_>>());
    }

    #[test]
    fn a_full_queue_drops_and_counts_but_never_blocks_the_caller() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().unwrap();
        let g = gate.clone();
        let w = BlockingWriter::new("t-full", 4, move |_: u32| {
            drop(g.lock());
        });
        let started = std::time::Instant::now();
        let accepted = (0..100).filter(|n| w.submit(*n)).count();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "submit never blocks"
        );
        assert!(
            accepted <= 6,
            "bounded: capacity plus the item in flight, got {accepted}"
        );
        assert_eq!(w.dropped() as usize, 100 - accepted);
        drop(held);
        w.flush();
    }
}
