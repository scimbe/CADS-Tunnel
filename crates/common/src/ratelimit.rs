//! Per-token rate limiting (ADR-0018).
//!
//! A fixed-window counter caps rendezvous attempts per Routing Token, layered
//! on top of the PoW gate. Time is caller-supplied (a window index) so this
//! stays deterministic and wall-clock-free.

use crate::RoutingToken;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Fixed-window rate limiter keyed by an arbitrary key `K` (a Routing Token, an
/// account subject, …). Time is caller-supplied (a window index) so this stays
/// deterministic and wall-clock-free; the caller buckets wall-clock into windows.
pub struct KeyedRateLimiter<K> {
    max_per_window: u32,
    /// key -> (current window, count in that window)
    counters: HashMap<K, (u64, u32)>,
    /// #195: the most recent window we pruned at — so past-window entries get evicted on each window
    /// transition instead of accumulating one dead entry per key ever seen (unbounded growth).
    last_swept_window: u64,
    /// #414: an independent, optional FIFO capacity bound — `None` (the default via [`Self::new`])
    /// is today's exact unbounded-within-a-window behavior. Callers that run with
    /// `window_secs == 0` ("a single all-time window") never trigger the window-transition sweep
    /// above at all (`window` is always `0`, so `window > last_swept_window` never holds past the
    /// first call), so that sweep alone can't bound them — every distinct key ever seen would
    /// otherwise accumulate forever.
    max_tracked_keys: Option<usize>,
    /// Oldest-first insertion order of currently-tracked keys, maintained only when
    /// `max_tracked_keys` is set — the eviction order for [`Self::allow`]'s capacity bound. A
    /// `HashMap` has no ordering of its own, hence this side structure.
    insertion_order: VecDeque<K>,
    /// Opt-in (see [`Self::with_max_tracked_keys_protecting_penalised`]): at capacity, never
    /// evict an entry that is over its limit in favour of a fresh key.
    protect_penalised: bool,
    /// Protect mode only: the window in which a fresh key could not be tracked because every
    /// tracked entry was over its limit. While it is the current window, [`Self::over_limit`]
    /// answers `true` for untracked keys too (the global backstop).
    saturated_window: Option<u64>,
}

impl<K: Eq + Hash + Clone> KeyedRateLimiter<K> {
    pub fn new(max_per_window: u32) -> Self {
        Self {
            max_per_window,
            counters: HashMap::new(),
            last_swept_window: 0,
            max_tracked_keys: None,
            insertion_order: VecDeque::new(),
            protect_penalised: false,
            saturated_window: None,
        }
    }

    /// [`Self::new`], plus a hard cap on how many distinct keys are tracked at once (#414) —
    /// once at capacity, admitting a new key evicts the oldest tracked key first (FIFO), which
    /// then starts over with a fresh budget on its next use. Existing callers of `new` are
    /// completely unaffected (`max_tracked_keys` defaults to `None` there, meaning "no cap").
    pub fn with_max_tracked_keys(max_per_window: u32, max_tracked_keys: usize) -> Self {
        Self {
            max_per_window,
            counters: HashMap::new(),
            last_swept_window: 0,
            max_tracked_keys: Some(max_tracked_keys),
            insertion_order: VecDeque::new(),
            protect_penalised: false,
            saturated_window: None,
        }
    }

    /// [`Self::with_max_tracked_keys`] for callers that use the limiter as a penalty box
    /// ([`Self::over_limit`] sheds a key that exhausted its budget). Plain FIFO eviction lets
    /// an attacker push a penalised key out with `max_tracked_keys` fresh ones and start over.
    /// Here, at capacity, the oldest entry that is **not** over its limit is evicted; an
    /// over-limit entry is never evicted for a fresh key. If every tracked entry is over its
    /// limit the fresh key is not tracked at all and, as a global backstop, every untracked key
    /// reports [`Self::over_limit`] until the window ends. Only meaningful with a window
    /// index that advances (a penalised entry then expires with its window).
    pub fn with_max_tracked_keys_protecting_penalised(max_per_window: u32, max_tracked_keys: usize) -> Self {
        let mut l = Self::with_max_tracked_keys(max_per_window, max_tracked_keys);
        l.protect_penalised = true;
        l
    }

    /// Record an attempt for `key` in `window`; returns whether it is allowed
    /// (strictly under the per-window limit). A new window resets the count.
    pub fn allow(&mut self, key: &K, window: u64) -> bool {
        // #195: bound memory. Windows are wall-clock buckets that only advance, so an entry from a
        // strictly-past window is dead (its count would reset on next use anyway) — on each window
        // transition, prune every entry older than `window`. Amortized O(1) per call: at most one
        // full sweep per window, O(1) within a window. Guarded on `window > last_swept_window` so an
        // out-of-order/backward window never wrongly evicts current entries.
        if window > self.last_swept_window {
            self.counters.retain(|_, (w, _)| *w >= window);
            if self.max_tracked_keys.is_some() {
                // #414: keep the eviction-order side structure in lockstep with a real
                // window-sweep too, so it can't itself leak stale keys if this is ever combined
                // with window_secs > 0.
                let counters = &self.counters;
                self.insertion_order.retain(|k| counters.contains_key(k));
            }
            self.last_swept_window = window;
        }
        // #414: only a genuinely NEW key can trigger eviction — reusing an already-tracked key
        // must never evict anything (including itself), or a legitimate repeat caller could be
        // starved by its own traffic.
        //
        // `insertion_order` is pushed to ONLY inside the `max_tracked_keys` branch (matching its
        // own doc comment: "maintained only when max_tracked_keys is set"). Previously this push
        // ran unconditionally for every new key, including with no cap configured at all -- and
        // the window sweep above evicts a key from `counters` on every window it doesn't renew
        // its attempt in, so a single well-behaved key used every window re-enters this "new key"
        // branch every window, forever. With no cap, that pushed one entry per (key, window)
        // pair onto `insertion_order` with nothing ever popping it back off -- unbounded growth
        // over the process's uptime from ordinary, non-adversarial traffic, not just attacker
        // key-churn. `counters` itself was never affected (the window sweep bounds it correctly
        // regardless of `max_tracked_keys`); only this side structure leaked.
        if !self.counters.contains_key(key) {
            if let Some(cap) = self.max_tracked_keys {
                if self.counters.len() >= cap && self.protect_penalised {
                    // Evict the oldest entry that is not over its limit; keep the others (and
                    // their order). Scan is bounded by the table size.
                    let mut kept: Vec<K> = Vec::new();
                    let mut evicted = false;
                    while let Some(oldest) = self.insertion_order.pop_front() {
                        match self.counters.get(&oldest) {
                            None => continue, // already gone (window sweep)
                            Some((w, c)) if *w == window && *c >= self.max_per_window => kept.push(oldest),
                            Some(_) => {
                                self.counters.remove(&oldest);
                                evicted = true;
                                break;
                            }
                        }
                    }
                    for k in kept.into_iter().rev() {
                        self.insertion_order.push_front(k);
                    }
                    if !evicted {
                        // Every tracked key is penalised: track nothing new, raise the backstop.
                        self.saturated_window = Some(window);
                        return true;
                    }
                } else if self.counters.len() >= cap {
                    while let Some(oldest) = self.insertion_order.pop_front() {
                        if self.counters.remove(&oldest).is_some() {
                            break;
                        }
                        // Already gone (e.g. pruned by the window sweep above) — keep popping.
                    }
                }
                self.insertion_order.push_back(key.clone());
            }
        }
        let entry = self.counters.entry(key.clone()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= self.max_per_window {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// The number of keys currently tracked (bounded by the keys seen in the current window after a
    /// sweep). Exposed so callers/tests can observe that memory stays bounded (#195).
    pub fn tracked_keys(&self) -> usize {
        self.counters.len()
    }

    /// Whether `key` has already exhausted its budget for `window`, WITHOUT recording an
    /// attempt. For split record/enforce call sites: one path counts events via
    /// [`allow`](Self::allow) (e.g. every definitive admission refusal), a different, earlier
    /// path merely asks "is this key currently over the line?" to shed cheaply before doing any
    /// expensive work (TLS/QUIC handshake). A read must not consume budget, or the enforcement
    /// check itself would push a borderline key over the limit it is checking.
    ///
    /// A key from a strictly-earlier window is never over-limit (its count would reset on the
    /// next [`allow`](Self::allow) anyway); an unknown key never is.
    pub fn over_limit(&self, key: &K, window: u64) -> bool {
        match self.counters.get(key) {
            Some((w, count)) => *w == window && *count >= self.max_per_window,
            None => self.protect_penalised && self.saturated_window == Some(window),
        }
    }
}

/// Per-Routing-Token fixed-window limiter (ADR-0018): rendezvous-attempt cap
/// layered on the PoW gate.
pub type RateLimiter = KeyedRateLimiter<RoutingToken>;

#[cfg(test)]
mod tests {
    use super::*;

    impl<K> KeyedRateLimiter<K> {
        /// Test-only: the size of the eviction-order side structure, which must stay empty
        /// (never grow) when `max_tracked_keys` is `None` -- it exists solely to support the
        /// FIFO eviction bound, so with no bound configured it has no reason to hold anything.
        fn insertion_order_len(&self) -> usize {
            self.insertion_order.len()
        }
    }

    #[test]
    fn a_flood_of_fresh_keys_does_not_release_a_penalised_one() {
        let mut rl: KeyedRateLimiter<u32> = KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(2, 8);
        assert!(rl.allow(&0, 5));
        assert!(rl.allow(&0, 5));
        assert!(!rl.allow(&0, 5));
        assert!(rl.over_limit(&0, 5), "key 0 is penalised");
        for k in 1..=1000u32 {
            let _ = rl.allow(&k, 5);
        }
        assert!(rl.over_limit(&0, 5), "1000 fresh keys through an 8-key table did not release it");
        assert!(rl.tracked_keys() <= 8);
    }

    #[test]
    fn plain_fifo_limiter_keeps_its_behaviour() {
        let mut rl: KeyedRateLimiter<u32> = KeyedRateLimiter::with_max_tracked_keys(1, 4);
        assert!(rl.allow(&0, 5));
        assert!(!rl.allow(&0, 5));
        for k in 1..=4u32 {
            let _ = rl.allow(&k, 5);
        }
        assert!(!rl.over_limit(&0, 5), "unchanged: FIFO eviction forgets the oldest key");
    }

    #[test]
    fn saturated_table_sheds_untracked_keys_for_the_rest_of_the_window_only() {
        let mut rl: KeyedRateLimiter<u32> = KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(1, 3);
        for k in 0..3u32 {
            let _ = rl.allow(&k, 7); // each now at its limit
        }
        assert!(!rl.over_limit(&99, 7), "no backstop before a fresh key was turned away");
        let _ = rl.allow(&99, 7); // table is all penalised: nothing to evict
        assert!(rl.over_limit(&99, 7) && rl.over_limit(&100, 7), "global backstop engaged");
        assert!(!rl.over_limit(&100, 8), "a new window clears it");
        assert!(rl.allow(&100, 8));
    }

    #[test]
    fn unpenalised_entries_are_still_evicted_first() {
        let mut rl: KeyedRateLimiter<u32> = KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(2, 3);
        let _ = rl.allow(&0, 1);
        let _ = rl.allow(&0, 1); // 0 penalised... count 2 >= 2
        let _ = rl.allow(&1, 1);
        let _ = rl.allow(&2, 1);
        let _ = rl.allow(&3, 1); // evicts 1, not 0
        assert!(rl.over_limit(&0, 1));
        assert_eq!(rl.tracked_keys(), 3);
    }

    fn token(b: u8) -> RoutingToken {
        RoutingToken([b; 32])
    }

    #[test]
    fn allows_up_to_limit_then_rejects() {
        let mut rl = RateLimiter::new(3);
        let t = token(1);
        assert!(rl.allow(&t, 0));
        assert!(rl.allow(&t, 0));
        assert!(rl.allow(&t, 0));
        assert!(!rl.allow(&t, 0), "the 4th attempt in the window is rejected");
    }

    #[test]
    fn resets_on_new_window() {
        let mut rl = RateLimiter::new(1);
        let t = token(1);
        assert!(rl.allow(&t, 0));
        assert!(!rl.allow(&t, 0));
        assert!(rl.allow(&t, 1), "a new window resets the counter");
    }

    #[test]
    fn tokens_are_independent() {
        let mut rl = RateLimiter::new(1);
        assert!(rl.allow(&token(1), 0));
        assert!(rl.allow(&token(2), 0), "a different token has its own budget");
        assert!(!rl.allow(&token(1), 0));
    }

    #[test]
    fn keyed_limiter_works_for_string_subjects() {
        // The generalized limiter caps per arbitrary key (e.g. an account
        // subject), independently per key, resetting each window.
        let mut rl: KeyedRateLimiter<String> = KeyedRateLimiter::new(2);
        let a = "user-a".to_string();
        let b = "user-b".to_string();
        assert!(rl.allow(&a, 0));
        assert!(rl.allow(&a, 0));
        assert!(!rl.allow(&a, 0), "user-a is capped at 2 per window");
        assert!(rl.allow(&b, 0), "user-b has an independent budget");
        assert!(rl.allow(&a, 1), "a new window resets user-a");
    }

    #[test]
    fn evicts_past_window_entries_so_memory_stays_bounded() {
        // #195 (frozen): one entry per distinct key in a window is fine, but they must NOT accumulate
        // forever across windows. After the window advances, stale keys are pruned.
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::new(5);
        for k in 0..1000u64 {
            rl.allow(&k, 0);
        }
        assert_eq!(rl.tracked_keys(), 1000, "all keys tracked within their window");
        // One call in the next window sweeps the 1000 stale entries; only the current key remains.
        rl.allow(&42, 1);
        assert_eq!(rl.tracked_keys(), 1, "past-window entries evicted on the window transition");
        // Limiting still works after eviction.
        let mut rl2: KeyedRateLimiter<u64> = KeyedRateLimiter::new(2);
        assert!(rl2.allow(&7, 0) && rl2.allow(&7, 0) && !rl2.allow(&7, 0));
        assert!(rl2.allow(&7, 5), "a much later window resets the key");
        assert_eq!(rl2.tracked_keys(), 1);
    }

    #[test]
    fn with_max_tracked_keys_never_exceeds_the_cap_in_a_single_all_time_window_414() {
        // #414: `window_secs == 0` callers always pass `window = 0` forever, so the
        // window-transition sweep above never fires -- this is the actual bug scenario.
        // Without a capacity bound, every one of these 10,000 distinct keys would
        // accumulate forever.
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::with_max_tracked_keys(5, 100);
        for k in 0..10_000u64 {
            rl.allow(&k, 0);
            assert!(rl.tracked_keys() <= 100, "never exceeds the configured cap, key {k}");
        }
        assert_eq!(rl.tracked_keys(), 100, "settles at exactly the cap, not below it");
    }

    #[test]
    fn with_max_tracked_keys_evicts_oldest_first_and_keeps_limiting_correctly_414() {
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::with_max_tracked_keys(2, 3);
        assert!(rl.allow(&1, 0) && rl.allow(&1, 0) && !rl.allow(&1, 0), "key 1 hits its own per-window cap");
        assert!(rl.allow(&2, 0));
        assert!(rl.allow(&3, 0));
        assert_eq!(rl.tracked_keys(), 3, "at capacity, not yet evicting");

        // A 4th distinct key evicts the oldest (key 1) to make room.
        assert!(rl.allow(&4, 0));
        assert_eq!(rl.tracked_keys(), 3, "still at the cap, not over it");

        // Key 1 was evicted -- it gets a FRESH budget on next use (its old count is gone),
        // proving eviction actually happened rather than just refusing new keys outright.
        assert!(rl.allow(&1, 0), "evicted key 1 starts over with a clean budget");
        assert!(rl.allow(&1, 0));
        assert!(!rl.allow(&1, 0), "and is still correctly capped going forward");
    }

    #[test]
    fn over_limit_reads_without_consuming_budget() {
        // The split record/enforce contract: `over_limit` must never advance the
        // counter, or the enforcement check would itself push a borderline key over
        // the limit it is checking.
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::new(2);
        assert!(!rl.over_limit(&1, 0), "an unknown key is never over-limit");
        assert!(rl.allow(&1, 0));
        // Any number of reads between attempts changes nothing.
        for _ in 0..10 {
            assert!(!rl.over_limit(&1, 0), "1 of 2 used — still under");
        }
        assert!(rl.allow(&1, 0), "the second attempt is still allowed after the reads");
        assert!(rl.over_limit(&1, 0), "budget exhausted — now over");
        assert!(!rl.allow(&1, 0));
        assert!(rl.over_limit(&1, 0), "a rejected attempt keeps it over, not double-over");
    }

    #[test]
    fn over_limit_clears_in_a_new_window() {
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::new(1);
        assert!(rl.allow(&1, 0));
        assert!(rl.over_limit(&1, 0));
        // The same key in a LATER window is not over-limit even before any `allow`
        // sweeps or resets it — the stale count is dead by definition.
        assert!(!rl.over_limit(&1, 1), "a new window clears the penalty on read");
        assert!(rl.allow(&1, 1), "and the budget is genuinely fresh");
    }

    /// A single well-behaved key, used every window forever, must not leak memory. The window
    /// sweep evicts the key from `counters` on every transition it doesn't renew fast enough to
    /// straddle (by design — a strictly-past-window entry is dead), so the "is this a new key"
    /// check in `allow` sees it as new again on its very next use. Without the fix, that
    /// re-entered `insertion_order.push_back` every single window even though nothing was ever
    /// configured to cap or evict from it -- pure, unbounded, non-adversarial growth over the
    /// process's uptime. Only `insertion_order` leaked; `counters` was always correctly bounded
    /// by the window sweep regardless.
    #[test]
    fn default_uncapped_limiter_never_grows_insertion_order_across_many_windows() {
        let mut rl: RateLimiter = RateLimiter::new(5);
        let t = token(1);
        for window in 0..1000u64 {
            rl.allow(&t, window);
        }
        assert_eq!(
            rl.insertion_order_len(),
            0,
            "insertion_order must stay empty with no max_tracked_keys configured, not grow \
             one entry per window for a single well-behaved key"
        );
        assert_eq!(rl.tracked_keys(), 1, "counters itself was always correctly bounded");
    }

    #[test]
    fn with_max_tracked_keys_reusing_an_existing_key_does_not_evict_414() {
        // Re-using an already-tracked key must not count as "a new key" for eviction
        // purposes, and must not itself get evicted just for being used again.
        let mut rl: KeyedRateLimiter<u64> = KeyedRateLimiter::with_max_tracked_keys(10, 2);
        assert!(rl.allow(&1, 0));
        assert!(rl.allow(&2, 0));
        for _ in 0..5 {
            assert!(rl.allow(&1, 0), "repeatedly using key 1 must not evict it or anything else");
        }
        assert_eq!(rl.tracked_keys(), 2, "still exactly the two real keys, no phantom growth");
    }
}
