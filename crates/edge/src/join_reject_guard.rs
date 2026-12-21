//! Repeat-rejection guard for channel joins: aggregated logging + tarpit.
//!
//! Observed in production: one stale agent retried a join for a since-deleted channel
//! with an expired grant every few seconds for two weeks -- ~7,600 refusals per day,
//! two log lines each. The existing per-IP definitive-refusal penalty
//! ([`crate::state::JoinRefusalPenalty`], 30 refusals/min/IP, then shed pre-handshake)
//! never engaged: a retrier at ~5/min stays far below that budget by design, because
//! the budget must tolerate a NAT shared with innocent tenants. This guard is the
//! complement for the SLOW retrier:
//!
//! 1. **Aggregated log** -- identical refusals, keyed `(peer IP, channel, reason)`, are
//!    logged in full once per window and then summarized with a count, reusing the
//!    #530/#533 core ([`crate::log_throttle::WindowLogThrottle`]). The caller's own echo
//!    of the same error (`channel admit failed`, the `:443` front-door line, the WS
//!    line) is suppressed together with it via the typed
//!    [`crate::channel_broker::AggregatedRefusal`] marker.
//! 2. **Tarpit** -- after `N` *consecutive identical* refusals from the same key, the
//!    refusal response is delayed with exponential backoff up to a cap. A client that
//!    waits for the answer before retrying (every real client does) is thereby slowed
//!    to roughly one attempt per cap interval.
//!
//! Why a tarpit and NOT an early refusal before `authorize`/grant verification: the
//! only things known before verification are the peer IP and the claimed channel, and
//! both are shared by innocent parties (NAT, a channel's other members). Refusing on
//! them without looking at the grant would lock out a legitimate member holding a fresh
//! valid grant. The tarpit is consulted only at the point a refusal has ALREADY been
//! decided, so a valid join is never delayed -- and a successful admission clears the
//! state for its `(peer, channel)`.
//!
//! Bounds: the key table is capped ([`JoinRejectConfig::max_keys`]); at the cap the
//! cheapest victim goes first (an expired entry, else the lowest count, else the
//! oldest), so an attacker rotating keys -- all count 1 -- flushes other count-1 junk,
//! not the persistent offender that has already earned a delay. Entries older than the
//! quiet period are treated as fresh on access and swept at most once a minute. The
//! number of simultaneously delayed connections is capped too
//! ([`JoinRejectConfig::max_tarpitted`]); beyond it a refusal is answered immediately
//! (never held).
//!
//! `grant-status` (the edge cannot read the revocation state) and `pairing` are
//! edge-side conditions, not client faults: they are never tarpitted (their log lines
//! are still aggregated).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ct_common::channel::UnixSeconds;
use tokio::time::Instant;

use crate::log_throttle::{LogDecision, WindowLogThrottle};

type Chan = [u8; 32];

/// The hard ceiling on the tarpit delay. The ct-agent admission exchange gives up after
/// 15 s and the edge's own join timeout is 15 s; a delay near either would turn a
/// refusal into a client-side timeout. Applied on top of whatever the env asks for.
pub const MAX_DELAY_CEILING_MS: u64 = 10_000;

/// Tunables (all env-overridable, see [`JoinRejectConfig::from_lookup`]).
#[derive(Clone, Debug)]
pub struct JoinRejectConfig {
    /// Master switch for BOTH halves (aggregation and tarpit). Off = the pre-guard
    /// behaviour, every refusal logged line for line.
    pub enabled: bool,
    /// `N`: the N-th consecutive identical refusal is the first one delayed.
    pub throttle_after: u32,
    /// First delay (at the N-th refusal); doubles per further refusal.
    pub delay_base: Duration,
    /// Upper bound of the delay.
    pub delay_cap: Duration,
    /// A key with no refusal for this long starts over at zero.
    pub quiet_reset: Duration,
    /// Capacity of the key table.
    pub max_keys: usize,
    /// Capacity of simultaneously delayed connections.
    pub max_tarpitted: usize,
    /// Length of one log aggregation window, seconds.
    pub log_window_secs: u64,
    /// Distinct keys one log window tracks (identity beyond it is counted, not named).
    pub log_max_keys: usize,
}

impl Default for JoinRejectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            throttle_after: 5,
            delay_base: Duration::from_millis(500),
            delay_cap: Duration::from_millis(10_000),
            quiet_reset: Duration::from_secs(600),
            max_keys: 4096,
            max_tarpitted: 256,
            log_window_secs: 600,
            log_max_keys: 256,
        }
    }
}

fn parse_num(raw: Option<&str>, default: u64, min: u64, max: u64) -> u64 {
    match raw.map(str::trim).and_then(|s| s.parse::<u64>().ok()) {
        Some(v) => v.clamp(min, max),
        None => default,
    }
}

impl JoinRejectConfig {
    /// Build from an env-like lookup (pure, so the parsing is testable without touching
    /// the process environment). Unparseable values fall back to the default; numbers
    /// are clamped to a safe range rather than rejected, so a typo cannot disable the
    /// guard or make it hold connections for minutes.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let d = Self::default();
        let enabled = !get("CT_EDGE_JOIN_REJECT_THROTTLE")
            .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no"));
        let base_ms = parse_num(get("CT_EDGE_JOIN_REJECT_DELAY_BASE_MS").as_deref(), d.delay_base.as_millis() as u64, 1, MAX_DELAY_CEILING_MS);
        let cap_ms = parse_num(get("CT_EDGE_JOIN_REJECT_DELAY_MAX_MS").as_deref(), d.delay_cap.as_millis() as u64, 1, MAX_DELAY_CEILING_MS).max(base_ms);
        Self {
            enabled,
            throttle_after: parse_num(get("CT_EDGE_JOIN_REJECT_AFTER").as_deref(), d.throttle_after as u64, 1, 1000) as u32,
            delay_base: Duration::from_millis(base_ms),
            delay_cap: Duration::from_millis(cap_ms),
            quiet_reset: Duration::from_secs(parse_num(get("CT_EDGE_JOIN_REJECT_QUIET_SECS").as_deref(), d.quiet_reset.as_secs(), 10, 86_400)),
            max_keys: parse_num(get("CT_EDGE_JOIN_REJECT_MAX_KEYS").as_deref(), d.max_keys as u64, 16, 65_536) as usize,
            max_tarpitted: parse_num(get("CT_EDGE_JOIN_REJECT_MAX_TARPITTED").as_deref(), d.max_tarpitted as u64, 1, 4096) as usize,
            log_window_secs: parse_num(get("CT_EDGE_JOIN_REJECT_LOG_WINDOW_SECS").as_deref(), d.log_window_secs, 1, 86_400),
            log_max_keys: d.log_max_keys,
        }
    }

    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
}

/// Collapse a peer address to its throttling identity: IPv4-mapped IPv6 becomes IPv4,
/// and IPv6 is reduced to its /64 so rotating the host part of a delegated prefix does
/// not mint a fresh key per attempt.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            for b in &mut o[8..] {
                *b = 0;
            }
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

/// Edge-side conditions the client did not cause: never tarpitted.
fn tarpit_applies(tag: &str) -> bool {
    !matches!(tag, "grant-status" | "pairing")
}

#[derive(Debug)]
struct Entry {
    tag: &'static str,
    count: u32,
    last: Instant,
}

struct Limiter {
    map: HashMap<(IpAddr, Option<Chan>), Entry>,
    last_sweep: Option<Instant>,
}

impl Limiter {
    /// Note one refusal; returns `(count of consecutive identical refusals, evicted)`.
    fn note(&mut self, cfg: &JoinRejectConfig, key: (IpAddr, Option<Chan>), tag: &'static str, now: Instant) -> (u32, bool) {
        // TTL sweep, at most once a minute (O(n), so never per attempt).
        if self.last_sweep.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(60)) {
            self.last_sweep = Some(now);
            self.map.retain(|_, e| now.saturating_duration_since(e.last) <= cfg.quiet_reset);
        }
        if let Some(e) = self.map.get_mut(&key) {
            // Quiet for long enough, or a DIFFERENT reason this time: the streak of
            // identical refusals is broken, start over.
            if now.saturating_duration_since(e.last) > cfg.quiet_reset || e.tag != tag {
                e.tag = tag;
                e.count = 0;
            }
            e.count = e.count.saturating_add(1);
            e.last = now;
            return (e.count, false);
        }
        let mut evicted = false;
        if self.map.len() >= cfg.max_keys {
            // Cheapest victim: expired first, then lowest count, then oldest.
            let victim = self
                .map
                .iter()
                .min_by_key(|(_, e)| (now.saturating_duration_since(e.last) <= cfg.quiet_reset, e.count, e.last))
                .map(|(k, _)| *k);
            if let Some(v) = victim {
                self.map.remove(&v);
                evicted = true;
            }
        }
        self.map.insert(key, Entry { tag, count: 1, last: now });
        (1, evicted)
    }

    fn clear(&mut self, key: &(IpAddr, Option<Chan>)) {
        self.map.remove(key);
    }
}

/// Delay for the `count`-th consecutive identical refusal. `count == throttle_after`
/// is the first delayed one (`delay_base`), then doubling, capped.
fn delay_for(cfg: &JoinRejectConfig, count: u32) -> Duration {
    if count < cfg.throttle_after {
        return Duration::ZERO;
    }
    let shift = (count - cfg.throttle_after).min(20);
    cfg.delay_base.saturating_mul(1u32 << shift).min(cfg.delay_cap)
}

type LogKey = (IpAddr, Option<Chan>, &'static str);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn describe(k: &LogKey) -> String {
    match &k.1 {
        Some(c) => format!("peer={} channel={} [{}]", k.0, hex(c), k.2),
        None => format!("peer={} [{}]", k.0, k.2),
    }
}

/// What the refusal site should do with one refusal.
#[derive(Debug, PartialEq, Eq)]
pub struct RejectVerdict {
    /// Log this refusal in full (first of its key this window).
    pub log_full: bool,
    /// Consecutive identical refusals including this one (0 when the guard is off).
    pub count: u32,
    /// Hold the response this long before writing it.
    pub delay: Duration,
    /// A finished window's aggregate line, to be emitted before this refusal's own.
    pub summary: Option<String>,
}

pub struct JoinRejectGuard {
    cfg: JoinRejectConfig,
    limiter: Mutex<Limiter>,
    log: Mutex<WindowLogThrottle<LogKey>>,
    tarpitted: AtomicUsize,
    rejects: AtomicU64,
    throttled: AtomicU64,
    tarpit_shed: AtomicU64,
    log_suppressed: AtomicU64,
    evictions: AtomicU64,
    #[cfg(test)]
    sink: Mutex<Vec<String>>,
}

impl JoinRejectGuard {
    pub fn new(cfg: JoinRejectConfig) -> Self {
        let log = WindowLogThrottle::new(cfg.log_window_secs, cfg.log_max_keys, 3);
        Self {
            cfg,
            limiter: Mutex::new(Limiter { map: HashMap::new(), last_sweep: None }),
            log: Mutex::new(log),
            tarpitted: AtomicUsize::new(0),
            rejects: AtomicU64::new(0),
            throttled: AtomicU64::new(0),
            tarpit_shed: AtomicU64::new(0),
            log_suppressed: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            #[cfg(test)]
            sink: Mutex::new(Vec::new()),
        }
    }

    pub fn config(&self) -> &JoinRejectConfig {
        &self.cfg
    }

    /// Note one refusal at the monotonic `now` / wall `now_unix` (both injected so the
    /// decision is testable without a clock).
    pub fn on_reject_at(&self, ip: IpAddr, chan: Option<Chan>, tag: &'static str, now: Instant, now_unix: UnixSeconds) -> RejectVerdict {
        self.rejects.fetch_add(1, Ordering::Relaxed);
        if !self.cfg.enabled {
            return RejectVerdict { log_full: true, count: 0, delay: Duration::ZERO, summary: None };
        }
        let ip = peer_key(ip);
        let (count, evicted) = {
            let mut l = self.limiter.lock().unwrap_or_else(|p| p.into_inner());
            l.note(&self.cfg, (ip, chan), tag, now)
        };
        if evicted {
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        let delay = if tarpit_applies(tag) { delay_for(&self.cfg, count) } else { Duration::ZERO };
        let (summary, decision) = {
            let mut t = self.log.lock().unwrap_or_else(|p| p.into_inner());
            (t.window_summary(now_unix), t.note(now_unix, (ip, chan, tag)))
        };
        let log_full = decision == LogDecision::LogFull;
        if !log_full {
            self.log_suppressed.fetch_add(1, Ordering::Relaxed);
        }
        let summary = summary.map(|s| {
            format!(
                "ct-edge: channel-join refusal summary — {} refusal(s) of {} distinct (peer, channel, reason) key(s) in the last {}s ({} beyond the tracking cap); repeats after each key's first full line are aggregated here; top: {}",
                s.total,
                s.distinct_keys,
                self.cfg.log_window_secs,
                s.untracked,
                s.top.iter().map(|(k, n)| format!("{} x{n}", describe(k))).collect::<Vec<_>>().join(", "),
            )
        });
        RejectVerdict { log_full, count, delay, summary }
    }

    pub fn on_reject(&self, ip: IpAddr, chan: Option<Chan>, tag: &'static str, now_unix: UnixSeconds) -> RejectVerdict {
        self.on_reject_at(ip, chan, tag, Instant::now(), now_unix)
    }

    /// A join from `(ip, chan)` was admitted: forget its refusal streak.
    pub fn on_success(&self, ip: IpAddr, chan: Chan) {
        if !self.cfg.enabled {
            return;
        }
        let key = (peer_key(ip), Some(chan));
        self.limiter.lock().unwrap_or_else(|p| p.into_inner()).clear(&key);
    }

    /// Hold the caller for `delay` if a tarpit slot is free; otherwise return at once
    /// (a full tarpit never queues more connections). Returns whether it waited.
    pub async fn tarpit(&self, delay: Duration) -> bool {
        if delay.is_zero() {
            return false;
        }
        let cap = self.cfg.max_tarpitted;
        let got = self
            .tarpitted
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < cap).then_some(n + 1))
            .is_ok();
        if !got {
            self.tarpit_shed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        struct Slot<'a>(&'a AtomicUsize);
        impl Drop for Slot<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _slot = Slot(&self.tarpitted);
        self.throttled.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(delay).await;
        true
    }

    /// The one place the guard's own lines leave the process (stderr; captured in tests).
    pub fn emit(&self, line: String) {
        #[cfg(test)]
        self.sink.lock().unwrap_or_else(|p| p.into_inner()).push(line.clone());
        eprintln!("{line}");
    }

    pub fn rejects_total(&self) -> u64 {
        self.rejects.load(Ordering::Relaxed)
    }
    pub fn throttled_total(&self) -> u64 {
        self.throttled.load(Ordering::Relaxed)
    }
    pub fn tarpit_shed_total(&self) -> u64 {
        self.tarpit_shed.load(Ordering::Relaxed)
    }
    pub fn log_suppressed_total(&self) -> u64 {
        self.log_suppressed.load(Ordering::Relaxed)
    }
    pub fn evictions_total(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }
    pub fn tracked_keys(&self) -> usize {
        self.limiter.lock().unwrap_or_else(|p| p.into_inner()).map.len()
    }
    pub fn max_keys(&self) -> usize {
        self.cfg.max_keys
    }
    pub fn tarpitted_now(&self) -> usize {
        self.tarpitted.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn emitted(&self) -> Vec<String> {
        self.sink.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

static GLOBAL: OnceLock<JoinRejectGuard> = OnceLock::new();

/// The process-wide guard. Configured from the environment on first use (the edge
/// touches it at startup so the values are logged once). Unit-test builds start with
/// the guard OFF so the many existing tests that refuse repeatedly from one fixed peer
/// are not delayed; tests of the guard itself build their own instance.
pub fn global() -> &'static JoinRejectGuard {
    GLOBAL.get_or_init(|| {
        #[cfg(test)]
        {
            JoinRejectGuard::new(JoinRejectConfig { enabled: false, ..JoinRejectConfig::default() })
        }
        #[cfg(not(test))]
        {
            JoinRejectGuard::new(JoinRejectConfig::from_env())
        }
    })
}

/// Startup hook: instantiate from the env and log the effective values once.
pub fn init_and_log() {
    let c = global().config();
    if c.enabled {
        eprintln!(
            "ct-edge: channel-join repeat-refusal guard on: tarpit from the {}th identical refusal (peer, channel, reason), delay {}ms doubling up to {}ms, reset after {}s quiet, ≤{} keys, ≤{} delayed connections, log window {}s (CT_EDGE_JOIN_REJECT_*)",
            c.throttle_after,
            c.delay_base.as_millis(),
            c.delay_cap.as_millis(),
            c.quiet_reset.as_secs(),
            c.max_keys,
            c.max_tarpitted,
            c.log_window_secs,
        );
    } else {
        eprintln!("ct-edge: channel-join repeat-refusal guard DISABLED (CT_EDGE_JOIN_REJECT_THROTTLE=off): every refusal is logged line for line");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cfg() -> JoinRejectConfig {
        JoinRejectConfig { throttle_after: 3, delay_base: Duration::from_millis(100), delay_cap: Duration::from_millis(500), quiet_reset: Duration::from_secs(60), max_keys: 4, ..JoinRejectConfig::default() }
    }

    #[test]
    fn nth_identical_refusal_is_the_first_delayed_and_backoff_is_capped() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        let c = Some([1u8; 32]);
        let d: Vec<Duration> = (0..8).map(|i| g.on_reject_at(ip("203.0.113.1"), c, "not-member", t0 + Duration::from_secs(i), 1000).delay).collect();
        let ms: Vec<u128> = d.iter().map(|x| x.as_millis()).collect();
        assert_eq!(ms, vec![0, 0, 100, 200, 400, 500, 500, 500], "N=3: 3rd is the first delay, doubling, capped at 500ms");
    }

    #[test]
    fn success_resets_the_streak() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        let c = [2u8; 32];
        for i in 0..4 {
            g.on_reject_at(ip("203.0.113.2"), Some(c), "grant-verify", t0 + Duration::from_secs(i), 1000);
        }
        assert!(g.on_reject_at(ip("203.0.113.2"), Some(c), "grant-verify", t0 + Duration::from_secs(5), 1000).delay > Duration::ZERO);
        g.on_success(ip("203.0.113.2"), c);
        assert_eq!(g.tracked_keys(), 0, "success drops the entry");
        assert_eq!(g.on_reject_at(ip("203.0.113.2"), Some(c), "grant-verify", t0 + Duration::from_secs(6), 1000).delay, Duration::ZERO);
    }

    #[test]
    fn quiet_period_resets_the_streak() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        let c = Some([3u8; 32]);
        for i in 0..4 {
            g.on_reject_at(ip("203.0.113.3"), c, "not-member", t0 + Duration::from_secs(i), 1000);
        }
        let late = t0 + Duration::from_secs(3 + 61);
        let v = g.on_reject_at(ip("203.0.113.3"), c, "not-member", late, 1000);
        assert_eq!((v.count, v.delay), (1, Duration::ZERO), "61s of quiet > 60s TTL: start over");
    }

    #[test]
    fn different_key_or_reason_is_unaffected_and_a_new_reason_breaks_the_streak() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..5 {
            g.on_reject_at(ip("203.0.113.4"), Some([4u8; 32]), "not-member", t0 + Duration::from_secs(i), 1000);
        }
        let other_ip = g.on_reject_at(ip("203.0.113.5"), Some([4u8; 32]), "not-member", t0, 1000);
        let other_chan = g.on_reject_at(ip("203.0.113.4"), Some([5u8; 32]), "not-member", t0, 1000);
        assert_eq!((other_ip.delay, other_chan.delay), (Duration::ZERO, Duration::ZERO));
        let other_reason = g.on_reject_at(ip("203.0.113.4"), Some([4u8; 32]), "possession", t0 + Duration::from_secs(9), 1000);
        assert_eq!((other_reason.count, other_reason.delay), (1, Duration::ZERO), "a different reason is a different streak");
    }

    #[test]
    fn table_is_bounded_and_the_persistent_offender_survives_key_rotation() {
        let g = JoinRejectGuard::new(cfg()); // max_keys = 4
        let t0 = Instant::now();
        let offender = Some([9u8; 32]);
        for i in 0..4 {
            g.on_reject_at(ip("198.51.100.9"), offender, "not-member", t0 + Duration::from_secs(i), 1000);
        }
        for i in 0..200u32 {
            let mut c = [0u8; 32];
            c[..4].copy_from_slice(&i.to_be_bytes());
            g.on_reject_at(ip("203.0.113.77"), Some(c), "not-member", t0 + Duration::from_secs(10), 1000);
            assert!(g.tracked_keys() <= 4, "never above the cap");
        }
        assert!(g.evictions_total() >= 190, "rotation evicts other count-1 junk");
        let v = g.on_reject_at(ip("198.51.100.9"), offender, "not-member", t0 + Duration::from_secs(11), 1000);
        assert_eq!(v.count, 5, "the offender with a streak was not flushed by the rotation");
    }

    #[test]
    fn expired_entries_are_swept_by_ttl() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..3u8 {
            g.on_reject_at(ip("203.0.113.6"), Some([i; 32]), "not-member", t0, 1000);
        }
        assert_eq!(g.tracked_keys(), 3);
        g.on_reject_at(ip("203.0.113.7"), Some([7u8; 32]), "not-member", t0 + Duration::from_secs(120), 1000);
        assert_eq!(g.tracked_keys(), 1, "the three stale entries are swept");
    }

    #[test]
    fn edge_side_reasons_are_never_tarpitted_but_still_counted() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        let mut last = None;
        for i in 0..10 {
            last = Some(g.on_reject_at(ip("203.0.113.8"), Some([8u8; 32]), "grant-status", t0 + Duration::from_secs(i), 1000));
        }
        let v = last.unwrap();
        assert_eq!((v.count, v.delay), (10, Duration::ZERO));
    }

    #[test]
    fn ipv6_is_keyed_by_its_slash_64_and_mapped_v4_by_its_v4() {
        let g = JoinRejectGuard::new(cfg());
        let t0 = Instant::now();
        let c = Some([6u8; 32]);
        for (i, a) in ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"].iter().enumerate() {
            let v = g.on_reject_at(ip(a), c, "not-member", t0 + Duration::from_secs(i as u64), 1000);
            assert_eq!(v.count as usize, i + 1, "same /64 shares one streak");
        }
        assert_eq!(g.on_reject_at(ip("2001:db8:1:3::1"), c, "not-member", t0, 1000).count, 1);
        let a = g.on_reject_at(ip("::ffff:192.0.2.1"), c, "not-member", t0, 1000);
        let b = g.on_reject_at(ip("192.0.2.1"), c, "not-member", t0, 1000);
        assert_eq!((a.count, b.count), (1, 2), "v4-mapped v6 is the same peer as the v4");
    }

    #[test]
    fn log_is_full_once_then_aggregated_with_a_count_in_the_summary() {
        let mut c = cfg();
        c.log_window_secs = 100;
        let g = JoinRejectGuard::new(c);
        let t0 = Instant::now();
        let k = Some([0xAB; 32]);
        let first = g.on_reject_at(ip("203.0.113.10"), k, "not-member", t0, 1000);
        assert!(first.log_full && first.summary.is_none());
        for i in 1..10 {
            let v = g.on_reject_at(ip("203.0.113.10"), k, "not-member", t0 + Duration::from_secs(i), 1000 + i);
            assert!(!v.log_full && v.summary.is_none());
        }
        let v = g.on_reject_at(ip("203.0.113.10"), k, "not-member", t0 + Duration::from_secs(200), 1200);
        let s = v.summary.expect("window elapsed -> one summary line");
        assert!(s.contains("10 refusal(s)") && s.contains("peer=203.0.113.10") && s.contains("[not-member] x10"), "{s}");
        assert!(v.log_full, "the next window logs the key in full again");
        assert_eq!(g.log_suppressed_total(), 9);
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_waits_the_delay_and_a_full_tarpit_sheds_instead_of_queueing() {
        let mut c = cfg();
        c.max_tarpitted = 1;
        let g = std::sync::Arc::new(JoinRejectGuard::new(c));
        let t = Instant::now();
        let g2 = g.clone();
        let h = tokio::spawn(async move { g2.tarpit(Duration::from_secs(5)).await });
        tokio::task::yield_now().await;
        assert_eq!(g.tarpitted_now(), 1);
        assert!(!g.tarpit(Duration::from_secs(5)).await, "slot taken: answered at once, not queued");
        assert_eq!(g.tarpit_shed_total(), 1);
        assert!(h.await.unwrap());
        assert!(t.elapsed() >= Duration::from_secs(5));
        assert_eq!(g.tarpitted_now(), 0, "slot released");
        assert!(!g.tarpit(Duration::ZERO).await);
    }

    #[test]
    fn disabled_guard_logs_everything_and_never_delays() {
        let g = JoinRejectGuard::new(JoinRejectConfig { enabled: false, ..cfg() });
        let t0 = Instant::now();
        for i in 0..20 {
            let v = g.on_reject_at(ip("203.0.113.11"), Some([1u8; 32]), "not-member", t0, 1000 + i);
            assert!(v.log_full && v.delay.is_zero());
        }
        assert_eq!(g.tracked_keys(), 0);
    }

    #[test]
    fn env_parsing_defaults_clamps_and_off_switch() {
        let none = JoinRejectConfig::from_lookup(|_| None);
        assert!(none.enabled && none.throttle_after == 5 && none.delay_cap == Duration::from_millis(10_000));
        let m: HashMap<&str, &str> = [
            ("CT_EDGE_JOIN_REJECT_AFTER", "2"),
            ("CT_EDGE_JOIN_REJECT_DELAY_BASE_MS", "50"),
            ("CT_EDGE_JOIN_REJECT_DELAY_MAX_MS", "9999999"),
            ("CT_EDGE_JOIN_REJECT_QUIET_SECS", "abc"),
            ("CT_EDGE_JOIN_REJECT_MAX_KEYS", "1"),
        ]
        .into();
        let c = JoinRejectConfig::from_lookup(|k| m.get(k).map(|s| s.to_string()));
        assert_eq!(c.throttle_after, 2);
        assert_eq!(c.delay_base, Duration::from_millis(50));
        assert_eq!(c.delay_cap, Duration::from_millis(MAX_DELAY_CEILING_MS), "clamped to the ceiling");
        assert_eq!(c.quiet_reset, Duration::from_secs(600), "garbage -> default");
        assert_eq!(c.max_keys, 16, "clamped up to the floor");
        let off = JoinRejectConfig::from_lookup(|k| (k == "CT_EDGE_JOIN_REJECT_THROTTLE").then(|| "off".to_string()));
        assert!(!off.enabled);
    }
}
