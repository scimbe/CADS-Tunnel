//! Per-source cap on connections that are **not yet admitted**.
//!
//! A connection counts against its source only while it has not yet shown that it is a
//! real tunnel participant: from the accept (QUIC: the completed handshake, TCP: the
//! accepted socket) until it has registered an agent, solved the proof of work for a
//! resolvable token, or been handed to a long-lived path (browser, portal, relay). Agents
//! that are registered and relays that are established do **not** count, so a campus or
//! company behind one NAT address can run any number of them.
//!
//! The key is the peer IP; an IPv6 peer is keyed by its `/64`, because a single customer
//! normally holds at least that much address space and could otherwise rotate through it.
//! IPv4-mapped IPv6 addresses are keyed as the IPv4 address they carry.
//!
//! Spoofing: QUIC counts only after the handshake completed (the peer received our
//! handshake packets, so the address is real), and the TCP accept implies the same. A
//! spoofed source can therefore not use up somebody else's allowance.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Default allowance of not-yet-admitted connections per source. Well above what a
/// large NAT'd site starts at the same moment (the 150-client test uses a third of it),
/// and a small fraction of the default 8192 global connection cap, so one source cannot
/// take more than 1/32 of it while it is still unproven.
pub const DEFAULT_MAX_UNADMITTED_PER_SOURCE: u32 = 256;

/// What a source is counted as: an IPv4 address, or the `/64` prefix of an IPv6 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
}

/// The counting key of `ip` (see the module doc).
pub fn source_key(ip: IpAddr) -> SourceKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => SourceKey::V4(v4.octets()),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut p = [0u8; 8];
            p.copy_from_slice(&o[..8]);
            SourceKey::V6Prefix(p)
        }
    }
}

struct Inner {
    max: usize,
    per_source: Mutex<HashMap<SourceKey, u32>>,
    /// Sheds of THIS instance, for tests and the throttled log line.
    shed: AtomicU64,
    /// Unix second of the last shed log line (0 = never).
    last_log: AtomicU64,
    shed_since_log: AtomicU64,
}

/// The shared allowance table. Cheap to clone; every listener of one edge shares one.
#[derive(Clone)]
pub struct SourceCap(Arc<Inner>);

/// One counted connection. Dropping it, or calling [`SourceSlot::admit`], gives the
/// allowance back; both are idempotent.
pub struct SourceSlot {
    cap: SourceCap,
    key: SourceKey,
    held: AtomicBool,
}

/// Process-wide figures for `/metrics`, in the style of `transport::listener_shed_totals`
/// (the accept loops have no `EdgeState` handle to hang them on).
static SHEDS_BY_LISTENER: Mutex<Option<HashMap<&'static str, u64>>> = Mutex::new(None);
static UNADMITTED_NOW: AtomicU64 = AtomicU64::new(0);

/// `ct_edge_unadmitted_source_sheds_total`: `(listener, count)`, sorted.
pub fn source_shed_totals() -> Vec<(&'static str, u64)> {
    let mut v: Vec<_> = SHEDS_BY_LISTENER
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
        .into_iter()
        .collect();
    v.sort_unstable_by_key(|(l, _)| *l);
    v
}

/// `ct_edge_unadmitted_connections`: connections currently counted against a source.
pub fn unadmitted_now() -> u64 {
    UNADMITTED_NOW.load(Ordering::Relaxed)
}

/// Minimum seconds between two shed log lines.
const SHED_LOG_INTERVAL_SECS: u64 = 10;

impl SourceCap {
    /// Allow at most `max` not-yet-admitted connections per source.
    pub fn new(max: usize) -> Self {
        Self(Arc::new(Inner {
            max,
            per_source: Mutex::new(HashMap::new()),
            shed: AtomicU64::new(0),
            last_log: AtomicU64::new(0),
            shed_since_log: AtomicU64::new(0),
        }))
    }

    /// The configured allowance per source.
    pub fn max(&self) -> usize {
        self.0.max
    }

    /// Sheds recorded by this instance.
    pub fn shed_total(&self) -> u64 {
        self.0.shed.load(Ordering::Relaxed)
    }

    /// Connections of `ip`'s source currently counted (tests, diagnostics).
    pub fn held_by(&self, ip: IpAddr) -> usize {
        let key = source_key(ip);
        self.0
            .per_source
            .lock()
            .map(|m| m.get(&key).copied().unwrap_or(0) as usize)
            .unwrap_or(0)
    }

    /// Distinct sources currently counted (tests, diagnostics).
    pub fn tracked_sources(&self) -> usize {
        self.0.per_source.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Count one more not-yet-admitted connection from `ip`. `None` means the source is
    /// at its allowance: the caller must refuse the connection. `listener` labels the
    /// metric and the throttled log line.
    pub fn try_enter(&self, ip: IpAddr, listener: &'static str) -> Option<SourceSlot> {
        let key = source_key(ip);
        {
            let mut map = self.0.per_source.lock().ok()?;
            let n = map.entry(key).or_insert(0);
            if (*n as usize) >= self.0.max {
                drop(map);
                self.note_shed(ip, listener);
                return None;
            }
            *n += 1;
        }
        UNADMITTED_NOW.fetch_add(1, Ordering::Relaxed);
        Some(SourceSlot {
            cap: self.clone(),
            key,
            held: AtomicBool::new(true),
        })
    }

    fn note_shed(&self, ip: IpAddr, listener: &'static str) {
        self.0.shed.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = SHEDS_BY_LISTENER.lock() {
            *g.get_or_insert_with(HashMap::new)
                .entry(listener)
                .or_insert(0) += 1;
        }
        let pending = self.0.shed_since_log.fetch_add(1, Ordering::Relaxed) + 1;
        let now = ct_common::time::now_secs();
        let last = self.0.last_log.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= SHED_LOG_INTERVAL_SECS
            && self
                .0
                .last_log
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.0.shed_since_log.store(0, Ordering::Relaxed);
            eprintln!(
                "ct-edge: {listener} refused {pending} connection(s) from sources at their allowance of {} \
                 not-yet-admitted connections (latest source {ip}; CT_EDGE_MAX_UNADMITTED_PER_IP)",
                self.0.max
            );
        }
    }

    fn release(&self, key: SourceKey) {
        if let Ok(mut map) = self.0.per_source.lock() {
            if let Some(n) = map.get_mut(&key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&key);
                }
            }
        }
        UNADMITTED_NOW.fetch_sub(1, Ordering::Relaxed);
    }
}

impl SourceSlot {
    /// This connection is admitted (registered, proven, or handed to a long-lived
    /// path): it stops counting against its source.
    pub fn admit(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            self.cap.release(self.key);
        }
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        self.admit();
    }
}

/// Resolve `CT_EDGE_MAX_UNADMITTED_PER_IP`: unset = [`DEFAULT_MAX_UNADMITTED_PER_SOURCE`],
/// a positive integer overrides it, `0`/`off`/`false`/`none` disables the check, a typo
/// keeps the default (same convention as every other flood limit).
pub fn resolve_per_source_limit(raw: Option<&str>) -> Option<u32> {
    crate::serve::resolve_flood_limit(raw, DEFAULT_MAX_UNADMITTED_PER_SOURCE)
}

/// When to demand QUIC address validation (a Retry round trip) from a new peer.
///
/// A QUIC Initial carries a source address anybody can forge. Without validation every
/// forged Initial takes a connection permit and starts a handshake towards the forged
/// address for the whole handshake timeout, and the handshake flights are reflected at
/// the victim. A Retry costs one round trip for a peer that has not connected before
/// (peers that hold a NEW_TOKEN from an earlier connection skip it) and costs the edge no
/// state at all. Since a round trip on every connection is not free for the many short
/// one-shot clients, the default asks for it only once the connection cap is filling up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryPolicy {
    /// Never (the behaviour before this existed).
    Off,
    /// Once `in_use * 100 >= max * pct` of the connection cap. `0` means always.
    AboveFillPercent(u32),
}

/// Default fill level (percent of the connection cap) from which Retry is demanded.
pub const DEFAULT_RETRY_ABOVE_PERCENT: u32 = 10;

impl RetryPolicy {
    /// `CT_EDGE_QUIC_RETRY_ABOVE_PCT`: unset = [`DEFAULT_RETRY_ABOVE_PERCENT`], an integer
    /// `0..=100` sets the fill level (`0` = always), `off` disables Retry; a typo keeps the
    /// default so it can never silently open the door.
    pub fn from_env_value(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            None => Self::AboveFillPercent(DEFAULT_RETRY_ABOVE_PERCENT),
            Some(v) if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("never") => {
                Self::Off
            }
            Some(v) => match v.parse::<u32>() {
                Ok(n) if n <= 100 => Self::AboveFillPercent(n),
                _ => Self::AboveFillPercent(DEFAULT_RETRY_ABOVE_PERCENT),
            },
        }
    }

    /// Whether a not-yet-validated peer must be sent a Retry given the cap's fill level.
    pub fn demands_retry(&self, in_use: usize, max: Option<usize>) -> bool {
        match (*self, max) {
            (Self::Off, _) => false,
            (Self::AboveFillPercent(0), _) => true,
            (Self::AboveFillPercent(_), None) => false,
            (Self::AboveFillPercent(p), Some(max)) => {
                in_use.saturating_mul(100) >= max.saturating_mul(p as usize)
            }
        }
    }
}

static RETRIES_SENT: AtomicU64 = AtomicU64::new(0);

/// `ct_edge_quic_retries_sent_total`.
pub fn quic_retries_sent() -> u64 {
    RETRIES_SENT.load(Ordering::Relaxed)
}

/// Answer `incoming` with a Retry if the policy demands one and its address is not yet
/// validated. Returns the `Incoming` back when it should be handled normally.
pub fn retry_unvalidated(
    policy: RetryPolicy,
    incoming: quinn::Incoming,
    cap: Option<&crate::state::ConnectionCap>,
) -> Option<quinn::Incoming> {
    if incoming.remote_address_validated()
        || !policy.demands_retry(cap.map_or(0, |c| c.in_use()), cap.map(|c| c.max()))
    {
        return Some(incoming);
    }
    match incoming.retry() {
        Ok(()) => {
            RETRIES_SENT.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(e) => Some(e.into_incoming()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, d))
    }

    #[test]
    fn refuses_past_the_allowance_and_frees_on_admit_and_drop() {
        let cap = SourceCap::new(2);
        let a = cap.try_enter(v4(1), "t").unwrap();
        let b = cap.try_enter(v4(1), "t").unwrap();
        assert!(
            cap.try_enter(v4(1), "t").is_none(),
            "third from one source is refused"
        );
        assert_eq!(cap.shed_total(), 1);
        assert!(
            cap.try_enter(v4(2), "t").is_some(),
            "another source is unaffected"
        );
        a.admit();
        a.admit(); // idempotent
        assert_eq!(cap.held_by(v4(1)), 1);
        let c = cap.try_enter(v4(1), "t").expect("admitting freed a slot");
        drop(b);
        drop(c);
        assert_eq!(cap.held_by(v4(1)), 0);
        drop(a);
        assert_eq!(
            cap.held_by(v4(1)),
            0,
            "an admitted slot does not release twice"
        );
    }

    #[test]
    fn admitted_connections_do_not_count() {
        let cap = SourceCap::new(2);
        let mut admitted = Vec::new();
        for _ in 0..500 {
            let s = cap
                .try_enter(v4(9), "t")
                .expect("each one is admitted before the next");
            s.admit();
            admitted.push(s);
        }
        assert_eq!(cap.held_by(v4(9)), 0);
        assert_eq!(
            cap.tracked_sources(),
            0,
            "no per-source state is kept for admitted peers"
        );
    }

    #[test]
    fn ipv6_is_keyed_by_its_slash_64_and_mapped_v4_by_the_v4_address() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        assert_ne!(source_key(a), source_key(other));
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201));
        assert_eq!(
            source_key(mapped),
            source_key(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        let cap = SourceCap::new(1);
        let _held = cap.try_enter(a, "t").unwrap();
        assert!(
            cap.try_enter(b, "t").is_none(),
            "same /64 shares one allowance"
        );
        assert!(cap.try_enter(other, "t").is_some());
    }

    #[test]
    fn retry_policy_thresholds() {
        let p = RetryPolicy::from_env_value(None);
        assert_eq!(p, RetryPolicy::AboveFillPercent(10));
        assert!(!p.demands_retry(819, Some(8192)));
        assert!(p.demands_retry(820, Some(8192)));
        assert!(
            !p.demands_retry(5000, None),
            "no cap configured: nothing to protect, no round trip"
        );
        assert!(RetryPolicy::from_env_value(Some("0")).demands_retry(0, None));
        assert!(!RetryPolicy::from_env_value(Some("off")).demands_retry(8192, Some(8192)));
        assert_eq!(
            RetryPolicy::from_env_value(Some("lots")),
            RetryPolicy::AboveFillPercent(10)
        );
    }

    #[test]
    fn a_flood_of_fresh_sources_does_not_release_a_source_at_its_allowance() {
        // The table holds live connections only and never evicts one for a newcomer.
        let cap = SourceCap::new(1);
        let _held = cap.try_enter(v4(1), "t").unwrap();
        let mut slots = Vec::new();
        for n in 0..10_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + n));
            slots.push(cap.try_enter(ip, "t"));
        }
        assert!(cap.try_enter(v4(1), "t").is_none());
    }

    #[test]
    fn limit_env_follows_the_flood_limit_convention() {
        assert_eq!(
            resolve_per_source_limit(None),
            Some(DEFAULT_MAX_UNADMITTED_PER_SOURCE)
        );
        assert_eq!(resolve_per_source_limit(Some("40")), Some(40));
        assert_eq!(resolve_per_source_limit(Some("off")), None);
        assert_eq!(
            resolve_per_source_limit(Some("garbage")),
            Some(DEFAULT_MAX_UNADMITTED_PER_SOURCE)
        );
    }
}
