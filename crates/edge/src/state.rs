//! Edge routing state (M5.1b).
//!
//! Maps a Routing Token to the Agent tunnel handle that serves it, so the Edge
//! can route a resolved Client rendezvous to the right Agent connection. Generic
//! over the handle type (`quinn::Connection` in the daemon) to stay
//! unit-testable. `is_known` feeds [`Self::is_resolvable`], which gates the
//! rate limiter ahead of the inline PoW-gated `'C'` admission in `serve.rs`
//! (the original `resolve_rendezvous_gated` this fed had zero production
//! callers and was removed as dead code, #580).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use ct_common::metrics::Counter;
use ct_common::ratelimit::{KeyedRateLimiter, RateLimiter};
use ct_common::RoutingToken;
use ct_common::sync::{MutexExt, RwLockExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, Notify, OwnedSemaphorePermit, Semaphore};
use std::sync::Arc;
use std::time::Duration;

/// A concurrency cap for the edge accept loop (#86 SEC86b, ADR-0018's connection-
/// flood half): at most `max` connections are handled at once. [`try_admit`] hands
/// out an owned permit that the caller holds for the connection's lifetime; when the
/// cap is reached it returns `None` and the caller sheds the connection (quinn
/// `Incoming::ignore`), so a flood can't exhaust memory / file descriptors before the
/// PoW gate even runs. Load-shedding (not queueing) keeps a rejected connection cheap.
///
/// [`try_admit`]: ConnectionCap::try_admit
#[derive(Clone)]
pub struct ConnectionCap {
    sem: Arc<Semaphore>,
    shed: Arc<AtomicU64>,
    max: usize,
}

impl ConnectionCap {
    /// A cap admitting at most `max` concurrent connections.
    pub fn new(max: usize) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(max)),
            shed: Arc::new(AtomicU64::new(0)),
            max,
        }
    }

    /// The configured capacity this cap was built with (for metrics -- `available()`
    /// alone can't tell a caller how many of that budget are currently in use).
    pub fn max(&self) -> usize {
        self.max
    }

    /// Connections currently in use (`max` minus free slots).
    pub fn in_use(&self) -> usize {
        self.max.saturating_sub(self.available())
    }

    /// Total sheds recorded so far (read-only -- unlike [`Self::note_shed`], which
    /// also increments the counter).
    pub fn shed_total(&self) -> u64 {
        self.shed.load(Ordering::Relaxed)
    }

    /// Try to admit one connection: `Some(permit)` when below the cap (hold it for
    /// the connection's lifetime), `None` when full (shed the connection). Never
    /// blocks.
    pub fn try_admit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.sem).try_acquire_owned().ok()
    }

    /// Currently free slots (for tests / metrics).
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }

    /// Record one shed connection (the cap was full when a caller tried to admit)
    /// and return the running total. A cap-exhaustion shed previously left NO trace
    /// anywhere in the edge's own logs — from the caller's own TCP accept loop it's
    /// indistinguishable from any other closed socket, so an operator chasing a
    /// client-reported "TLS handshake EOF right after connect" symptom had no way to
    /// confirm or rule out "the cap is full" from the edge side at all. Callers log
    /// this occasionally (not every shed — that would defeat the whole point of
    /// shedding cheaply under a real flood); this just makes the running total
    /// available to do so.
    pub fn note_shed(&self) -> u64 {
        self.shed.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// A boxed bidirectional byte stream — the concrete handoff type for a
/// TCP-fallback agent rendezvous (issue #3 / P1.2c-3), where a single stream
/// cannot be cloned/multiplexed like a QUIC connection.
pub trait DuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}
/// #517 V1: WHICH relay plane a byte tally belongs to -- the per-plane split that
/// makes the traffic-offload work measurable (where do the central host's relayed
/// bytes actually come from?).
///
/// #534 made the partition rule explicit, because the two axes it mixes (plane
/// vs. transport) are what let the counters drift apart: **`TcpFallback` wins
/// whenever EITHER leg of the relay ran over the TLS-TCP fallback** -- the
/// agent leg (an agent whose UDP is blocked, parked via `park_tcp_agent` and
/// served by `serve_tcp_connection`'s 'A'/'K'/'B'/'L'/'F' arms) or the client
/// leg (a ct-client or a peer edge dialing the :4433 listener's 'C'/'M' roles).
/// `Browser` and `DataPlane` therefore describe QUIC-to-QUIC-or-:443 traffic
/// only. That is what makes the counter answer the operator's actual question
/// ("how much of my traffic is on the DPI/NAT fallback?") with a single label,
/// and it keeps the three kinds a genuine partition of `relay_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayKind {
    /// Browser-Plane: SNI passthrough / Gelb-terminated browser traffic to a
    /// QUIC-registered agent (a browser served by a PARKED fallback agent is
    /// `TcpFallback`, booked in the park arm that actually relays it -- #534).
    Browser,
    /// QUIC data plane: a ct-client relaying to an agent (route_and_relay / the 'C' arm),
    /// both legs QUIC.
    DataPlane,
    /// The TLS-TCP fallback (:4433, or the :443 front door's EdgeRelay dispatch):
    /// either the parked-agent hop or the fallback client/peer-edge hop. See the
    /// enum doc for the "either leg wins" rule.
    TcpFallback,
}

/// ct-agent#329: how one bounded TCP-fallback delivery wait ended -- the `outcome`
/// label of `ct_edge_tcp_fallback_deliver_waits_total`. A Client only waits when it
/// found the token's pool empty AND no working QUIC registration, so the three outcomes
/// partition exactly the Clients that waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpDeliverWaitOutcome {
    /// A parked registration turned up within the bound and took the Client.
    Delivered,
    /// The bound elapsed with nothing parked for the token; the Client gets an error.
    TimedOut,
    /// A registration turned up, but by the time this Client claimed it a concurrent
    /// Client had taken it or it was dead; the Client gets an error without using
    /// the rest of its bound. Kept apart from `TimedOut` on purpose: this one says the
    /// pool DID refill, just not for this Client.
    Raced,
}

impl TcpDeliverWaitOutcome {
    /// Every outcome, in render order. `/metrics` emits a row for each from the first
    /// scrape on, so "never happened" reads as 0 rather than as absent (#558).
    pub const ALL: [Self; 3] = [Self::Delivered, Self::TimedOut, Self::Raced];

    /// The stable `outcome` label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::TimedOut => "timed_out",
            Self::Raced => "raced",
        }
    }
}

/// ct-agent#329: how long one deliver-wait timeout log window lasts -- the same 10 min
/// as the #530/#533 throttles. ct-agent#329's agents ran into the bound every 30 s;
/// one full line per host per window plus a summary keeps that legible.
pub(crate) const TCP_DELIVER_TIMEOUT_LOG_WINDOW_SECS: u64 = 600;

/// ct-agent#329: hosts (or token prefixes) tracked per window. Every key is a
/// hostname that routed or a token that resolved, so the set is bounded by real
/// tunnels; the cap keeps the throttle's own memory bound true regardless.
const TCP_DELIVER_TIMEOUT_LOG_MAX_TRACKED: usize = 256;

/// ct-agent#329: how many of the busiest hosts a window summary names.
const TCP_DELIVER_TIMEOUT_LOG_TOP: usize = 5;

/// #502-follow (#513): WHY a hostname bind was refused. The 'H' arm's operator log
/// used to collapse "already bound to a different token" and "token revoked" into
/// one line, leaving exactly the revoke case -- the one an operator can act on
/// (re-provision the agent) -- indistinguishable from a takeover refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBindRefusal {
    /// Rejected by hostname normalization (#23 BP4b-d).
    MalformedHostname,
    /// The token is revoked (#411) -- re-provision the agent.
    Revoked,
    /// The hostname is bound to a DIFFERENT token (takeover refusal, #23 BP4a).
    BoundToDifferentToken,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> DuplexStream for T {}
pub type BoxedStream = Box<dyn DuplexStream>;

/// Budget of **definitive** channel-join refusals per source IP per window before new
/// join connections from that IP are shed pre-handshake (see `join_refusal_limiter`).
/// Calibration from the 2026-08-13 incident: the storm produced 1,500-2,500 definitive
/// refusals/min from one IP (trips this in ~1s of each window); a well-behaved client
/// with a genuinely dead grant retries with exponential backoff (ct-agent #231) and
/// produces single-digit refusals/min. The two are three orders of magnitude apart, so
/// 30 leaves enormous headroom for NAT-shared IPs with several legitimate clients.
const JOIN_REFUSALS_PER_MINUTE: u32 = 30;
/// Window length for [`JOIN_REFUSALS_PER_MINUTE`], in seconds. A penalty therefore
/// self-clears within at most one minute of the offender stopping -- deliberate: the
/// goal is absorbing storms cheaply, not durably banning an IP that other, innocent
/// tenants may share.
const JOIN_REFUSAL_WINDOW_SECS: u64 = 60;
/// Capacity bound on distinct IPs tracked at once (#414-style FIFO eviction). 4096 IPs
/// x ~24 bytes is trivially small, yet far above any plausible number of *distinct*
/// definitively-refused sources per minute.
const JOIN_REFUSAL_MAX_TRACKED_IPS: usize = 4096;

/// Upper bound on advertised direct endpoints (role `'D'`), and on one advertised
/// certificate (a self-signed Agent cert is well under 1 KiB). Worst case 32 MiB.
const DIRECT_ENDPOINTS_MAX: usize = 4096;
const DIRECT_CERT_MAX_LEN: usize = 8 * 1024;
const DIRECT_EVICTION_SAMPLE: usize = 64;

/// #497 slice 2: liveness heartbeat for a broker accept loop. The 2026-08-13 broker wedge
/// (accept loop dead inside a live, healthcheck-green process, 22 minutes of fleet-wide
/// channel outage) was invisible precisely because nothing observable distinguished "idle
/// broker" from "dead broker". Each loop iteration -- INCLUDING idle ticks, see
/// `run_channel_broker_loop`'s select! -- stores the current unix time here; `/metrics`
/// exposes it as `ct_edge_channel_broker_loop_last_seen_seconds{loop=...}`, so a scraper (or
/// a hardened container healthcheck) can alert on staleness: with the loop's own 10s idle
/// tick, anything older than ~30s means the loop is genuinely wedged, not idle.
pub struct BrokerHeartbeat {
    last_seen: std::sync::atomic::AtomicU64,
    /// #539: when the edge DECIDED to run this loop (unix seconds); 0 = it never intended to.
    /// Without this, `last_seen == 0` conflates two opposite situations -- a loop the edge
    /// deliberately does not run (the #103 address-collision guard) and a loop that was
    /// supposed to run and failed to come up (a bind error, which only reaches an `eprintln!`).
    /// Health cannot tell them apart from the beat alone, so the intent has to be recorded
    /// where it is known: at the spawn site.
    expected_since: std::sync::atomic::AtomicU64,
}

impl BrokerHeartbeat {
    pub fn new() -> Self {
        Self {
            last_seen: std::sync::atomic::AtomicU64::new(0),
            expected_since: std::sync::atomic::AtomicU64::new(0),
        }
    }
    /// Record one loop iteration at `now` (unix seconds).
    pub fn beat(&self, now: u64) {
        self.last_seen.store(now, std::sync::atomic::Ordering::Relaxed);
    }
    /// The last recorded iteration time (unix seconds); 0 = this loop never beat.
    pub fn last_seen(&self) -> u64 {
        self.last_seen.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// #539: declare that this loop is supposed to run, as of `now`. Call it immediately
    /// before spawning -- after any deliberate decision NOT to run the loop, and before the
    /// listener is bound, so that a failure to bind still counts as "expected but absent".
    /// First call wins: a re-declaration must not reset the clock a health check measures against.
    pub fn expect_start(&self, now: u64) {
        let _ = self.expected_since.compare_exchange(
            0,
            now,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    /// When this loop was declared expected (unix seconds); 0 = the edge never intended to run it.
    pub fn expected_since(&self) -> u64 {
        self.expected_since.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Default for BrokerHeartbeat {
    fn default() -> Self {
        Self::new()
    }
}

/// The penalty is kept per IPv4 address and per IPv6 `/64` (one customer's allocation
/// is at least that large and would otherwise rotate through it); an IPv4-mapped IPv6
/// address counts as the IPv4 address.
fn penalty_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V6(v6) => {
            let mut o = v6.octets();
            for b in &mut o[8..] {
                *b = 0;
            }
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(o))
        }
        v4 => v4,
    }
}

/// The per-source-IP definitive-refusal tracker behind [`EdgeState::join_penalized`] --
/// a standalone, `Arc`-shareable type (rather than a private `EdgeState` field only)
/// because TWO accept paths must consult the SAME budget: the `:443` front door's
/// `ChannelBroker` arm (which has `&EdgeState` in scope) and the QUIC channel broker's
/// accept loop (`run_channel_broker_loop`, a generic free function that deliberately
/// does not know about `EdgeState`). See the field doc on `EdgeState::join_refusal`
/// for the incident rationale.
pub struct JoinRefusalPenalty {
    limiter: Mutex<KeyedRateLimiter<std::net::IpAddr>>,
    /// Running total of connections shed by the penalty, mirroring
    /// [`ConnectionCap`]'s shed counter: callers log occasionally (powers of two),
    /// never per shed -- under a real storm, per-shed logging would reintroduce the
    /// very log flood the penalty exists to end.
    sheds: std::sync::atomic::AtomicU64,
}

impl JoinRefusalPenalty {
    pub fn new() -> Self {
        Self {
            limiter: Mutex::new(KeyedRateLimiter::with_max_tracked_keys_protecting_penalised(
                JOIN_REFUSALS_PER_MINUTE,
                JOIN_REFUSAL_MAX_TRACKED_IPS,
            )),
            sheds: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Record one **definitive** channel-join refusal (not-member / possession-proof
    /// failure) from `ip` at `now_secs` (Unix seconds). Returns `true` exactly when
    /// this refusal is the one that pushes the IP over its per-window budget -- so the
    /// caller logs the escalation once per (ip, window) instead of once per storm
    /// packet.
    ///
    /// Transient failures (timeouts, malformed frames, TLS errors, I/O drops) must NOT
    /// be recorded here: they can hit well-behaved clients on bad networks, and
    /// shedding on them would turn a flaky link into a lockout.
    pub fn note_definitive_refusal(&self, ip: std::net::IpAddr, now_secs: u64) -> bool {
        let ip = penalty_key(ip);
        let window = now_secs / JOIN_REFUSAL_WINDOW_SECS;
        let mut limiter = self.limiter.lock_safe();
        // The escalation is the over-limit TRANSITION (this refusal makes the count
        // reach the budget), detected as a before/after `over_limit` edge -- not
        // `!allow`, which first reports false one refusal LATER than `over_limit`
        // starts shedding ("strictly under" vs ">= budget"), so keying the log on it
        // would report the escalation a beat after enforcement already began.
        let was_over = limiter.over_limit(&ip, window);
        let _ = limiter.allow(&ip, window);
        limiter.over_limit(&ip, window) && !was_over
    }

    /// Whether new channel-join connections from `ip` should be shed *before* the
    /// TLS/QUIC handshake, because the IP exhausted its definitive-refusal budget in
    /// the current window. Read-only: checking never consumes budget, so the
    /// enforcement path can't penalize an IP by itself.
    pub fn penalized(&self, ip: std::net::IpAddr, now_secs: u64) -> bool {
        let ip = penalty_key(ip);
        let window = now_secs / JOIN_REFUSAL_WINDOW_SECS;
        self.limiter.lock_safe().over_limit(&ip, window)
    }

    /// Count one pre-handshake shed; returns the new running total. Callers log only
    /// when the total is a power of two (or a round thousand), same posture as
    /// [`ConnectionCap::note_shed`].
    pub fn note_shed(&self) -> u64 {
        self.sheds.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }

    /// #551: read the running shed total, the half of [`ConnectionCap`]'s pattern this
    /// type was missing. The counter above was incremented from the start but had no
    /// reader, so it could never reach `/metrics` -- the penalty absorbed storms with
    /// nothing to show for it, and "never fired" was indistinguishable from "not wired
    /// up". Occasional power-of-two log lines are not a substitute: they are lost to log
    /// rotation and cannot be graphed or alerted on.
    pub fn shed_total(&self) -> u64 {
        self.sheds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// #551: how many distinct source IPs are currently tracked, bounded by
    /// [`JOIN_REFUSAL_MAX_TRACKED_IPS`].
    ///
    /// This is the number that says how close the penalty runs to its bound. At the bound
    /// the table evicts the oldest entry that is NOT over its budget; an over-budget entry
    /// is never evicted for a fresh source. If every tracked entry is penalised, further
    /// sources are served but not counted until the window ends. A saturated table still
    /// means sources below the budget are forgotten oldest-first.
    pub fn tracked_ips(&self) -> usize {
        self.limiter.lock_safe().tracked_keys()
    }

    /// #551: the capacity the gauge above is read against. Exported rather than left as a
    /// private constant so a scraper can alert on the RATIO instead of a hard-coded 4096
    /// that silently becomes wrong if the bound is ever retuned.
    pub fn max_tracked_ips(&self) -> usize {
        JOIN_REFUSAL_MAX_TRACKED_IPS
    }
}

impl Default for JoinRefusalPenalty {
    fn default() -> Self {
        Self::new()
    }
}

/// Capacity bound on distinct JA4 fingerprint strings tracked by
/// [`Ja4Observations`] at once (FIFO eviction at the bound, same pattern
/// [`JoinRefusalPenalty`] uses via [`KeyedRateLimiter::with_max_tracked_keys`]).
/// An unauthenticated peer can present an arbitrary JA4 string simply by
/// varying its ClientHello's own cipher/extension offer, so this map -- purely
/// informational, no admission decision ever reads it -- still needs the same
/// "can't grow forever under attacker control" bound every other per-key table
/// in this file has. Kept deliberately smaller than
/// [`JOIN_REFUSAL_MAX_TRACKED_IPS`] (4096): that table backs a real security
/// control that needs headroom against a spread-out storm, while this one only
/// ever gets rendered wholesale into `/metrics` on every scrape -- the
/// "keine Folgekosten" (no follow-on cost) constraint this feature shipped
/// under argues for keeping that render small (256 rows is at most a few tens
/// of KB) rather than matching the security-table's budget just because the
/// eviction mechanism is the same.
const JA4_MAX_TRACKED_FINGERPRINTS: usize = 256;

/// Passive JA4 TLS-ClientHello fingerprint counter (`crate::ja4::compute_ja4`),
/// Prometheus-exposed by `observe.rs`. Bounded per
/// [`JA4_MAX_TRACKED_FINGERPRINTS`]'s doc: `counts` holds at most that many
/// distinct fingerprint strings, `order` is the FIFO eviction queue for the
/// oldest one once the bound is hit -- structurally the same two-piece shape
/// [`JoinRefusalPenalty`] uses (a bounded map plus its own eviction order),
/// specialized here to a plain cumulative counter instead of a rate-limited
/// window, since this is a counter, not a rate limiter: nothing is ever denied
/// on account of a JA4 value.
struct Ja4Table {
    counts: HashMap<String, u64>,
    order: std::collections::VecDeque<String>,
}

pub struct Ja4Observations {
    table: Mutex<Ja4Table>,
    /// Total ClientHellos observed since start, INCLUDING ones whose
    /// fingerprint didn't get a tracked slot (evicted or never inserted) --
    /// the denominator that makes `tracked_fingerprints`'s bound legible: if
    /// this keeps climbing while `tracked_fingerprints` sits at the cap, the
    /// per-fingerprint breakdown below is churning, not complete.
    total: Counter,
    /// Distinct fingerprints evicted to make room for a new one since start.
    /// Zero for the whole life of a quiet edge; a rising rate is the signal
    /// that real distinct-fingerprint traffic exceeds
    /// [`JA4_MAX_TRACKED_FINGERPRINTS`] and the per-fingerprint counts below
    /// are no longer a complete picture (mirrors
    /// [`JoinRefusalPenalty::tracked_ips`]'s own "the table can still fail"
    /// reasoning).
    evictions: Counter,
}

impl Ja4Table {
    fn new() -> Self {
        Self { counts: HashMap::new(), order: std::collections::VecDeque::new() }
    }
}

impl Ja4Observations {
    pub fn new() -> Self {
        Self { table: Mutex::new(Ja4Table::new()), total: Counter::default(), evictions: Counter::default() }
    }

    /// Record one observed ClientHello's fingerprint. Purely additive
    /// bookkeeping -- never returns anything a caller could branch admission
    /// on, by construction (there is nothing to return).
    pub fn note(&self, fingerprint: &str) {
        self.total.inc();
        let mut t = self.table.lock_safe();
        if let Some(c) = t.counts.get_mut(fingerprint) {
            *c += 1;
            return;
        }
        if t.counts.len() >= JA4_MAX_TRACKED_FINGERPRINTS {
            while let Some(oldest) = t.order.pop_front() {
                if t.counts.remove(&oldest).is_some() {
                    self.evictions.inc();
                    break;
                }
                // Already gone -- keep popping (mirrors JoinRefusalPenalty's
                // own eviction loop, `state.rs`'s `JoinRefusalPenalty` note).
            }
        }
        t.order.push_back(fingerprint.to_string());
        t.counts.insert(fingerprint.to_string(), 1);
    }

    /// A snapshot of every currently-tracked `(fingerprint, count)` pair, for
    /// `/metrics` rendering. Allocates (a `Vec` copy of the live table) --
    /// acceptable at a `/metrics`-scrape cadence and a `JA4_MAX_TRACKED_
    /// FINGERPRINTS`-bounded size, unlike the per-connection hot path this
    /// counter is fed from.
    pub fn snapshot(&self) -> Vec<(String, u64)> {
        self.table.lock_safe().counts.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// Total ClientHellos observed since start (see the field doc).
    pub fn total(&self) -> u64 {
        self.total.get()
    }

    /// Distinct fingerprints currently tracked, bounded by
    /// [`Self::max_tracked_fingerprints`].
    pub fn tracked_fingerprints(&self) -> usize {
        self.table.lock_safe().counts.len()
    }

    /// The capacity [`Self::tracked_fingerprints`] is bounded by.
    pub fn max_tracked_fingerprints(&self) -> usize {
        JA4_MAX_TRACKED_FINGERPRINTS
    }

    /// Distinct fingerprints evicted since start (see the field doc).
    pub fn evictions(&self) -> u64 {
        self.evictions.get()
    }
}

impl Default for Ja4Observations {
    fn default() -> Self {
        Self::new()
    }
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// AUF-20261011-049 / INC-20261011-305 (B3): how strictly the Edge treats an
/// Agent registration whose key binding is not proven. Every later slice takes
/// this mode as a parameter, so the decision stays with the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AgentKeyMode {
    /// Observe and count only -- never refuse, never evict. The default for
    /// every tunnel, and deliberately neutral: in `Log` a proven registration
    /// does not outrank an unproven one.
    Log,
    /// May refuse or evict an unproven registration. Only ever reached by a
    /// tunnel that has shown a proof over TCP, see
    /// [`EdgeState::agent_key_ready_for_enforce`].
    Enforce,
}

impl AgentKeyMode {
    /// Stable snake_case wire name for the log line and the snapshot.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Enforce => "enforce",
        }
    }
}

/// AUF-20261011-049 (N8): why an Agent registration counted as an agent-key
/// observation. Complete here so every later slice names its case from this
/// one list instead of inventing a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AgentKeyReason {
    /// Unproven, and no live registration on this tunnel.
    Unproven,
    /// Unproven, next to a live *proven* registration (B2) -- the shape an
    /// intercepted Routing Token takes when the rightful Agent is still up.
    UnprovenBesideProven,
    /// Unproven, next to only unproven registrations: the tolerated overlap of
    /// a reconnecting Agent with its own predecessor (#8, state.rs:1598-1602).
    SecondUnproven,
    /// Unproven on the TCP fallback path.
    UnprovenTcp,
    /// The presented key is not the key this tunnel is bound to.
    ForeignKey,
    /// The binding is older than the tunnel's current pin.
    StaleBinding,
    /// The binding names a different Routing Token than the one presented.
    BindingToken,
    /// The binding did not parse or its signature did not verify.
    BadBinding,
    /// The proof-of-possession did not verify.
    BadProof,
    /// The binding or its proof was past its validity.
    Expired,
    /// The peer did not send its binding/proof in time.
    Timeout,
    /// The binding or proof exceeded the accepted size.
    Oversize,
    /// An unproven registration was evicted because the tunnel was on
    /// `Enforce`.
    EvictedOnEnforce,
    /// The Routing Token is revoked -- refused before the key is even looked
    /// at, so [`EdgeState::register_with_candidate_checked`] keeps a single
    /// `Result` return instead of a second error type.
    Revoked,
    /// CADS-Tunnel#1187 (1): a registration arrived while the tunnel was
    /// already held by a live registration from a DIFFERENT source address --
    /// two hosts hold the same Routing Token. Informational like
    /// `second_unproven` (redundant Agents on two hosts are allowed, #8), but
    /// the edge routes to the newest registration, so a stale host that
    /// reconnects last silently takes the hostname over. Counted next to the
    /// registration's own reason; alert on it.
    DuplicateHolder,
}

impl AgentKeyReason {
    /// Every reason, in render order. A reason added here can no longer be
    /// silently missing from `/metrics` (same pattern as
    /// [`TcpDeliverWaitOutcome::ALL`]).
    pub const ALL: [Self; 15] = [
        Self::Unproven,
        Self::UnprovenBesideProven,
        Self::SecondUnproven,
        Self::UnprovenTcp,
        Self::ForeignKey,
        Self::StaleBinding,
        Self::BindingToken,
        Self::BadBinding,
        Self::BadProof,
        Self::Expired,
        Self::Timeout,
        Self::Oversize,
        Self::EvictedOnEnforce,
        Self::Revoked,
        Self::DuplicateHolder,
    ];

    /// Stable snake_case wire name for the log line and the snapshot.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unproven => "unproven",
            Self::UnprovenBesideProven => "unproven_beside_proven",
            Self::SecondUnproven => "second_unproven",
            Self::UnprovenTcp => "unproven_tcp",
            Self::ForeignKey => "foreign_key",
            Self::StaleBinding => "stale_binding",
            Self::BindingToken => "binding_token",
            Self::BadBinding => "bad_binding",
            Self::BadProof => "bad_proof",
            Self::Expired => "expired",
            Self::Timeout => "timeout",
            Self::Oversize => "oversize",
            Self::EvictedOnEnforce => "evicted_on_enforce",
            Self::Revoked => "revoked",
            Self::DuplicateHolder => "duplicate_holder",
        }
    }
}

/// AUF-20261011-049: what the Edge did about the observation above. This slice
/// only ever reports `Admitted` -- nothing refuses or evicts yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AgentKeyAction {
    /// The registration was let in (always the case in `Log`).
    Admitted,
    /// The registration was refused.
    Refused,
    /// A live registration was torn down.
    Evicted,
    /// The tunnel's key pin was moved to the presented key.
    Repinned,
}

impl AgentKeyAction {
    /// Stable snake_case wire name for the log line and the snapshot.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Refused => "refused",
            Self::Evicted => "evicted",
            Self::Repinned => "repinned",
        }
    }
}

/// A floor as the control plane signed it (`ct_common::agent_binding::floor_note_bytes`): the
/// edge enforces `floor`, keeps the note as given and reports it back unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorNote {
    pub floor: u64,
    pub seq: u64,
    /// The id of the change of the tunnel's key state this note is of.
    pub change: [u8; 16],
    pub sig: [u8; 64],
}

/// "This control-plane database had issued `counter` changes" as it signed it
/// (`ct_common::agent_binding::db_note_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbNote {
    pub id: [u8; 16],
    pub counter: u64,
    pub sig: [u8; 64],
}

/// Which control-plane database, and which note key, this Edge accepts notes from. Taken from the
/// first answer of a control plane it reached (or an operator's decision later), kept in a file of
/// its own: the notes in the state file are checked against THIS, never against a key that came
/// in the same file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityPin {
    pub db: [u8; 16],
    pub key: [u8; 32],
}

/// Hash of a Routing Token: the key every agent-key counter is kept under, so
/// the token itself never enters a counter map, a snapshot or a log line.
pub fn agent_key_token_hash(token: &RoutingToken) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(token.0).into()
}

/// First 8 hex characters of a token hash -- the only tunnel identifier that
/// may appear in a log line or a snapshot (N6).
fn agent_key_hash_prefix(token_hash: &[u8; 32]) -> String {
    token_hash[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The one agent-key log line (N6/N18). A free function so a test can assert
/// its exact shape -- and that it carries only the first 8 hex of the token
/// *hash*, never the Routing Token.
fn agent_key_violation_line(
    token_hash: &[u8; 32],
    reason: AgentKeyReason,
    action: AgentKeyAction,
    mode: AgentKeyMode,
    remote: Option<std::net::IpAddr>,
) -> String {
    let remote = remote.map_or_else(|| "-".to_string(), |ip| ip.to_string());
    format!(
        "ct-edge: agent_key_violation mode={} action={} reason={} tunnel={} remote={}",
        mode.as_str(),
        action.as_str(),
        reason.as_str(),
        agent_key_hash_prefix(token_hash),
        remote,
    )
}

/// B2: every reason but `second_unproven` is at zero on this tunnel.
/// `duplicate_holder` (#1187) is an alert signal, not a key observation: it is
/// always counted next to the registration's own reason, which decides.
fn agent_key_only_tolerated(entry: &AgentKeyTunnelCounts) -> bool {
    entry.reasons.iter().all(|(reason, count)| {
        *count == 0
            || matches!(
                reason,
                AgentKeyReason::SecondUnproven | AgentKeyReason::DuplicateHolder
            )
    })
}

/// Upper bound on tracked tunnels, mirroring `WindowLogThrottle`'s
/// `max_tracked`: a token flood must not grow the counter map without end.
const AGENT_KEY_MAX_TRACKED: usize = 1024;

/// How long one `agent_key_violation` line speaks for a (tunnel, reason).
const AGENT_KEY_LOG_WINDOW_SECS: u64 = 300;

/// Loudest keys a window summary would name.
const AGENT_KEY_LOG_TOP_N: usize = 5;

/// Throttle keyed by (token hash, reason) -- aliased so the field below stays
/// one readable line.
type AgentKeyThrottle = crate::log_throttle::WindowLogThrottle<([u8; 32], AgentKeyReason)>;

/// One row of [`EdgeState::agent_key_snapshot`]: tunnel hash prefix (8 hex),
/// mode, counts per reason, proven admissions, enforce readiness.
pub type AgentKeySnapshotRow = (
    String,
    AgentKeyMode,
    HashMap<AgentKeyReason, u64>,
    u64,
    bool,
);

/// One tunnel's agent-key tally (B2).
#[derive(Debug, Default)]
struct AgentKeyTunnelCounts {
    /// Violations per reason; a reason absent from the map stands for 0.
    reasons: HashMap<AgentKeyReason, u64>,
    /// Admitted registrations on this tunnel whose key binding was proven.
    proofs_admitted: u64,
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// AUF-20261011-049 / INC-20261011-305 (B1): the public key a tunnel is bound
/// to, together with the `issued_at` of the binding that pinned it. The Edge
/// keeps this in its own map NEXT TO `agents`, so `agents`'s type is unchanged.
/// `agent_key.rs` imports this type in a later slice;
/// `ct_common::agent_binding::AgentBinding` supplies both values
/// (`agent_pubkey`, `issued_at`) once the wire path carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenKey {
    /// The Agent's public key as proven over this connection.
    pub key: [u8; 32],
    /// `UnixSeconds` (`ct_common::credential`) of the binding that proved it.
    pub issued_at: u64,
}

/// One parked TCP-fallback slot: the way to hand it a Client, and the key it proved when it
/// parked (`None`: parked without a proof -- an agent that has none, or a proof that failed in
/// log mode). What lets a replaced or reset key take only ITS parks with it.
struct TcpPark {
    tx: oneshot::Sender<BoxedStream>,
    proof: Option<ProvenKey>,
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// One tunnel's key pin plus the registration ids admitted WITH a proof for
/// that pin. The proven ids are what tells an unproven registration apart from
/// one that merely sits next to a proven Agent (`unproven_beside_proven`, B2);
/// [`EdgeState::remove_registration`] keeps the set in lockstep with `agents`.
#[derive(Debug, Default)]
struct AgentKeyPin {
    pin: Option<ProvenKey>,
    proven_ids: HashSet<u64>,
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// What the pin map decided about a proven binding (N10).
enum PinOutcome {
    /// The pin was created, left as it was, or moved forward for the same key.
    Accepted,
    /// A strictly newer binding for a DIFFERENT key took the pin over, so
    /// every registration admitted under the old pin has to go.
    Repinned,
    /// The binding does not match the pin: `foreign_key` (not newer) or
    /// `stale_binding` (older than the pin). The pin stays as it is.
    Rejected(AgentKeyReason),
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// AUF-20261011-049 (H4): why a reload of the enforce list did not happen.
/// `Invalid` names the 1-based line that did not parse, so an operator sees
/// which line to fix; on either error the policy in force stays exactly as it
/// was and nothing is evicted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadError {
    /// The file could not be read (missing, no permission, no path stored).
    Unreadable(String),
    /// This 1-based line is not 64 hex digits.
    Invalid(usize),
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// Parse an enforce list (H4/N15): one `sha256(RoutingToken)` as 64 hex digits
/// per line, blank lines skipped, every other line an error. The hash -- never
/// the Routing Token itself -- is what the file carries, so the list is not a
/// credential store.
pub fn parse_enforce_list(text: &str) -> Result<HashSet<[u8; 32]>, ReloadError> {
    let mut out = HashSet::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(hash) = ct_common::hex::decode_32(trimmed) else {
            return Err(ReloadError::Invalid(idx + 1));
        };
        out.insert(hash);
    }
    Ok(out)
}

// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
/// AUF-20261011-049 (N15): the agent-key policy in force. A default mode for
/// every tunnel plus the set of `sha256(RoutingToken)` that are on `Enforce`,
/// the file that set is reloaded from (H4) and the binding issuers the Edge
/// accepts. The conservative default is `Log` for all tunnels: without a
/// setter nothing is ever refused or evicted.
#[derive(Debug)]
struct AgentKeyPolicy {
    default: AgentKeyMode,
    enforce_set: HashSet<[u8; 32]>,
    enforce_file: Option<std::path::PathBuf>,
    issuers: Vec<[u8; 32]>,
}

impl Default for AgentKeyPolicy {
    fn default() -> Self {
        Self {
            default: AgentKeyMode::Log,
            enforce_set: HashSet::new(),
            enforce_file: None,
            issuers: Vec::new(),
        }
    }
}

impl AgentKeyPolicy {
    /// The mode one tunnel runs in: its own entry wins, otherwise the default.
    fn mode_for(&self, token_hash: &[u8; 32]) -> AgentKeyMode {
        if self.default == AgentKeyMode::Enforce || self.enforce_set.contains(token_hash) {
            AgentKeyMode::Enforce
        } else {
            AgentKeyMode::Log
        }
    }
}

/// Thread-safe registry of live Agent tunnels keyed by Routing Token, plus each
/// Agent's Edge-observed peer candidate (its reflexive address) for P2P
/// rendezvous (M11.1).
pub struct EdgeState<H> {
    /// Live Agent tunnels per token. **Multiple** Agents may register the same
    /// token for redundancy/failover (#8); each is tagged with a monotonic
    /// registration id so exactly one can be evicted when its connection drops.
    /// #362: `RwLock`, not `Mutex` -- read far more often (every `route`/
    /// `routes`/`is_known`/`registration_count` call, the rendezvous hot
    /// path) than written (only `register_locked`/`remove_registration`/
    /// `remove`, connection-setup-time operations, not per-relay-byte).
    agents: RwLock<HashMap<RoutingToken, Vec<(u64, H)>>>,
    /// Source of monotonic registration ids.
    next_reg: AtomicU64,
    /// #362: `RwLock` -- read on every `candidate()` lookup (P2P rendezvous),
    /// written only at register/teardown.
    candidates: RwLock<HashMap<RoutingToken, SocketAddr>>,
    /// Agent-advertised direct-path listener: (address, cert DER) a Client can
    /// connect to directly, bypassing the Edge relay (M11.4b).
    /// #362: `RwLock` -- read on every `direct_endpoint()` lookup, written
    /// only at advertise/teardown.
    direct: RwLock<HashMap<RoutingToken, (SocketAddr, Vec<u8>)>>,
    /// Where the next bounded eviction sample of `direct` starts (see `advertise_direct`).
    direct_eviction_cursor: AtomicU64,
    /// Parked TCP-fallback agents (issue #3 / P1.2c-3, pooled since #229): a
    /// `token` maps to a FIFO queue of senders, one per concurrently-parked
    /// registration -- the Agent-side pool (`run_agent_tcp_fallback`) holds
    /// several of these open at once so more than one simultaneous Client can
    /// be served (a real browser page load opens several parallel
    /// connections per origin; a single parked slot could only ever satisfy
    /// one, dropping every other simultaneous request). Each entry is still
    /// single-use (one Client per registration) -- `deliver_to_tcp_agent`
    /// pops the oldest.
    tcp_agents: Mutex<HashMap<RoutingToken, std::collections::VecDeque<TcpPark>>>,
    /// Woken every time [`park_tcp_agent`](Self::park_tcp_agent) adds a fresh
    /// registration, for any token. Lets [`wait_for_tcp_agent`](Self::wait_for_tcp_agent)
    /// block briefly instead of polling when a Client arrives between two of the
    /// Agent-side pool's registration cycles (#229 follow-up: a real browser's
    /// burst of parallel connections can momentarily exceed the pool size even
    /// though a slot frees up milliseconds later).
    tcp_agent_parked: Notify,
    /// Browser Plane (#23): public hostname -> routing token, so an SNI-routed
    /// TLS connection can be mapped to a tunnel without the Client protocol.
    /// Hostnames are stored lowercased. The payload stays blind (TLS ciphertext
    /// is passed through); only the SNI hostname is visible to the Edge.
    /// #362: `RwLock` -- read on every `route_host()` SNI lookup (the
    /// rendezvous hot path), written only at bind/teardown.
    hosts: RwLock<HashMap<String, RoutingToken>>,
    /// #360: reverse index of [`hosts`](Self::hosts) -- routing token ->
    /// every hostname currently bound to it. Kept in lockstep at `hosts`'s
    /// own two real mutation sites, [`register_host`](Self::register_host)
    /// (insert) and [`clear_hosts_for`](Self::clear_hosts_for) (bulk
    /// removal) -- confirmed via a full `grep` these are the only two.
    /// `clear_hosts_for` used to `retain()`-scan the *entire* `hosts` map on
    /// every last-agent teardown to find the handful belonging to one token;
    /// this turns that into an O(hosts for this token) removal instead of
    /// O(all hosts on the Edge).
    hosts_by_token: Mutex<HashMap<RoutingToken, HashSet<String>>>,
    /// Revoked routing tokens (#27 RB3): a token here is torn down and refuses
    /// re-registration, so a customer's "revoke" actually stops the tunnel even
    /// though the agent keeps reconnecting.
    ///
    /// #280: this set has no eviction, and deliberately so. A `RoutingToken` is
    /// an opaque 32 bytes with no embedded expiry (`ct_common::RoutingToken`) --
    /// the CP hands out a token once and it's expected to keep working until the
    /// customer explicitly revokes it, so nothing else independently invalidates
    /// a revoked token. A TTL or size-capped eviction here would therefore be a
    /// **security regression**, not just a robustness trade-off: aging out a
    /// revocation record would let that same token become valid again on a
    /// later reconnect attempt, silently undoing the customer's revoke. Growth
    /// is bounded only by process lifetime (one 32-byte entry per ever-revoked
    /// token).
    ///
    /// A restart IS a full reclamation of this set -- and since #327 that is
    /// safe, because the set is re-seeded at boot: `POST /admin/revoke/:token`
    /// (`admin.rs`) is the one-time push at the moment of revocation, and
    /// `serve::run_edge` replays the control plane's durable record of every
    /// currently-revoked token (`edge_mesh_client::fetch_revoked_tokens` against
    /// the CP's `/internal/revoked-tokens`, fed into
    /// [`seed_revoked_tokens`](Self::seed_revoked_tokens)) BEFORE any public
    /// listener opens (#503 made that replay awaited inline, closing the boot
    /// window in which an already-revoked, still-reconnecting Agent could
    /// re-register). So a restarted Edge starts with the CP's revoked set, not
    /// an empty one. (An earlier version of this comment predated #327 and
    /// claimed no such boot-time seed existed.)
    /// #362: `RwLock` -- read on every `is_revoked()` check (the rendezvous
    /// hot path), written only at revoke/boot-seed time.
    revoked: RwLock<HashSet<RoutingToken>>,
    /// Shared admin secret authenticating the control plane's `'R'` revoke op
    /// (#27 RB3). `None` = revocation disabled (no `CT_EDGE_ADMIN_TOKEN`).
    admin_token: Mutex<Option<[u8; 32]>>,
    /// #862: the previous admin token during a rotation -- accepted for verification only
    /// ([`Self::admin_revoke_ok`]), never sent. `None` outside a rotation window.
    admin_token_previous: Mutex<Option<[u8; 32]>>,
    /// #603: durable connection-source audit log. `None` = disabled (no
    /// `CT_EDGE_AUDIT_LOG_PATH`), the default until step 6 wires the compose/env
    /// plumbing -- see `audit_log.rs`'s module doc for scope/rationale.
    audit_log: Mutex<Option<std::sync::Arc<crate::audit_log::SqliteAuditLog>>>,
    /// The client's source address toward the control plane's front-door upstreams
    /// (`CT_EDGE_CLIENT_ADDR_TO_CP`, off by default). Set once at start; empty means the edge
    /// connects to every upstream exactly as before.
    client_addr_emit: std::sync::OnceLock<std::sync::Arc<crate::client_addr::ClientAddrEmit>>,
    /// Hostnames that answer to named source networks only (`CT_EDGE_HOST_SOURCE_ALLOW`). Set
    /// once at start; empty means no hostname is restricted.
    source_allow: std::sync::OnceLock<crate::source_allow::SourceAllow>,
    /// Hostname-ownership authorization (#23 BP4b). `None` = not required (legacy
    /// binds allowed, subject to BP4a takeover-safety). `Some(map)` = required:
    /// a hostname may only be bound by the token the control plane authorized for
    /// it — so an anonymous `'H'` bind on a public `:443` can't claim a name.
    /// #362: `RwLock` -- read on every `host_bind_allowed()` check (the
    /// rendezvous hot path) and `dump_host_auth()`, written only when the
    /// control plane pushes an authorization change.
    host_auth: RwLock<Option<HashMap<String, RoutingToken>>>,
    /// Rot/Gelb/Grün certificate tier (#233): hostnames currently in the
    /// **Gelb** tier — live via the shared front-door wildcard certificate,
    /// not yet on their own agent-held one. Absence here (the default for
    /// every hostname on a fresh boot) means ordinary SNI-passthrough
    /// (`serve_sni_passthrough`), exactly today's behavior — a host only
    /// ever gets TLS-terminated at the edge with the wildcard cert when the
    /// control plane has explicitly pushed it here via
    /// `POST /admin/authorize-host/:token/:host?channel_tier=gelb`.
    /// #362: `RwLock` -- read on every `is_gelb()` check (the TLS-terminate
    /// decision on the connection-accept hot path), written only when the
    /// control plane pushes a tier change.
    gelb_hosts: RwLock<HashSet<String>>,
    /// #779: access window per routing token -- the policy the control plane pushed
    /// (`POST /internal/tunnel/access-policy`, admin listener) or the boot-time
    /// rehydration replayed (`edge_mesh_client::rehydrate`). Consulted at both `:443`
    /// front-door lookups (`serve_sni_passthrough` / `serve_gelb_terminated`) and
    /// evaluated LOCALLY against the wall clock -- no per-request control-plane call.
    /// A token with no entry is unrestricted, exactly today's behavior. Cleared on
    /// revoke together with the token's host authorizations.
    /// `RwLock`: read on every front-door connection, written only on a policy push.
    access_policies: RwLock<HashMap<RoutingToken, ct_common::access_window::AccessPolicy>>,
    /// #779: `ct_edge_access_window_refused_total` -- front-door connections refused
    /// because the hostname's tunnel was outside its access window.
    access_window_refused: Counter,
    /// Per-token fixed-window rendezvous rate limit (#86, ADR-0018). `None` = off
    /// (no cap). `Some(limiter)` caps how many rendezvous a single routing token may
    /// drive per window — the second half of the layered rendezvous-flood defense
    /// (PoW raises per-attempt cost; this caps per-token volume even for a solver).
    rendezvous_limiter: Mutex<Option<RateLimiter>>,
    /// Per-source-IP counter of **definitive** channel-join refusals (not-member /
    /// possession-proof failures) -- the offenses a client can never turn into a success
    /// by retrying, only an operator can. Live incident, 2026-08-13 (#494): one stale
    /// client behind a NAT retried two dead channels at 25-75ms cadence for ~10 hours
    /// (~1,500-2,500 refusals/min). The edge itself absorbed it (2.5% CPU, zero sheds),
    /// but ~29 TLS/QUIC handshakes per second on the shared front door degraded
    /// connection ESTABLISHMENT for every other tenant of this IP -- measured externally
    /// as time-clustered setup failures, and every co-hosted service healed within two
    /// minutes of the storm's source going away.
    ///
    /// Keyed by IP, counting refusals in fixed 60s windows via the same bounded
    /// [`KeyedRateLimiter`] the rendezvous limit uses. Once an IP exceeds the per-window
    /// budget, new CHANNEL-JOIN connections from it are shed before the TLS/QUIC
    /// handshake for the remainder of the window -- cheap for the edge, invisible to
    /// every other protocol (tunnels, web, ws) from the same possibly-NAT-shared IP,
    /// and self-clearing on the next window. A well-behaved client with a genuinely
    /// refused grant retries with exponential backoff (ct-agent's #231 fix, a handful
    /// per minute at worst) and never comes near the budget.
    ///
    /// `Arc`-shared (see [`JoinRefusalPenalty`]) because the QUIC broker loop enforces
    /// the SAME budget without holding an `EdgeState`.
    join_refusal: std::sync::Arc<JoinRefusalPenalty>,
    /// JA4 TLS-ClientHello fingerprint counter (see [`Ja4Observations`]) --
    /// `Arc`-shared for the same reason `join_refusal` is, even though today only
    /// `serve_front_door` (which already holds an `&EdgeState`) feeds it.
    ja4: std::sync::Arc<Ja4Observations>,
    /// #497 slice 2: liveness heartbeats for the two QUIC broker accept loops (relay,
    /// rendezvous) -- `Arc`-shared into the loops the same way `join_refusal` is, read by
    /// `/metrics`. See [`BrokerHeartbeat`].
    relay_broker_heartbeat: std::sync::Arc<BrokerHeartbeat>,
    rendezvous_broker_heartbeat: std::sync::Arc<BrokerHeartbeat>,
    /// #553: liveness for the TCP accept loops (`transport::serve_listener`). The two
    /// heartbeats above cover the QUIC channel brokers only, so a dead `:443` accept task
    /// left `/healthz` answering 200 with every public hostname dark -- the #497 outage
    /// class on the listener with the widest blast radius. Keyed by the loop's own label
    /// so `/healthz` can name which one is gone.
    listener_heartbeats: RwLock<HashMap<&'static str, std::sync::Arc<BrokerHeartbeat>>>,
    /// Listeners that are watched but must NOT decide `/healthz`.
    ///
    /// Registering a listener used to mean two things at once: it becomes visible in
    /// `/metrics`, and its death turns `/healthz` into a 503 — which restarts the container.
    /// For a loop that carries the data plane that is right. For the `:80` redirect it is
    /// not: losing it costs a convenience redirect, and tearing down every live tunnel to
    /// recover it does far more damage than the fault (#553 argued exactly this).
    ///
    /// With only those two settings available, #553 had to pick "invisible", and the
    /// consequence was the failure mode this whole family of checks exists against: a dead
    /// `:80` listener and a healthy one produce the same output — nothing. This set is the
    /// missing third setting: watched, reported, never fatal.
    advisory_listeners: RwLock<std::collections::HashSet<&'static str>>,
    /// #554: bumped by [`Self::revoke_token`] to wake live relays.
    ///
    /// Deliberately ONE global counter rather than a per-token registry of cancel handles.
    /// A woken relay re-checks `is_revoked` for its own token, so the wake-up carries no
    /// identity and needs no bookkeeping that could leak an entry per token ever revoked.
    /// It is also race-free in the direction that matters: `watch` retains its latest
    /// value, so a relay that subscribes *after* a revocation still sees a changed value
    /// and re-checks — and the pre-relay `is_revoked` check covers the rest.
    revocation_tick: tokio::sync::watch::Sender<u64>,
    /// Cumulative data-plane counters for observability (#10 O2).
    registrations: Counter,
    relays: Counter,
    relay_bytes: Counter,
    failovers: Counter,
    /// TLS-TCP **fallback** observability. The counters above only ever see the
    /// QUIC path: `register_locked` increments `registrations`/the gauges below,
    /// but [`park_tcp_agent`](Self::park_tcp_agent) writes to a completely
    /// separate `tcp_agents` map and historically touched no metric at all. An
    /// Agent reachable only over `:4433` — the normal case when a network blocks
    /// the QUIC ports — was therefore **invisible in every single edge metric**:
    /// `active_tunnels`, `active_agents` and `registrations_total` all stayed
    /// flat no matter how often it connected, reconnected, or served traffic.
    ///
    /// That cost real debugging time in a live incident (2026-08-13,
    /// sort.bunsenbrenner.org): flat counters were read as "the agent never even
    /// tries to connect" while the agent was in fact reconnecting continuously
    /// over the fallback (~737 cycles in 17.5h, measured agent-side) and serving
    /// a fraction of requests. Two independent observers reached opposite,
    /// equally-wrong conclusions from the same metrics.
    ///
    /// `tcp_parks` counts every park (each is one reconnect/pool slot, so its
    /// rate IS the churn rate); `tcp_deliveries` counts slots actually consumed
    /// by a Client; `tcp_parked_gauge` is how many are waiting right now.
    tcp_parks: Counter,
    tcp_deliveries: Counter,
    /// #522: TCP-fallback parks reaped as dead by the periodic sweep since start.
    /// Its RATE is the orphan rate -- a spike means agents are abandoning parks
    /// (crash loop, respawn storm) faster than usual; a return to a high sustained
    /// rate after the #522 fix is the regression signal to watch on `/metrics`.
    tcp_reaped: Counter,
    tcp_parked_gauge: AtomicU64,
    /// ct-agent#329: Clients that waited up to `CT_EDGE_TCP_FALLBACK_DELIVER_WAIT_MS`
    /// for a parked registration, one count and one summed wait (milliseconds) per
    /// [`TcpDeliverWaitOutcome`], indexed by `outcome as usize`.
    /// `tcp_deliveries` counts a Client that waited exactly like one that did not, and
    /// nothing counted one that gave up -- so an agent whose pool stopped refilling for
    /// seconds at a time (its QUIC reprobe ran inline in the pool loop) left no trace
    /// in the edge's metrics, and finding it took parallel curl runs against the hostnames.
    tcp_deliver_waits: [Counter; TcpDeliverWaitOutcome::ALL.len()],
    tcp_deliver_wait_millis: [Counter; TcpDeliverWaitOutcome::ALL.len()],
    /// ct-agent#329: throttles the timed-out wait's log line per host (or token prefix,
    /// for a Client that named no host); the counters above are the complete record.
    tcp_deliver_timeout_log: Mutex<crate::log_throttle::WindowLogThrottle<String>>,
    /// #775: wall-clock (Unix seconds) of the most recent #522 reaper tick --
    /// updated unconditionally at the START of every tick, whether or not it found
    /// anything to reap. A silent gap here (found live 2026-09-08: gauge=94, reaped
    /// counter flat for 20+ minutes) is the ONLY way to tell "the reaper is alive and
    /// there's simply nothing dead to reap right now" apart from "the reaper task
    /// panicked and its detached tokio::spawn loop silently died" -- the reap counter
    /// alone cannot distinguish these, since it only ever increments on a nonzero
    /// reap. Zero until the first tick (a few seconds after boot).
    last_reap_tick: AtomicU64,
    /// #517 V1: per-plane relay byte tallies (browser / QUIC data plane / TCP
    /// fallback) -- their sum equals `relay_bytes`, keeping the historical total
    /// untouched while making the offload split visible. The sum invariant holds
    /// by construction: `note_relay` is the ONLY writer of both, and it always
    /// writes exactly one kind. #534: it is also the only writer, full stop --
    /// a relay that forgets to call it is missing from the total AND from every
    /// kind, which is how the fallback's bytes went unreported for so long.
    relay_bytes_browser: AtomicU64,
    relay_bytes_dataplane: AtomicU64,
    relay_bytes_tcp_fallback: AtomicU64,
    /// #359: live gauges maintained incrementally at every real mutation of
    /// `agents` (`register_locked`/`remove_registration`/`remove`, the only
    /// three call sites that ever insert into or remove from that map -- all
    /// three already run under `registration_lock`, so a plain `Relaxed`
    /// store here is fully consistent with no extra synchronization cost).
    /// [`active_tunnels`](Self::active_tunnels)/[`total_registrations`](Self::total_registrations)
    /// used to be O(n) scans over the whole map on every read -- real cost on
    /// a frequently-scraped `/metrics` endpoint, and one that grows with
    /// tunnel count while blocking the same lock the routing hot path needs.
    /// Reading a gauge is now O(1) and lock-free.
    active_tunnels_gauge: AtomicU64,
    total_registrations_gauge: AtomicU64,
    /// Per-token cumulative relay byte counters -- `(bytes client->agent,
    /// bytes agent->client)` -- monitoring-feature v1 follow-up (operator
    /// decision, 2026-08-01): the "bytes sent/received" half of the original
    /// request, alongside [`tunnel_status`](Self::tunnel_status)'s
    /// "connected or not". Deliberately per-token (unlike [`relay_bytes`],
    /// the pre-existing fleet-wide-only counter #10 O2 added) since a
    /// tunnel's own owner needs their own number, not the fleet aggregate --
    /// still ADR-0016-bounded: liveness/volume only, never payload content.
    /// Grows by one entry per distinct token ever seen and, deliberately
    /// UNLIKE `agents`/`hosts` (which genuinely shrink back to zero on
    /// deregistration/revoke), a token's entry here is never removed even
    /// after revoke -- this is meant as a cumulative-forever tunnel-owner
    /// total, the same intent as `relay_bytes`'s own fleet-wide aggregate
    /// (a structurally different `Counter`, not a per-token map, but the
    /// same "never reset except by restart" semantics). A revoked/deleted
    /// tunnel's historical byte total stays visible rather than vanishing.
    /// Restarting the Edge is the only reset, same as every other
    /// in-memory counter here. Bounded in practice by how many distinct
    /// routing tokens the operator ever provisions, not by attacker input
    /// (an entry is only created by `note_relay`, reachable only after a
    /// real relay actually happened on an already-registered token).
    tunnel_bytes: Mutex<HashMap<RoutingToken, (u64, u64)>>,
    /// ADR-0025 Decision 6: wall-clock (Unix seconds) the token's CURRENT
    /// unbroken registration streak started -- set the moment the first Agent
    /// registers (mirrors [`active_tunnels_gauge`](Self::active_tunnels_gauge)'s
    /// own "was the entry empty before this push" condition), removed the
    /// moment the LAST live registration for the token drops. The admin
    /// console's tunnel-overview dashboard's "uptime" is `now - this`, and is
    /// therefore only ever reported while the token is actually connected --
    /// a token that reconnects starts a fresh streak, it does not resume the
    /// old one.
    connected_since: Mutex<HashMap<RoutingToken, u64>>,
    /// ADR-0025 Decision 6: wall-clock (Unix seconds) of the most recent
    /// registration OR relay activity for a token. Unlike `connected_since`,
    /// this is **never removed** on disconnect -- the whole point of
    /// "last-seen" is that a currently-offline tunnel still reports when it
    /// was last seen, which `connected_since` alone cannot answer once cleared.
    last_seen: Mutex<HashMap<RoutingToken, u64>>,
    /// #776: durable per-tunnel session history (`tunnel_history.rs`). `None` =
    /// disabled (`CT_EDGE_TUNNEL_HISTORY=off`, or the store failed to open even in
    /// memory) -- every history call below is then a no-op, exactly like `audit_log`.
    /// Set once at boot via [`set_tunnel_history`](Self::set_tunnel_history).
    /// `RwLock`: read on every register/teardown and by the flush loop, written once.
    tunnel_history: RwLock<Option<std::sync::Arc<crate::tunnel_history::SqliteTunnelHistory>>>,
    /// Set by [`set_tunnel_history_deferred`](Self::set_tunnel_history_deferred): every write to
    /// the store then goes through one ordered writer thread instead of running inline (on an
    /// async worker, under `registration_lock`). `None` = inline writes (tests).
    /// Tokens that held a session for at least [`ESTABLISHED_AFTER_SECS`] in this process
    /// (removed on idle eviction): their history/audit writes use the full queue; everyone
    /// else's use only its first half, so a registration flood cannot hide itself by
    /// crowding out real tunnels' rows.
    established: Mutex<std::collections::HashSet<RoutingToken>>,
    /// Tokens whose session-open was refused by a full queue (their later close/bytes are skipped).
    unrecorded: Mutex<std::collections::HashSet<RoutingToken>>,
    history_writer: RwLock<Option<std::sync::Arc<crate::blocking_writer::BlockingWriter<crate::tunnel_history::HistoryOp>>>>,
    /// #776: per token, the `tunnel_bytes` value already written into the session
    /// history -- the flush loop and the close paths write only `tunnel_bytes -
    /// flushed_bytes` (the delta since the last flush) into the open session row,
    /// so `tunnel_bytes` itself stays the cumulative in-memory counter the
    /// tunnel-status route reports and the relay hot path never touches SQLite.
    /// Evicted together with the three maps above by
    /// [`flush_tunnel_history`](Self::flush_tunnel_history).
    flushed_bytes: Mutex<HashMap<RoutingToken, (u64, u64)>>,
    /// #282 follow-up: `agents`/`candidates`/`direct`/`hosts` are four
    /// independent mutexes with no shared critical section of their own, which
    /// left a narrow but real TOCTOU window between [`remove_registration`]'s
    /// teardown and a concurrent [`register_with_candidate`]/[`register_host`]
    /// for the same token (#282's original fix only narrowed this window with
    /// a re-check; the closing comment on #282 flagged a combined lock as the
    /// honest follow-up if the residual window ever proved to matter -- CI
    /// started reproducing it reliably under real thread contention, so it
    /// did). Every mutation entry point that touches more than one of those
    /// four maps for the *same* registration lifecycle now holds this lock for
    /// its entire critical section, so a teardown and a concurrent
    /// (re-)registration can never interleave -- coarser than per-token, but
    /// registration/teardown/host-bind are connection-setup-time operations,
    /// not the data-relay hot path, so global serialization here is cheap.
    registration_lock: Mutex<()>,
    /// AUF-20261011-049 (B2/N8): agent-key observations per tunnel, keyed by
    /// `sha256(RoutingToken)`. Its own small map under its own mutex, never
    /// under `registration_lock`, so counting an observation can never
    /// serialize against a registration or a teardown.
    agent_key_counts: Mutex<HashMap<[u8; 32], AgentKeyTunnelCounts>>,
    /// Unix second this process started observing (B2). The counters restart
    /// at zero after an Edge restart, so a readiness verdict only ever speaks
    /// about the time since this moment.
    agent_key_observed_since: u64,
    /// Throttles the `agent_key_violation` line per (tunnel, reason) (N6/N18):
    /// one full line per window, while the counters above count every single
    /// occurrence.
    agent_key_log_throttle: Mutex<AgentKeyThrottle>,
    /// Lines actually emitted -- lets a test see "one line per window"
    /// without reading stderr.
    agent_key_log_lines: Counter,
    /// Observations dropped because the counter map was at
    /// `AGENT_KEY_MAX_TRACKED` and the tunnel was new.
    agent_key_untracked: Counter,
    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (B1): key
    /// pin and proven registration ids per tunnel, in their own Mutex next to
    /// `agents`. Never taken while a guard on `agents` is held, anywhere --
    /// one lock order, not two.
    agent_pins: Mutex<HashMap<RoutingToken, AgentKeyPin>>,
    /// scimbe/ct-agent#524: binding issuers the control plane told this Edge about
    /// (`edge_mesh_client::spawn_agent_key_sync`), next to the env list in the policy. Its own
    /// mutex, so `set_agent_key_policy` (which replaces the env list) never drops them.
    agent_key_cp_issuers: Mutex<Vec<[u8; 32]>>,
    /// scimbe/ct-agent#524: per tunnel, the oldest `issued_at` a binding may still carry. The
    /// control plane raises it when the owner resets the agent key, so a binding for the old
    /// key stays refused -- also after an Edge restart, which forgets the pin. Replaced as a
    /// whole by every sync; taken alone, never together with another agent-key lock.
    agent_key_floors: Mutex<HashMap<[u8; 32], FloorNote>>,
    /// The control plane's last signed database note (see [`DbNote`]); kept and reported as given.
    agent_key_db: Mutex<Option<DbNote>>,
    /// The database and note key the notes are accepted from (see [`AuthorityPin`]).
    agent_key_pin: Mutex<Option<AuthorityPin>>,
    /// Answers or files that came from another database or under another note key than the pin
    /// and were refused: floors stay as they are until an operator accepts the new one.
    agent_key_authority_refused: AtomicU64,
    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N15): the
    /// agent-key policy -- default mode, the tunnels on `Enforce`, the file
    /// that set is reloaded from and the accepted issuers. Its own mutex, so a
    /// mode lookup never serializes against a registration; taken before
    /// `agents` where both are needed, never after.
    agent_key_policy: Mutex<AgentKeyPolicy>,
    /// CADS-Tunnel#1187 (1): `CT_EDGE_AGENT_KEY_ENFORCE_PROVEN`. When set, a
    /// tunnel whose key is pinned by a proven registration runs on `Enforce`
    /// from that moment on, whatever the default mode says -- the move "from
    /// log to enforce once tunnels have proven keys" without listing them in
    /// the enforce file. Off by default (nothing changes).
    agent_key_enforce_proven: AtomicBool,
}

impl<H: Clone> EdgeState<H> {
    pub fn new() -> Self {
        Self {
            agents: RwLock::new(HashMap::new()),
            next_reg: AtomicU64::new(1),
            candidates: RwLock::new(HashMap::new()),
            direct: RwLock::new(HashMap::new()),
            direct_eviction_cursor: AtomicU64::new(0),
            tcp_agents: Mutex::new(HashMap::new()),
            tcp_agent_parked: Notify::new(),
            hosts: RwLock::new(HashMap::new()),
            hosts_by_token: Mutex::new(HashMap::new()),
            revoked: RwLock::new(HashSet::new()),
            admin_token: Mutex::new(None),
            admin_token_previous: Mutex::new(None),
            audit_log: Mutex::new(None),
            client_addr_emit: std::sync::OnceLock::new(),
            source_allow: std::sync::OnceLock::new(),
            host_auth: RwLock::new(None),
            gelb_hosts: RwLock::new(HashSet::new()),
            access_policies: RwLock::new(HashMap::new()),
            access_window_refused: Counter::default(),
            rendezvous_limiter: Mutex::new(None),
            join_refusal: std::sync::Arc::new(JoinRefusalPenalty::new()),
            ja4: std::sync::Arc::new(Ja4Observations::new()),
            relay_broker_heartbeat: std::sync::Arc::new(BrokerHeartbeat::new()),
            rendezvous_broker_heartbeat: std::sync::Arc::new(BrokerHeartbeat::new()),
            listener_heartbeats: RwLock::new(HashMap::new()),
            advisory_listeners: RwLock::new(std::collections::HashSet::new()),
            revocation_tick: tokio::sync::watch::channel(0).0,
            registrations: Counter::default(),
            relays: Counter::default(),
            tcp_parks: Counter::default(),
            tcp_deliveries: Counter::default(),
            tcp_reaped: Counter::default(),
            last_reap_tick: AtomicU64::new(0),
            tcp_parked_gauge: AtomicU64::new(0),
            tcp_deliver_waits: Default::default(),
            tcp_deliver_wait_millis: Default::default(),
            tcp_deliver_timeout_log: Mutex::new(crate::log_throttle::WindowLogThrottle::new(
                TCP_DELIVER_TIMEOUT_LOG_WINDOW_SECS,
                TCP_DELIVER_TIMEOUT_LOG_MAX_TRACKED,
                TCP_DELIVER_TIMEOUT_LOG_TOP,
            )),
            relay_bytes_browser: AtomicU64::new(0),
            relay_bytes_dataplane: AtomicU64::new(0),
            relay_bytes_tcp_fallback: AtomicU64::new(0),
            relay_bytes: Counter::default(),
            failovers: Counter::default(),
            tunnel_bytes: Mutex::new(HashMap::new()),
            connected_since: Mutex::new(HashMap::new()),
            last_seen: Mutex::new(HashMap::new()),
            tunnel_history: RwLock::new(None),
            established: Mutex::new(std::collections::HashSet::new()),
            unrecorded: Mutex::new(std::collections::HashSet::new()),
            history_writer: RwLock::new(None),
            flushed_bytes: Mutex::new(HashMap::new()),
            registration_lock: Mutex::new(()),
            agent_key_counts: Mutex::new(HashMap::new()),
            agent_key_observed_since: Self::wall_now(),
            agent_key_log_throttle: Mutex::new(AgentKeyThrottle::new(
                AGENT_KEY_LOG_WINDOW_SECS,
                AGENT_KEY_MAX_TRACKED,
                AGENT_KEY_LOG_TOP_N,
            )),
            agent_key_log_lines: Counter::default(),
            agent_key_untracked: Counter::default(),
            agent_pins: Mutex::new(HashMap::new()),
            agent_key_cp_issuers: Mutex::new(Vec::new()),
            agent_key_floors: Mutex::new(HashMap::new()),
            agent_key_db: Mutex::new(None),
            agent_key_pin: Mutex::new(None),
            agent_key_authority_refused: AtomicU64::new(0),
            agent_key_policy: Mutex::new(AgentKeyPolicy::default()),
            agent_key_enforce_proven: AtomicBool::new(false),
            active_tunnels_gauge: AtomicU64::new(0),
            total_registrations_gauge: AtomicU64::new(0),
        }
    }



    /// Bind a public hostname to a routing token (Browser Plane, #23), **unless**
    /// the hostname is already bound to a *different* token — a takeover-safe bind
    /// (#23 BP4a). Rebinding the same token (an agent reconnecting) is idempotent
    /// and succeeds. Returns `true` when the binding is in place, `false` when a
    /// conflicting bind was refused (the existing route is left untouched). The
    /// hostname is lowercased so SNI lookups are case-insensitive.
    pub fn register_host(&self, host: &str, token: RoutingToken) -> Result<(), HostBindRefusal> {
        let Some(key) = ct_common::normalize_hostname(host) else {
            return Err(HostBindRefusal::MalformedHostname);
        };
        // #282: held across the whole bind so a concurrent remove_registration
        // teardown for this token can't observe "not yet bound" and wipe this
        // bind out from under it a moment later -- see registration_lock's doc.
        let _guard = self.registration_lock.lock_safe();
        // #411: checked inside the same lock hold, not by each caller separately
        // -- neither the QUIC 'H' bind arm nor the TCP-fallback 'B' arm checked
        // revocation before calling this, so a revoked token could still claim a
        // public hostname. Fixed once, here, so no caller can forget it.
        if self.is_revoked(&token) {
            return Err(HostBindRefusal::Revoked);
        }
        let mut hosts = self.hosts.write_safe();
        match hosts.get(&key) {
            Some(existing) if *existing != token => Err(HostBindRefusal::BoundToDifferentToken),
            _ => {
                // #360: keep the reverse index in lockstep. A HashSet insert
                // is naturally idempotent, so the "same token reconnects,
                // rebinding the same hostname" case (this same match arm)
                // never double-counts -- unlike a plain counter, no separate
                // "was it already there" check is needed here.
                self.hosts_by_token.lock_safe().entry(token.clone()).or_default().insert(key.clone());
                hosts.insert(key, token);
                Ok(())
            }
        }
    }

    /// Remove every hostname bound to `token` — called when its last agent drops
    /// or it is revoked, so no stale host->token route lingers (#23 BP4a).
    /// Callers already hold `registration_lock` (see [`remove_registration`]/
    /// [`remove`]) -- this does not re-acquire it.
    ///
    /// #360: used to `retain()`-scan the *entire* `hosts` map to find the
    /// handful bound to this one token -- real cost on an Edge with many
    /// bound hostnames, on every last-agent teardown. The reverse index
    /// gives the exact set to remove directly, so this is now
    /// O(hosts for this token), not O(every host on the Edge).
    fn clear_hosts_for(&self, token: &RoutingToken) {
        let Some(owned) = self.hosts_by_token.lock_safe().remove(token) else {
            return;
        };
        let mut hosts = self.hosts.write_safe();
        // #426: `gelb_hosts` is keyed purely by hostname (Gelb/Grün is a property
        // of the hostname's own cert tier, not of any one token), so it was never
        // cleared here -- a hostname re-bound to a different tenant after revoke
        // silently inherited whatever tier flag the PREVIOUS tenant's token left
        // behind, independent of the new tenant's own actual cert state.
        let mut gelb_hosts = self.gelb_hosts.write_safe();
        for host in owned {
            hosts.remove(&host);
            gelb_hosts.remove(&host);
        }
    }

    /// Every currently-authorized (hostname, token) pair, or `None` if
    /// authorization was never required on this edge (host_auth still `None`).
    /// Read-only — the operator-facing admin dump this deployment's own current
    /// state can be backfilled from before touching a control-plane registry
    /// that has no other way to learn what this edge already knows (#153: a
    /// live edge holds authorizations the control plane never persisted itself
    /// for hostnames bound via the loopback admin API directly).
    pub fn dump_host_auth(&self) -> Option<Vec<(String, RoutingToken)>> {
        self.host_auth
            .read_safe()
            .as_ref()
            .map(|m| m.iter().map(|(h, t)| (h.clone(), t.clone())).collect())
    }

    /// Require hostname-ownership authorization (#23 BP4b): once enabled, an
    /// `'H'` bind is refused unless the control plane has authorized that
    /// (hostname, token) pair. Enabled at startup for a reachable `:443`.
    pub fn require_host_auth(&self) {
        let mut ha = self.host_auth.write_safe();
        if ha.is_none() {
            *ha = Some(HashMap::new());
        }
    }

    /// Authorize `host` to be bound by `token` (#23 BP4b) — the control plane
    /// pushes this when a customer sets a hostname on a tunnel they own. Also
    /// enables authorization if it was not already required.
    pub fn authorize_host(&self, host: &str, token: RoutingToken) {
        if let Some(key) = ct_common::normalize_hostname(host) {
            self.host_auth
                .write_safe()
                .get_or_insert_with(HashMap::new)
                .insert(key, token);
        }
    }

    /// De-authorize `host` (#281) — the counterpart `authorize_host` never had.
    /// A no-op (not an error) if authorization was never required or `host`
    /// wasn't authorized. Callers: [`revoke_token`](Self::revoke_token) (a
    /// fully revoked token must not keep authorizing any of its hosts) and,
    /// once the control plane grows a per-hostname (as opposed to per-tunnel)
    /// revoke, that call path too.
    pub fn unauthorize_host(&self, host: &str) {
        if let Some(key) = ct_common::normalize_hostname(host) {
            if let Some(map) = self.host_auth.write_safe().as_mut() {
                map.remove(&key);
            }
        }
    }

    /// Remove every `host_auth` entry currently authorizing `token` (#281):
    /// unlike [`clear_hosts_for`](Self::clear_hosts_for) (the active routing
    /// table, cleared on both a transient agent-drop and a real revoke),
    /// this is deliberately called ONLY from [`revoke_token`](Self::revoke_token)
    /// -- an ordinary disconnect-then-reconnect must keep its CP-granted
    /// authorization, but a token the control plane has actually revoked must
    /// never keep re-authorizing a hostname bind on a later reconnect attempt,
    /// and the entry must not linger in memory for the rest of the process's
    /// life either.
    fn clear_host_auth_for(&self, token: &RoutingToken) {
        if let Some(map) = self.host_auth.write_safe().as_mut() {
            map.retain(|_, t| t != token);
        }
    }

    /// Whether binding `host` to `token` is permitted (#23 BP4b): always true
    /// when authorization is not required; otherwise only for the authorized
    /// (hostname, token) pair.
    pub fn host_bind_allowed(&self, host: &str, token: &RoutingToken) -> bool {
        let Some(key) = ct_common::normalize_hostname(host) else {
            return false; // a malformed hostname is never bindable (#23 BP4b-d)
        };
        match self.host_auth.read_safe().as_ref() {
            None => true,
            Some(map) => map.get(&key) == Some(token),
        }
    }

    /// #639 follow-up: the token this edge currently has on file as authorized
    /// for `host`, if any -- diagnostics-only, so a refused bind's log line can
    /// name the actual (presented, authorized) mismatch directly instead of an
    /// operator having to read `mesh_ownership` out of the control plane's DB by
    /// hand (exactly the manual step #639's forensics needed). `None` covers
    /// both "authorization not required" and "no entry for this hostname yet" --
    /// callers needing to distinguish those already have `host_bind_allowed`.
    pub fn authorized_token_for(&self, host: &str) -> Option<RoutingToken> {
        let key = ct_common::normalize_hostname(host)?;
        self.host_auth.read_safe().as_ref()?.get(&key).cloned()
    }

    /// Enable the per-token rendezvous rate limit (#86, ADR-0018): at most
    /// `max_per_window` rendezvous per routing token per window. Off until called.
    pub fn set_rendezvous_limit(&self, max_per_window: u32) {
        *self.rendezvous_limiter.lock_safe() = Some(RateLimiter::new(max_per_window));
    }

    /// Number of distinct routing tokens currently occupying a slot in the
    /// rendezvous rate limiter's per-window counter map (0 if the limit is
    /// off). Exposed for tests (#472): proves an unresolvable token was
    /// rejected before ever reaching [`Self::rendezvous_allowed`], i.e. it
    /// never occupies a limiter slot.
    pub fn rendezvous_tracked_keys(&self) -> usize {
        match self.rendezvous_limiter.lock_safe().as_ref() {
            None => 0,
            Some(rl) => rl.tracked_keys(),
        }
    }

    /// Whether `token` may drive another rendezvous in `window` (#86): always true
    /// when the limit is off; otherwise consults the fixed-window counter. `window`
    /// is a caller-supplied window index (e.g. `unix_secs / window_secs`), so this
    /// stays deterministic and unit-testable.
    pub fn rendezvous_allowed(&self, token: &RoutingToken, window: u64) -> bool {
        match self.rendezvous_limiter.lock_safe().as_mut() {
            None => true,
            Some(rl) => rl.allow(token, window),
        }
    }

    /// The shared per-IP definitive-refusal penalty (see [`JoinRefusalPenalty`] and the
    /// `join_refusal` field doc): the `:443` front-door arm records/enforces through
    /// [`Self::note_definitive_join_refusal`]/[`Self::join_penalized`]; `run_edge` hands
    /// a clone of this `Arc` to the QUIC broker loop so BOTH accept paths share one
    /// budget per IP -- a storm that alternates transports can't double its allowance.
    pub fn join_refusal_penalty(&self) -> std::sync::Arc<JoinRefusalPenalty> {
        self.join_refusal.clone()
    }

    /// The shared JA4 fingerprint counter (see [`Ja4Observations`]): the `:443`
    /// front door records through [`Self::note_ja4`]; `/metrics` reads it via
    /// this accessor. Purely observational -- nothing else in this codebase
    /// reads a JA4 value to make an admission/routing decision.
    pub fn ja4_observations(&self) -> std::sync::Arc<Ja4Observations> {
        self.ja4.clone()
    }

    /// Record one observed ClientHello's JA4 fingerprint (see
    /// [`Ja4Observations::note`]). A thin pass-through so call sites don't need
    /// to reach through [`Self::ja4_observations`] just to record one value.
    pub fn note_ja4(&self, fingerprint: &str) {
        self.ja4.note(fingerprint);
    }

    /// #497 slice 2: the relay broker loop's liveness heartbeat (see [`BrokerHeartbeat`]).
    pub fn relay_broker_heartbeat(&self) -> std::sync::Arc<BrokerHeartbeat> {
        self.relay_broker_heartbeat.clone()
    }

    /// #497 slice 2: the rendezvous broker loop's liveness heartbeat.
    /// #553: register a TCP accept loop as **expected**, returning the heartbeat it must
    /// stamp. Call this where the listener is CONFIGURED, not where it first accepts —
    /// `expect_start()` (#539) is what lets `/healthz` tell "this edge runs no front door"
    /// apart from "the front door was supposed to start and never did". Registering at
    /// first-accept would make a listener that never binds look like one that was never
    /// wanted, which is the failure being closed here.
    /// #554: resolves once `token` has been revoked — for a live relay to race against its
    /// own byte copying. Returns immediately if it is revoked already.
    ///
    /// Re-checks on every tick rather than trusting the wake-up, because the tick is
    /// shared: a revocation of some *other* token wakes this relay too, and it must go
    /// back to waiting rather than cut a tunnel nobody revoked.
    pub async fn revoked_signal(&self, token: &RoutingToken) {
        let mut rx = self.revocation_tick.subscribe();
        loop {
            if self.is_revoked(token) {
                return;
            }
            if rx.changed().await.is_err() {
                // The sender lives in `EdgeState`, which outlives any relay it routed, so
                // this is unreachable in practice. Park forever rather than return: a
                // spurious "revoked" verdict would tear down a healthy tunnel.
                std::future::pending::<()>().await;
            }
        }
    }

    pub fn expect_listener(&self, label: &'static str, now: u64) -> std::sync::Arc<BrokerHeartbeat> {
        let mut map = self.listener_heartbeats.write_safe();
        let hb = map
            .entry(label)
            .or_insert_with(|| std::sync::Arc::new(BrokerHeartbeat::new()))
            .clone();
        hb.expect_start(now);
        hb
    }

    /// Register a listener that is reported but never fails `/healthz`.
    ///
    /// Same bookkeeping as [`Self::expect_listener`] — call it before the bind, so a
    /// listener that never starts is distinguishable from one that was never wanted — but
    /// excluded from the health verdict. See [`Self::advisory_listeners`].
    pub fn expect_listener_advisory(
        &self,
        label: &'static str,
        now: u64,
    ) -> std::sync::Arc<BrokerHeartbeat> {
        self.advisory_listeners.write_safe().insert(label);
        self.expect_listener(label, now)
    }

    /// #553: every registered accept loop, for `/metrics`. Includes the advisory ones —
    /// being reported is the whole point of them.
    pub fn listener_heartbeats(&self) -> Vec<(&'static str, std::sync::Arc<BrokerHeartbeat>)> {
        self.listener_heartbeats
            .read_safe()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Is this listener allowed to turn `/healthz` into a 503?
    pub fn listener_is_health_gating(&self, label: &str) -> bool {
        !self.advisory_listeners.read_safe().contains(label)
    }

    /// The subset of [`Self::listener_heartbeats`] that decides `/healthz`.
    pub fn gating_listener_heartbeats(
        &self,
    ) -> Vec<(&'static str, std::sync::Arc<BrokerHeartbeat>)> {
        let advisory = self.advisory_listeners.read_safe();
        self.listener_heartbeats
            .read_safe()
            .iter()
            .filter(|(k, _)| !advisory.contains(*k))
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    pub fn rendezvous_broker_heartbeat(&self) -> std::sync::Arc<BrokerHeartbeat> {
        self.rendezvous_broker_heartbeat.clone()
    }

    /// [`JoinRefusalPenalty::note_definitive_refusal`] on the shared penalty.
    pub fn note_definitive_join_refusal(&self, ip: std::net::IpAddr, now_secs: u64) -> bool {
        self.join_refusal.note_definitive_refusal(ip, now_secs)
    }

    /// [`JoinRefusalPenalty::penalized`] on the shared penalty.
    pub fn join_penalized(&self, ip: std::net::IpAddr, now_secs: u64) -> bool {
        self.join_refusal.penalized(ip, now_secs)
    }

    /// Resolve a public hostname (from the TLS SNI) to its routing token.
    pub fn route_host(&self, host: &str) -> Option<RoutingToken> {
        let key = ct_common::normalize_hostname(host)?;
        if let Some(token) = self.hosts.read_safe().get(&key) {
            return Some(token.clone());
        }
        // ADR-0030: the key origin of a web application host is authorized by the control plane
        // for the application host's token, but the agent binds only the application host. It is
        // served by the agent that holds its application host, and by nobody else.
        let app = ct_common::keyhost::app_host(&key)?;
        let bound = self.hosts.read_safe().get(&app)?.clone();
        let authorized = self.host_auth.read_safe().as_ref()?.get(&key)? == &bound;
        authorized.then_some(bound)
    }

    /// Set whether `host` is currently in the **Gelb** certificate tier
    /// (#233) — the control plane calls this (via the admin API) every time
    /// a hostname's tier changes, in both directions: `true` when it enters
    /// Gelb (live via the shared wildcard cert), `false` once it reaches
    /// Grün (its own cert exists; revert to ordinary passthrough so the
    /// browser sees the origin's own certificate again). A malformed
    /// hostname is silently a no-op, same as [`Self::register_host`].
    pub fn set_cert_tier(&self, host: &str, gelb: bool) {
        let Some(key) = ct_common::normalize_hostname(host) else {
            return;
        };
        let mut gelb_hosts = self.gelb_hosts.write_safe();
        if gelb {
            gelb_hosts.insert(key);
        } else {
            gelb_hosts.remove(&key);
        }
    }

    /// Whether `host` is currently in the Gelb tier — `false` for any
    /// hostname never explicitly marked so (a fresh boot, or one the control
    /// plane has never pushed a tier for), which is exactly what preserves
    /// today's ordinary SNI-passthrough behavior for every hostname this
    /// feature doesn't touch.
    pub fn is_gelb(&self, host: &str) -> bool {
        match ct_common::normalize_hostname(host) {
            Some(key) => self.gelb_hosts.read_safe().contains(&key),
            None => false,
        }
    }

    /// #779: store (or, with `None`, drop) the access policy for `token`. Called by
    /// the admin-listener push route on every change the control plane makes and by
    /// the boot-time rehydration replay; an unrestricted policy (neither expiry nor
    /// schedule) is stored as an absence so the map only ever holds real restrictions.
    pub fn set_access_policy(&self, token: RoutingToken, policy: Option<ct_common::access_window::AccessPolicy>) {
        let mut map = self.access_policies.write_safe();
        match policy {
            Some(p) if !p.is_unrestricted() => {
                map.insert(token, p);
            }
            _ => {
                map.remove(&token);
            }
        }
    }

    /// #779: the access policy currently on file for `token`, if any (a clone -- the
    /// struct is a few dozen bytes and the lock must not be held across an await).
    pub fn access_policy(&self, token: &RoutingToken) -> Option<ct_common::access_window::AccessPolicy> {
        self.access_policies.read_safe().get(token).cloned()
    }

    /// #779: may a front-door connection for `token` be served at `now_unix`? `true`
    /// when no policy is on file (unrestricted) -- the pre-#779 behavior for every
    /// tunnel this feature does not touch.
    pub fn access_window_open(&self, token: &RoutingToken, now_unix: i64) -> bool {
        match self.access_policies.read_safe().get(token) {
            Some(p) => p.is_open(now_unix),
            None => true,
        }
    }

    /// #779: count one front-door refusal outside the access window; returns the
    /// running total for the caller's log line.
    pub fn note_access_window_refused(&self) -> u64 {
        self.access_window_refused.inc();
        self.access_window_refused.get()
    }

    /// #779: `ct_edge_access_window_refused_total` for `/metrics`.
    pub fn access_window_refused_total(&self) -> u64 {
        self.access_window_refused.get()
    }

    /// Note a completed relay for `token`: `client_to_agent`/`agent_to_client`
    /// are the two directions' byte counts (#10 O2's fleet-wide total, plus
    /// the per-token split added for the monitoring feature's byte counters,
    /// 2026-08-01).
    pub fn note_relay(&self, token: &RoutingToken, client_to_agent: u64, agent_to_client: u64, kind: RelayKind) {
        let total = client_to_agent.saturating_add(agent_to_client);
        match kind {
            RelayKind::Browser => self.relay_bytes_browser.fetch_add(total, Ordering::Relaxed),
            RelayKind::DataPlane => self.relay_bytes_dataplane.fetch_add(total, Ordering::Relaxed),
            RelayKind::TcpFallback => self.relay_bytes_tcp_fallback.fetch_add(total, Ordering::Relaxed),
        };
        self.relays.inc();
        self.relay_bytes.add(client_to_agent + agent_to_client);
        let mut bytes = self.tunnel_bytes.lock_safe();
        let entry = bytes.entry(token.clone()).or_insert((0, 0));
        entry.0 += client_to_agent;
        entry.1 += agent_to_client;
        drop(bytes);
        // ADR-0025 Decision 6: relay activity is "seen" too, not just a fresh
        // registration -- a long-lived, already-registered tunnel that never
        // re-registers must still show recent activity, not a stale timestamp.
        self.last_seen.lock_safe().insert(token.clone(), Self::wall_now());
    }

    /// Cumulative `(bytes received from the client, bytes sent to the
    /// client)` relayed for `token` since this Edge process started --
    /// `(0, 0)` for a token that has never relayed anything. The per-tunnel
    /// counterpart to [`relay_bytes_total`](Self::relay_bytes_total)'s
    /// fleet-wide aggregate.
    /// #517 V1: the per-plane relay byte split `(browser, dataplane, tcp_fallback)`.
    pub fn relay_bytes_by_kind(&self) -> (u64, u64, u64) {
        (
            self.relay_bytes_browser.load(Ordering::Relaxed),
            self.relay_bytes_dataplane.load(Ordering::Relaxed),
            self.relay_bytes_tcp_fallback.load(Ordering::Relaxed),
        )
    }

    pub fn tunnel_bytes(&self, token: &RoutingToken) -> (u64, u64) {
        self.tunnel_bytes.lock_safe().get(token).copied().unwrap_or((0, 0))
    }

    /// ADR-0025 Decision 6: `(connected_since, last_seen)`, both Unix seconds --
    /// the admin console's tunnel-overview dashboard's raw timing inputs. See
    /// the two fields' own doc comments for exactly when each is set/cleared;
    /// this is a plain read of both, deliberately NOT computing "uptime" itself
    /// (that subtraction happens where "now" is meaningfully callable/testable,
    /// the HTTP handler, not here).
    pub fn connection_timing(&self, token: &RoutingToken) -> (Option<u64>, Option<u64>) {
        (
            self.connected_since.lock_safe().get(token).copied(),
            self.last_seen.lock_safe().get(token).copied(),
        )
    }

    pub fn note_failover(&self) {
        self.failovers.inc();
    }
    /// Cumulative counter snapshots for the metrics endpoint (#10 O2).
    pub fn registrations_total(&self) -> u64 {
        self.registrations.get()
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 -- count
    /// one agent-key observation and, at most once per window, say it
    /// (N6/N18). The counter counts every occurrence, the line does not. This
    /// slice changes no registration behaviour: `route`/`routes` are
    /// untouched, nothing is refused, `mode` is only reported.
    pub fn note_agent_key_violation(
        &self,
        token: &RoutingToken,
        reason: AgentKeyReason,
        action: AgentKeyAction,
        mode: AgentKeyMode,
        remote: Option<std::net::IpAddr>,
    ) {
        let hash = agent_key_token_hash(token);
        {
            let mut counts = self.agent_key_counts.lock_safe();
            if counts.len() >= AGENT_KEY_MAX_TRACKED && !counts.contains_key(&hash) {
                // Bounded like the throttle's `max_tracked`; such an
                // observation is still spoken, just not kept per tunnel.
                self.agent_key_untracked.inc();
            } else {
                let entry = counts.entry(hash).or_default();
                let slot = entry.reasons.entry(reason).or_insert(0);
                *slot = slot.saturating_add(1);
            }
        }
        let now = Self::wall_now();
        let decision = self
            .agent_key_log_throttle
            .lock_safe()
            .note(now, (hash, reason));
        if decision == crate::log_throttle::LogDecision::LogFull {
            self.agent_key_log_lines.inc();
            eprintln!(
                "{}",
                agent_key_violation_line(&hash, reason, action, mode, remote)
            );
        }
    }

    /// Count one admitted registration whose key binding was proven, per
    /// tunnel (B2) -- the only thing that can ever make a tunnel ready for
    /// `Enforce`.
    pub fn note_agent_key_proven(&self, token: &RoutingToken) {
        let hash = agent_key_token_hash(token);
        let mut counts = self.agent_key_counts.lock_safe();
        if counts.len() >= AGENT_KEY_MAX_TRACKED && !counts.contains_key(&hash) {
            // A proof is what makes a tunnel ready for `Enforce`, so it must not be lost
            // because anonymous registrations filled the table with violation-only rows
            // (unproven tokens an attacker mints at will): one of those makes room. A tunnel
            // that has proven a key is never evicted, so the table can only fill with
            // proven tunnels by real ones proving themselves.
            let victim = counts.iter().find(|(_, c)| c.proofs_admitted == 0).map(|(k, _)| *k);
            match victim {
                Some(v) => {
                    counts.remove(&v);
                    self.agent_key_untracked.inc(); // what the evicted row held is no longer kept
                }
                None => {
                    self.agent_key_untracked.inc();
                    return;
                }
            }
        }
        let entry = counts.entry(hash).or_default();
        entry.proofs_admitted = entry.proofs_admitted.saturating_add(1);
    }

    /// Observations of one reason on one tunnel.
    pub fn agent_key_violations_for(&self, token_hash: &[u8; 32], reason: AgentKeyReason) -> u64 {
        self.agent_key_counts
            .lock_safe()
            .get(token_hash)
            .and_then(|c| c.reasons.get(&reason).copied())
            .unwrap_or(0)
    }

    /// Proven admissions on one tunnel (B2).
    pub fn agent_key_proofs_admitted_for(&self, token_hash: &[u8; 32]) -> u64 {
        self.agent_key_counts
            .lock_safe()
            .get(token_hash)
            .map_or(0, |c| c.proofs_admitted)
    }

    /// Sum of one reason across every tracked tunnel (metrics).
    pub fn agent_key_violations_by_reason(&self, reason: AgentKeyReason) -> u64 {
        self.agent_key_counts
            .lock_safe()
            .values()
            .map(|c| c.reasons.get(&reason).copied().unwrap_or(0))
            .sum()
    }

    /// Sum of every agent-key observation across every tracked tunnel.
    pub fn agent_key_violations_total(&self) -> u64 {
        self.agent_key_counts
            .lock_safe()
            .values()
            .map(|c| c.reasons.values().sum::<u64>())
            .sum()
    }

    /// Proven admissions across every tracked tunnel.
    pub fn agent_key_proofs_admitted_total(&self) -> u64 {
        self.agent_key_counts
            .lock_safe()
            .values()
            .map(|c| c.proofs_admitted)
            .sum()
    }

    /// Lines the throttle let through; the suppressed repeats are only
    /// counted (N18).
    pub fn agent_key_log_lines_total(&self) -> u64 {
        self.agent_key_log_lines.get()
    }

    /// Observations dropped at `AGENT_KEY_MAX_TRACKED`.
    pub fn agent_key_untracked_total(&self) -> u64 {
        self.agent_key_untracked.get()
    }

    /// Unix second this Edge process started observing agent keys (B2).
    pub fn agent_key_observed_since(&self) -> u64 {
        self.agent_key_observed_since
    }

    /// B2: a tunnel may only move to `Enforce` once it has shown at least one
    /// proven admission and carries no observation of any other kind.
    /// `second_unproven` is the one tolerated overlap (a reconnect racing its
    /// own predecessor, #8); `unproven_beside_proven` and `unproven_tcp` do
    /// count and keep the tunnel out of `Enforce`.
    pub fn agent_key_ready_for_enforce(&self, token_hash: &[u8; 32]) -> bool {
        let counts = self.agent_key_counts.lock_safe();
        let Some(entry) = counts.get(token_hash) else {
            return false;
        };
        entry.proofs_admitted > 0 && agent_key_only_tolerated(entry)
    }

    /// Momentary view for metrics / the admin console (B2): one row per
    /// tracked tunnel, plus the Unix second the observation began.
    pub fn agent_key_snapshot(&self) -> (Vec<AgentKeySnapshotRow>, u64) {
        let counts = self.agent_key_counts.lock_safe();
        let policy = self.agent_key_policy.lock_safe();
        let mut rows: Vec<AgentKeySnapshotRow> = counts
            .iter()
            .map(|(hash, entry)| {
                let ready = entry.proofs_admitted > 0 && agent_key_only_tolerated(entry);
                (
                    agent_key_hash_prefix(hash),
                    policy.mode_for(hash),
                    entry.reasons.clone(),
                    entry.proofs_admitted,
                    ready,
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        (rows, self.agent_key_observed_since)
    }
    pub fn relays_total(&self) -> u64 {
        self.relays.get()
    }
    pub fn relay_bytes_total(&self) -> u64 {
        self.relay_bytes.get()
    }
    pub fn failovers_total(&self) -> u64 {
        self.failovers.get()
    }
    /// TLS-TCP fallback parks since start. Its **rate is the fallback pool's churn
    /// rate**: each park is one Agent-side connection joining the pool, so a
    /// steadily climbing counter on an otherwise-idle tunnel means the Agent's
    /// parked connections keep dying and being re-established — the signal that
    /// was completely unavailable before, and whose absence made a fallback-only
    /// Agent indistinguishable from one that never connects at all.
    /// #522: cumulative dead TCP-fallback parks reaped since start (see `tcp_reaped`).
    pub fn tcp_reaped_total(&self) -> u64 {
        self.tcp_reaped.get()
    }

    /// #775: record that the #522 reaper's tick loop is still alive, right now --
    /// call this unconditionally at the top of every tick, before `reap_dead_tcp_parks`.
    pub fn note_reap_tick(&self, now: u64) {
        self.last_reap_tick.store(now, Ordering::Relaxed);
    }

    /// #775: seconds since the reaper last ticked, for `/metrics`. `None` before the
    /// first tick has ever happened (a few seconds after boot). A value that keeps
    /// growing well past the reaper's own 10s interval means the tick loop died --
    /// distinct from `tcp_reaped_total` simply not moving, which is equally true of
    /// a live reaper finding nothing to reap.
    pub fn reap_tick_secs_ago(&self, now: u64) -> Option<u64> {
        let last = self.last_reap_tick.load(Ordering::Relaxed);
        if last == 0 {
            None
        } else {
            Some(now.saturating_sub(last))
        }
    }

    pub fn tcp_parks_total(&self) -> u64 {
        self.tcp_parks.get()
    }
    /// TLS-TCP fallback parks actually consumed by a Client.
    pub fn tcp_deliveries_total(&self) -> u64 {
        self.tcp_deliveries.get()
    }
    /// ct-agent#329: bounded delivery waits that ended in `outcome` since start.
    pub fn tcp_deliver_waits_total(&self, outcome: TcpDeliverWaitOutcome) -> u64 {
        self.tcp_deliver_waits[outcome as usize].get()
    }
    /// ct-agent#329: milliseconds those waits took, summed -- divided by the count
    /// above it is the mean wait per outcome.
    pub fn tcp_deliver_wait_millis_total(&self, outcome: TcpDeliverWaitOutcome) -> u64 {
        self.tcp_deliver_wait_millis[outcome as usize].get()
    }
    /// ct-agent#329: the throttle behind the timed-out wait's log line.
    pub(crate) fn tcp_deliver_timeout_log(&self) -> &Mutex<crate::log_throttle::WindowLogThrottle<String>> {
        &self.tcp_deliver_timeout_log
    }
    /// TLS-TCP fallback registrations parked right now, across all tokens — the
    /// fallback counterpart to [`active_tunnels`](Self::active_tunnels). Zero here
    /// while requests fail means the pool is momentarily empty (churn), which is a
    /// different failure from "no registration exists".
    pub fn tcp_parked(&self) -> u64 {
        self.tcp_parked_gauge.load(Ordering::Relaxed)
    }

    /// #544: TLS-TCP fallback registrations parked right now **for one token**. The
    /// per-token counterpart to [`registration_count`](Self::registration_count), which
    /// only ever counted QUIC registrations -- so a tunnel served entirely over the
    /// fallback reported zero everywhere and was indistinguishable from a dead one, even
    /// while it was relaying bytes. Cheap: one map lookup, same lock the park/deliver
    /// paths already take at connection setup, never per relayed byte.
    pub fn tcp_parked_for(&self, token: &RoutingToken) -> usize {
        self.tcp_agents.lock_safe().get(token).map_or(0, |q| q.len())
    }

    /// Park a TCP-fallback agent for `token`: returns a receiver that resolves to
    /// a Client's stream once one rendezvouses for this token. Additive -- an
    /// existing parked registration for the same token is NOT evicted (#229:
    /// the Agent-side pool holds several of these open concurrently on
    /// purpose, so more than one simultaneous Client can be served).
    pub fn park_tcp_agent(&self, token: RoutingToken) -> oneshot::Receiver<BoxedStream> {
        self.park_tcp_agent_tagged(token, None)
    }

    /// [`park_tcp_agent`](Self::park_tcp_agent), remembering the key the slot proved.
    fn park_tcp_agent_tagged(&self, token: RoutingToken, proof: Option<ProvenKey>) -> oneshot::Receiver<BoxedStream> {
        let (tx, rx) = oneshot::channel();
        self.tcp_agents.lock_safe().entry(token.clone()).or_default().push_back(TcpPark { tx, proof });
        // ADR-0025 Decision 6: a fallback-only tunnel (never QUIC-registered) must
        // still show up as connected/uptime-tracked -- see `note_connected`'s doc.
        self.note_connected(&token, Self::wall_now(), crate::tunnel_history::TRANSPORT_TCP_FALLBACK);
        // Instrumented so a fallback-only Agent is visible at all (see `tcp_parks`).
        self.tcp_parks.inc();
        self.tcp_parked_gauge.fetch_add(1, Ordering::Relaxed);
        // `notify_one` (not `notify_waiters`): it stores a permit when nobody is
        // currently waiting, so a park() that races ahead of a concurrent
        // `wait_for_tcp_agent`'s has_tcp_agent-then-notified() check is never
        // lost. One permit per available slot is exactly the right amount of
        // wakeup for a FIFO queue where each park() adds one deliverable slot.
        self.tcp_agent_parked.notify_one();
        rx
    }

    /// Hand a Client's `stream` to the oldest parked TCP-fallback agent for
    /// `token`. Returns the stream back as `Err` if none is waiting (so the
    /// caller can fall through to the QUIC route), consuming that one
    /// registration (FIFO) on success -- the rest of the pool, if any, stays
    /// parked for the next concurrent Client.
    ///
    /// PRIVATE on purpose (#528 review findings 8/9): a single delivery
    /// attempt stops at the FIRST parked slot -- if that slot is dead (a
    /// dropped receiver), the attempt fails with the stream handed back even
    /// when a live park sits right behind the corpse. Callers then either
    /// discarded the stream (the 'K'/'L' verify-at-delivery failover's
    /// `let _ =`, losing the request) or spuriously fell through to the QUIC
    /// route (the QUIC 'C' cross-transport handoff, the TCP 'C'/'M' arms).
    /// Every production path must go through
    /// [`deliver_to_tcp_agent_draining`](Self::deliver_to_tcp_agent_draining),
    /// which consumes dead slots until a live one answers -- private
    /// visibility now enforces what used to be a code-review rule (#505/#510
    /// called draining "THE delivery entry point" and review still found six
    /// non-draining production call sites).
    fn deliver_to_tcp_agent(
        &self,
        token: &RoutingToken,
        stream: BoxedStream,
    ) -> Result<(), BoxedStream> {
        let mut agents = self.tcp_agents.lock_safe();
        let Some(queue) = agents.get_mut(token) else {
            return Err(stream);
        };
        let Some(TcpPark { tx, .. }) = queue.pop_front() else {
            return Err(stream);
        };
        if queue.is_empty() {
            agents.remove(token);
        }
        drop(agents);
        // One parked slot consumed, whether or not the Agent is still there to
        // receive it (a dropped receiver means that slot is gone either way).
        // Saturating (#510): a gauge can never owe parks, and a miscounted
        // increment elsewhere must show as 0, not wrap to u64::MAX in /metrics.
        saturating_dec(&self.tcp_parked_gauge);
        let sent = tx.send(stream);
        if sent.is_ok() {
            self.tcp_deliveries.inc();
        }
        sent
    }

    /// [`deliver_to_tcp_agent`](Self::deliver_to_tcp_agent) in a drain loop
    /// (#505/#510): dead parked slots (dropped receivers) are consumed one by
    /// one; succeeds on the first live one and hands the stream back once no
    /// parked slot is left, so the caller can fall through to the QUIC
    /// registration. This is THE delivery entry point -- every serve path
    /// (primary and recovery) must drain, or a stale dead park blocks a
    /// hostname that has a healthy registration right behind it.
    pub fn deliver_to_tcp_agent_draining(
        &self,
        token: &RoutingToken,
        mut stream: BoxedStream,
    ) -> Result<(), BoxedStream> {
        while self.has_tcp_agent(token) {
            match self.deliver_to_tcp_agent(token, stream) {
                Ok(()) => return Ok(()),
                Err(back) => stream = back, // dead slot consumed; try the next
            }
        }
        Err(stream)
    }

    /// Whether at least one TCP-fallback agent is currently parked for `token`.
    pub fn has_tcp_agent(&self, token: &RoutingToken) -> bool {
        self.tcp_agents.lock_safe().get(token).is_some_and(|q| !q.is_empty())
    }

    /// #522: proactively drop every DEAD TCP-fallback park (its Agent-side
    /// receiver was dropped -- the process exited, the connection ladder leaked
    /// it, a watchdog respawn abandoned it) and return how many were reaped.
    /// Until this existed, dead parks were only ever cleared lazily on a Browser
    /// delivery (#505/#510) -- so a burst that leaves many dead parks (a crash
    /// loop, a duplicate-process flood) accumulated them indefinitely between
    /// deliveries, and once EVERY park for a token was a corpse, a browser
    /// draining them all found nothing live and 000'd on the UDP-blocked path
    /// with no QUIC fallback. `oneshot::Sender::is_closed()` detects a dropped
    /// receiver without consuming the slot, so this is a pure sweep: no live
    /// park is ever touched. The gauge is decremented per reaped slot (saturating,
    /// like delivery) so `/metrics` reflects the live pool, not the corpse pile.
    pub fn reap_dead_tcp_parks(&self) -> u64 {
        let mut agents = self.tcp_agents.lock_safe();
        let mut reaped = 0u64;
        agents.retain(|_token, queue| {
            let before = queue.len();
            queue.retain(|park| !park.tx.is_closed());
            reaped += (before - queue.len()) as u64;
            !queue.is_empty()
        });
        for _ in 0..reaped {
            self.tcp_reaped.inc();
        }
        drop(agents);
        for _ in 0..reaped {
            saturating_dec(&self.tcp_parked_gauge);
        }
        reaped
    }

    /// CADS-Tunnel#775 item 1: age out `tunnel_bytes`/`last_seen` entries for a token
    /// that hasn't been seen in `max_age_secs` AND isn't currently live -- both maps'
    /// own doc comments note they are otherwise "never removed", so over months of
    /// uptime they grow by one entry per distinct routing token the operator has ever
    /// provisioned and later revoked/replaced, unbounded. `connected_since` is NOT
    /// touched here: it already self-cleans on disconnect (removed the moment the last
    /// live registration for a token drops), so it was never actually unbounded the
    /// way the other two are -- the original survey item's own file:line citations
    /// covered all three, but only two need this sweep.
    ///
    /// A currently-live token (`is_known` or `has_tcp_agent`) is never pruned
    /// regardless of its `last_seen` age -- that can only lag behind "now" for an
    /// agent that registered once and has been relaying quietly ever since, which is
    /// exactly the case this must not disturb. Returns how many tokens were pruned
    /// (from `last_seen`; `tunnel_bytes` may prune fewer of those same tokens, since
    /// not every token that registered ever actually relayed a byte).
    pub fn age_out_stale_history(&self, now: u64, max_age_secs: u64) -> u64 {
        let stale: Vec<RoutingToken> = self
            .last_seen
            .lock_safe()
            .iter()
            .filter(|(token, &seen)| {
                now.saturating_sub(seen) > max_age_secs && !self.is_known(token) && !self.has_tcp_agent(token)
            })
            .map(|(token, _)| token.clone())
            .collect();
        let mut last_seen = self.last_seen.lock_safe();
        let mut tunnel_bytes = self.tunnel_bytes.lock_safe();
        for token in &stale {
            last_seen.remove(token);
            tunnel_bytes.remove(token);
        }
        stale.len() as u64
    }

    /// Wait up to `timeout` for a TCP-fallback registration to appear for
    /// `token`, returning `true` as soon as one does (or immediately, if one
    /// is already parked) and `false` if `timeout` elapses first. For a
    /// Client whose rendezvous found the Agent-side pool momentarily
    /// exhausted (a real browser's burst of parallel connections can exceed
    /// the pool size for a few milliseconds even though a worker is about to
    /// cycle free) -- a short, bounded wait here turns what would otherwise
    /// be a hard connection failure into a brief, invisible delay.
    ///
    /// Race-free: `park_tcp_agent` uses `Notify::notify_one`, which stores a
    /// permit when called with nobody currently waiting, so a park() that
    /// lands between this method's `has_tcp_agent` check and its `notified()`
    /// call is never missed (see `park_tcp_agent`'s doc comment).
    pub async fn wait_for_tcp_agent(&self, token: &RoutingToken, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.has_tcp_agent(token) {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            // A wakeup here may be for a different token (Notify is shared,
            // not per-token) -- loop back to the has_tcp_agent recheck above,
            // which is correct if occasionally wasteful.
            let _ = tokio::time::timeout(remaining, self.tcp_agent_parked.notified()).await;
        }
    }

    /// ct-agent#329: [`wait_for_tcp_agent`](Self::wait_for_tcp_agent) followed by the
    /// draining delivery -- the step every Client path takes once it found the pool
    /// empty and no working QUIC registration -- with the outcome and the time spent
    /// waiting recorded for `/metrics`. One method instead of the two calls at each site, so a
    /// Client that waits cannot go uncounted. `stream` is consumed either way; no
    /// caller has a use for it once the wait failed.
    ///
    /// Only the wait is timed: the delivery after it is one synchronous hand-off.
    pub async fn wait_and_deliver_to_tcp_agent(
        &self,
        token: &RoutingToken,
        stream: BoxedStream,
        timeout: Duration,
    ) -> TcpDeliverWaitOutcome {
        let started = tokio::time::Instant::now();
        let found = self.wait_for_tcp_agent(token, timeout).await;
        let waited = started.elapsed();
        let outcome = if !found {
            TcpDeliverWaitOutcome::TimedOut
        } else if self.deliver_to_tcp_agent_draining(token, stream).is_ok() {
            TcpDeliverWaitOutcome::Delivered
        } else {
            TcpDeliverWaitOutcome::Raced
        };
        self.tcp_deliver_waits[outcome as usize].inc();
        self.tcp_deliver_wait_millis[outcome as usize]
            .add(u64::try_from(waited.as_millis()).unwrap_or(u64::MAX));
        outcome
    }

    /// Record the Agent's advertised direct-path listener for `token` (M11.4b):
    /// the address and cert DER a Client uses to connect directly. Returns
    /// `false` (and records nothing) for a revoked token (#665) -- unlike
    /// every other arm ('A'/'K'/'H'), this one had no revocation check at
    /// all, so a revoked Agent's own reconnect loop could deterministically
    /// (no race needed) keep re-advertising a direct endpoint forever, which
    /// [`Self::direct_endpoint`] would then hand to any token-bearing client,
    /// bypassing `until_revoked()` (which only guards edge-mediated splices)
    /// entirely -- a client dialing that endpoint reaches the origin P2P
    /// directly. Checked under `registration_lock` for the same reason as
    /// [`register_host`](Self::register_host)'s own #411 revocation check:
    /// one lock hold, not a separate check every caller has to remember.
    pub fn advertise_direct(&self, token: RoutingToken, addr: SocketAddr, cert: Vec<u8>) -> bool {
        let _guard = self.registration_lock.lock_safe();
        if self.is_revoked(&token) || cert.len() > DIRECT_CERT_MAX_LEN {
            return false;
        }
        // 'D' is unauthenticated and the Agent sends it once, BEFORE registering, so a
        // registration can't be required here. Bound the map instead: when full, make
        // room by evicting an entry whose token has no live registration (every flooded
        // entry qualifies), and refuse only if all *sampled* entries belong to live
        // tunnels. The sample window rotates on every call, so repeated attempts cover
        // the whole map instead of re-checking the same keys.
        let evict = {
            let direct = self.direct.read_safe();
            if direct.len() < DIRECT_ENDPOINTS_MAX || direct.contains_key(&token) {
                None
            } else {
                // A bounded sample keeps each eviction O(1) in allocation. HashMap order
                // is stable for an unchanged map, so the window's start rotates.
                let start = self
                    .direct_eviction_cursor
                    .fetch_add(DIRECT_EVICTION_SAMPLE as u64, Ordering::Relaxed) as usize
                    % direct.len();
                Some(direct.keys().cycle().skip(start).take(DIRECT_EVICTION_SAMPLE).cloned().collect::<Vec<_>>())
            }
        };
        if let Some(keys) = evict {
            let Some(victim) = keys
                .into_iter()
                .find(|t| self.registration_count(t) == 0 && !self.has_tcp_agent(t))
            else {
                return false;
            };
            self.direct.write_safe().remove(&victim);
        }
        self.direct.write_safe().insert(token, (addr, cert));
        true
    }

    /// The Agent's advertised direct-path `(addr, cert)` for `token`, if any --
    /// `None` (the same "nothing advertised" sentinel) for a revoked token
    /// (#665), even if a stale entry somehow still exists in `self.direct`.
    /// Belt-and-suspenders alongside [`Self::advertise_direct`]'s own refusal:
    /// `revoke_token`/`remove_locked` already sweep `self.direct` on revoke,
    /// so in the steady state this never has anything to filter -- this
    /// closes the same class of gap for any future direct-map write path that
    /// forgets the revocation check the way this one originally did.
    pub fn direct_endpoint(&self, token: &RoutingToken) -> Option<(SocketAddr, Vec<u8>)> {
        if self.is_revoked(token) {
            return None;
        }
        self.direct.read_safe().get(token).cloned()
    }

    /// Register an Agent tunnel serving `token`, returning a **registration id**.
    /// Multiple Agents may register the same token for redundancy/failover (#8);
    /// the id lets exactly this registration be evicted (via
    /// [`remove_registration`](Self::remove_registration)) when its connection
    /// drops, without disturbing the other Agents serving the token.
    pub fn register(&self, token: RoutingToken, handle: H) -> u64 {
        let _guard = self.registration_lock.lock_safe();
        self.register_locked(token, handle)
    }

    /// Shared by [`register`](Self::register) and
    /// [`register_with_candidate`](Self::register_with_candidate) -- assumes
    /// `registration_lock` is already held by the caller (it is NOT reentrant,
    /// so this must never call back into `register`).
    fn register_locked(&self, token: RoutingToken, handle: H) -> u64 {
        let id = self.next_reg.fetch_add(1, Ordering::Relaxed);
        let now = Self::wall_now();
        {
            let mut agents = self.agents.write_safe();
            let entry = agents.entry(token.clone()).or_default();
            if entry.is_empty() {
                self.active_tunnels_gauge.fetch_add(1, Ordering::Relaxed);
            }
            entry.push((id, handle));
        }
        self.note_connected(&token, now, crate::tunnel_history::TRANSPORT_QUIC);
        self.total_registrations_gauge.fetch_add(1, Ordering::Relaxed);
        self.registrations.inc();
        id
    }

    /// ADR-0025 Decision 6: record `token` as connected/active as of `now` --
    /// `last_seen` unconditionally moves forward, while `connected_since` is
    /// only ever set the FIRST time this fires after a disconnect (`or_insert`,
    /// not `insert`), so a token already known to be connected keeps its real
    /// streak start rather than having it pushed forward by every subsequent
    /// registration or relay. Shared by [`register_locked`](Self::register_locked)
    /// (QUIC) and [`park_tcp_agent`](Self::park_tcp_agent) (TCP fallback) --
    /// either transport counts as "connected" (mirrors `tunnel_status`'s own
    /// `registrations > 0 || fallback_parked > 0` #544 contract), and
    /// [`note_relay`] separately keeps `last_seen` moving for an
    /// already-registered tunnel between registration events.
    ///
    /// #776: this is also the ONLY place a durable session row is opened --
    /// `transport` (`"quic"` / `"tcp-fallback"`) is what the row records. The
    /// store's own one-open-row-per-token rule mirrors the `or_insert` above: a
    /// redundant registration or a transport switch mid-streak updates the open
    /// row's transport instead of starting a second session.
    fn note_connected(&self, token: &RoutingToken, now: u64, transport: &'static str) {
        self.connected_since.lock_safe().entry(token.clone()).or_insert(now);
        self.last_seen.lock_safe().insert(token.clone(), now);
        if let Some(w) = self.history_writer() {
            let op = crate::tunnel_history::HistoryOp::Open {
                token_hex: crate::tunnel_history::routing_token_hex(token),
                transport,
                now: now as i64,
            };
            let queued = if self.is_established(token) { w.submit(op) } else { w.submit_low(op) };
            if !queued {
                self.unrecorded.lock_safe().insert(token.clone());
            }
        } else if let Some(history) = self.tunnel_history() {
            let hex = crate::tunnel_history::routing_token_hex(token);
            if let Err(e) = history.open_session(&hex, transport, now as i64) {
                eprintln!("ct-edge: tunnel history: failed to open a session row: {e} (#776)");
            }
        }
    }

    /// Seconds a session must last before its token counts as established.
    const ESTABLISHED_AFTER_SECS: u64 = 60;

    fn note_established_if_long(&self, token: &RoutingToken) {
        let since = self.connected_since.lock_safe().get(token).copied();
        if since.is_some_and(|t| Self::wall_now().saturating_sub(t) >= Self::ESTABLISHED_AFTER_SECS) {
            self.established.lock_safe().insert(token.clone());
        }
    }

    /// True once this token has held a session for a while: the edge has standing with it.
    pub fn is_established(&self, token: &RoutingToken) -> bool {
        self.established.lock_safe().contains(token)
    }

    /// Install the session history store AND move every write to it onto one ordered writer
    /// thread (see [`crate::blocking_writer`]); reads (`tunnel_history()`) keep using the
    /// store directly. Production boot uses this; tests use [`set_tunnel_history`] (inline).
    pub fn set_tunnel_history_deferred(&self, history: std::sync::Arc<crate::tunnel_history::SqliteTunnelHistory>) {
        let writer = std::sync::Arc::new(crate::tunnel_history::deferred_writer(history.clone()));
        *self.history_writer.write_safe() = Some(writer);
        self.set_tunnel_history(history);
    }

    fn history_writer(
        &self,
    ) -> Option<std::sync::Arc<crate::blocking_writer::BlockingWriter<crate::tunnel_history::HistoryOp>>> {
        self.history_writer.read_safe().clone()
    }

    /// Wait until every history write submitted so far has been applied (shutdown, tests).
    pub fn flush_history_writes(&self) {
        if let Some(w) = self.history_writer() {
            w.flush();
        }
    }

    /// History writes dropped because the writer was too far behind (0 when inline).
    pub fn history_writes_dropped(&self) -> u64 {
        self.history_writer().map_or(0, |w| w.dropped())
    }

    /// #776: install the session history store (once, at boot). Every open/close/
    /// flush call is a no-op until this runs.
    pub fn set_tunnel_history(&self, history: std::sync::Arc<crate::tunnel_history::SqliteTunnelHistory>) {
        *self.tunnel_history.write_safe() = Some(history);
    }

    /// #776: the configured session history, if any.
    pub fn tunnel_history(&self) -> Option<std::sync::Arc<crate::tunnel_history::SqliteTunnelHistory>> {
        self.tunnel_history.read_safe().clone()
    }

    /// #776: distinct routing tokens currently held in the in-memory timing/byte
    /// maps (`last_seen` is their superset: `note_connected` and `note_relay` both
    /// write it) -- the `ct_edge_tunnel_history_tracked_tokens` gauge, so an operator
    /// can see the eviction actually bounding the maps.
    pub fn tunnel_history_tracked_tokens(&self) -> usize {
        self.last_seen.lock_safe().len()
    }

    /// #776: write `token`'s byte delta since the last flush into its open session
    /// row and record the new high-water mark. A delta with no open row (bytes
    /// relayed between sessions) is dropped, not carried into the next session --
    /// it belongs to no streak. On a store error nothing is marked flushed, so the
    /// delta is retried next round. Returns whether a row was written.
    fn flush_token_bytes(
        &self,
        history: &crate::tunnel_history::SqliteTunnelHistory,
        token: &RoutingToken,
        now: u64,
    ) -> bool {
        let Some((cur_in, cur_out)) = self.tunnel_bytes.lock_safe().get(token).copied() else {
            return false;
        };
        let (flushed_in, flushed_out) = self.flushed_bytes.lock_safe().get(token).copied().unwrap_or((0, 0));
        let (delta_in, delta_out) = (cur_in.saturating_sub(flushed_in), cur_out.saturating_sub(flushed_out));
        if delta_in == 0 && delta_out == 0 {
            return false;
        }
        if self.unrecorded.lock_safe().contains(token) {
            return false; // no row to add to: its open was refused
        }
        let hex = crate::tunnel_history::routing_token_hex(token);
        if let Some(w) = self.history_writer() {
            // Queued in order ahead of any later close of the same row. Marked flushed only
            // when accepted, so a dropped delta is retried next round.
            let queued = w.submit(crate::tunnel_history::HistoryOp::Bytes {
                token_hex: hex,
                delta_in,
                delta_out,
                now: now as i64,
            });
            if queued {
                self.flushed_bytes.lock_safe().insert(token.clone(), (cur_in, cur_out));
            }
            return queued;
        }
        match history.add_session_bytes(&hex, delta_in, delta_out, now as i64) {
            Ok(written) => {
                self.flushed_bytes.lock_safe().insert(token.clone(), (cur_in, cur_out));
                written
            }
            Err(e) => {
                eprintln!("ct-edge: tunnel history: byte flush failed: {e} (#776)");
                false
            }
        }
    }

    /// #776: final byte flush, then close `token`'s open session row with `reason`
    /// (`"registration-closed"` / `"removed"` / `"revoked"`). Called from the two
    /// teardown paths that clear `connected_since` -- and only those, so the row's
    /// lifetime is exactly the in-memory streak's.
    fn close_tunnel_session(&self, token: &RoutingToken, reason: &str) {
        let Some(history) = self.tunnel_history() else { return };
        let now = Self::wall_now();
        self.flush_token_bytes(&history, token, now);
        let hex = crate::tunnel_history::routing_token_hex(token);
        if let Some(w) = self.history_writer() {
            if self.unrecorded.lock_safe().remove(token) {
                return; // its open was refused: nothing to close
            }
            w.submit(crate::tunnel_history::HistoryOp::Close { token_hex: hex, now: now as i64, reason: reason.to_string() });
            return;
        }
        if let Err(e) = history.close_session(&hex, now as i64, reason) {
            eprintln!("ct-edge: tunnel history: failed to close a session row: {e} (#776)");
        }
    }

    /// #776: one round of the flush loop (`tunnel_history::run_tunnel_history_flush_loop`),
    /// with `now` injected so the eviction age is testable. Returns
    /// `(tokens whose byte delta was written, tokens evicted)`.
    ///
    /// 1. For every token in `tunnel_bytes`, write the delta since the last flush into
    ///    its open session row (see [`flush_token_bytes`](Self::flush_token_bytes)).
    /// 2. Evict from `tunnel_bytes`/`last_seen`/`connected_since`/`flushed_bytes` every
    ///    token with NO live registration on either transport whose last activity is
    ///    at least `idle_evict_secs` old. Until #776 these maps never evicted (see
    ///    `tunnel_bytes`'s own doc for the original cumulative-forever intent) -- the
    ///    durable row now carries that history, so the in-memory entry can go. A token
    ///    with a live registration is never evicted, however stale its timestamps look.
    ///    If an evicted token still has an open session row (a fallback-only tunnel
    ///    whose parks were all reaped -- nothing clears `connected_since` on that path,
    ///    a pre-existing gap), the row is closed at its `last_seen` with reason
    ///    `"idle-evicted"`, so it cannot count as uptime forever.
    ///
    /// No-op (besides returning zeros) when no history store is configured: without a
    /// durable record, evicting would lose the byte totals the tunnel-status route
    /// reports, so the maps keep today's cumulative-forever behavior.
    ///
    /// The eviction pass holds `registration_lock` (the flush pass does not): without
    /// it, a `register_locked` landing between the "no live registration" check and
    /// the map removal would have its fresh `connected_since` wiped and its just-opened
    /// row closed as idle. Lock order matches the teardown paths (registration lock,
    /// then the store's own mutex), so no cycle. `park_tcp_agent` does not take that
    /// lock, so the same window remains for a fallback park racing the once-a-minute
    /// pass: the park's `note_connected` reopens the row on its next call either way,
    /// and the streak start moves by at most one park cycle -- accepted rather than
    /// serializing every park against the flush loop.
    pub fn flush_tunnel_history(&self, now: u64, idle_evict_secs: u64) -> (usize, usize) {
        let Some(history) = self.tunnel_history() else {
            return (0, 0);
        };
        let tokens_with_bytes: Vec<RoutingToken> = self.tunnel_bytes.lock_safe().keys().cloned().collect();
        let mut flushed = 0usize;
        for token in &tokens_with_bytes {
            if self.flush_token_bytes(&history, token, now) {
                flushed += 1;
            }
        }

        let _guard = self.registration_lock.lock_safe();
        let mut candidates: HashSet<RoutingToken> = self.last_seen.lock_safe().keys().cloned().collect();
        candidates.extend(tokens_with_bytes);
        candidates.extend(self.connected_since.lock_safe().keys().cloned());
        candidates.extend(self.flushed_bytes.lock_safe().keys().cloned());
        let mut evicted = 0usize;
        for token in candidates {
            let seen = self.last_seen.lock_safe().get(&token).copied();
            let idle = seen.is_none_or(|s| now.saturating_sub(s) >= idle_evict_secs);
            if !idle || self.registration_count(&token) > 0 || self.has_tcp_agent(&token) {
                continue;
            }
            let hex = crate::tunnel_history::routing_token_hex(&token);
            if let Some(w) = self.history_writer() {
                // No SQLite under the registration lock: the writer closes the row if one
                // is open (close_session is a no-op otherwise), in order with its other work.
                w.submit(crate::tunnel_history::HistoryOp::Close {
                    token_hex: hex,
                    now: seen.unwrap_or(now) as i64,
                    reason: "idle-evicted".to_string(),
                });
            } else {
                match history.open_session_exists(&hex) {
                Ok(true) => {
                    let closed_at = seen.unwrap_or(now) as i64;
                    if let Err(e) = history.close_session(&hex, closed_at, "idle-evicted") {
                        eprintln!("ct-edge: tunnel history: failed to close an idle session row: {e} (#776)");
                    }
                }
                Ok(false) => {}
                Err(e) => eprintln!("ct-edge: tunnel history: open-row lookup failed during eviction: {e} (#776)"),
                }
            }
            self.tunnel_bytes.lock_safe().remove(&token);
            self.last_seen.lock_safe().remove(&token);
            self.connected_since.lock_safe().remove(&token);
            self.flushed_bytes.lock_safe().remove(&token);
            self.established.lock_safe().remove(&token);
            self.unrecorded.lock_safe().remove(&token);
            evicted += 1;
        }
        (flushed, evicted)
    }

    /// Current wall-clock time in Unix seconds, `0` on a clock error (matches
    /// this codebase's existing `SystemTime::now()` convention, e.g.
    /// `audit_log.rs::now_secs`) -- used only for the ADR-0025 admin-console
    /// timing fields below, never for anything security-relevant.
    fn wall_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Register the Agent tunnel and record its Edge-observed peer candidate —
    /// the reflexive address a Client will hole-punch toward (M11.1). Returns the
    /// registration id (see [`register`](Self::register)).
    ///
    /// #282: the whole function now holds `registration_lock` (see its doc),
    /// which fully closes the original race this comment used to only narrow --
    /// a concurrent `remove_registration` for the same token cannot interleave
    /// with this at all anymore, so the `agents`-before-`candidates` insert
    /// order documented here is now belt-and-suspenders, not the only guard.
    pub fn register_with_candidate(
        &self,
        token: RoutingToken,
        handle: H,
        candidate: SocketAddr,
    ) -> u64 {
        let _guard = self.registration_lock.lock_safe();
        let id = self.register_locked(token.clone(), handle);
        self.candidates.write_safe().insert(token, candidate);
        id
    }

    /// The Agent's Edge-observed peer candidate for `token`, if recorded.
    pub fn candidate(&self, token: &RoutingToken) -> Option<SocketAddr> {
        self.candidates.read_safe().get(token).copied()
    }

    /// Route `token` to a live Agent tunnel handle, if any. Returns the **most
    /// recently registered** Agent, so a reconnecting Agent is preferred over its
    /// own dying registration and, with redundant Agents (#8), the newest serves
    /// (the next takes over on its drop).
    pub fn route(&self, token: &RoutingToken) -> Option<H> {
        self.agents
            .read_safe()
            .get(token)
            .and_then(|v| v.last().map(|(_, h)| h.clone()))
    }

    /// All live Agent handles for `token`, **most-recently-registered first** —
    /// the failover order for the relay: try the newest, fall back to older ones
    /// if its `open_bi()` fails (#8 R2, covers the dead-but-not-yet-evicted race).
    pub fn routes(&self, token: &RoutingToken) -> Vec<H> {
        self.agents.read_safe().get(token).map_or_else(Vec::new, |v| {
            v.iter().rev().map(|(_, h)| h.clone()).collect()
        })
    }

    /// Number of redundant Agent registrations currently serving `token` (#8).
    pub fn registration_count(&self, token: &RoutingToken) -> usize {
        self.agents.read_safe().get(token).map_or(0, Vec::len)
    }

    /// Is `token` currently connected (at least one live Agent registration)?
    /// The per-tunnel counterpart to [`active_tunnels`](Self::active_tunnels)'s
    /// fleet-wide gauge -- monitoring-feature v1 (operator decision, 2026-08-01):
    /// "connected or not" is the first piece of per-tunnel status surfaced to a
    /// tunnel's own owner (and, via the admin API, to the operator for any
    /// tunnel) -- see `crates/edge/src/admin.rs`'s `tunnel_status` route. Pure
    /// read of already-tracked state, no new bookkeeping.
    pub fn tunnel_status(&self, token: &RoutingToken) -> bool {
        self.registration_count(token) > 0
    }

    /// Distinct routing tokens with at least one live Agent — the number of
    /// tunnels the Edge is currently serving (observability gauge, #10).
    ///
    /// #359: was an O(n) scan over `agents` on every call (real cost on a
    /// frequently-scraped `/metrics` endpoint, competing with the routing hot
    /// path for the same lock). Now a lock-free O(1) read of a gauge
    /// maintained incrementally by every real mutation of `agents` --
    /// [`register_locked`](Self::register_locked)/[`remove_registration`]/[`remove`].
    pub fn active_tunnels(&self) -> usize {
        self.active_tunnels_gauge.load(Ordering::Relaxed) as usize
    }

    /// Total live Agent registrations across all tokens — redundant Agents (#8)
    /// counted separately (observability gauge, #10).
    ///
    /// #359: same lock-free O(1) gauge read as [`active_tunnels`](Self::active_tunnels),
    /// same reason.
    pub fn total_registrations(&self) -> usize {
        self.total_registrations_gauge.load(Ordering::Relaxed) as usize
    }

    /// Evict exactly the registration `id` for `token` — an Agent whose
    /// connection dropped — leaving any other redundant Agents in place (#8).
    /// The token's candidate/direct entries are cleared only when the **last**
    /// Agent for the token is gone.
    ///
    /// #282 follow-up: this now holds `registration_lock` for its entire body
    /// (see that field's doc), so a concurrent `register_with_candidate`/
    /// `register_host` for this token cannot interleave with the check-then-wipe
    /// below at all -- not narrowed, closed. The original per-map re-check this
    /// comment used to describe is gone: with the coarse lock held throughout,
    /// `agents` cannot change between the emptiness check and the wipe, so
    /// re-reading it added nothing once the lock spans both.
    pub fn remove_registration(&self, token: &RoutingToken, id: u64) {
        let _guard = self.registration_lock.lock_safe();
        // AUF-20261011-049 (B1): the pin map's proven set is keyed by
        // registration id, so a registration that is gone must not keep its
        // tunnel looking proven. Done before `agents` is locked, so the pin
        // map is never taken underneath that write guard. The pin itself
        // survives one Agent's disconnect -- only the full teardown in
        // `remove_locked` clears it.
        if let Some(pin) = self.agent_pins.lock_safe().get_mut(token) {
            pin.proven_ids.remove(&id);
        }
        let mut agents = self.agents.write_safe();
        let Some(v) = agents.get_mut(token) else {
            return;
        };
        let before = v.len();
        v.retain(|(rid, _)| *rid != id);
        let removed = before - v.len();
        // #359: keep the incremental gauges in lockstep with the real removal
        // below, not just the map -- `removed` is 0 if `id` wasn't actually
        // present (a no-op retain), which must not decrement anything.
        self.total_registrations_gauge.fetch_sub(removed as u64, Ordering::Relaxed);
        if !v.is_empty() {
            return;
        }
        if removed > 0 {
            self.active_tunnels_gauge.fetch_sub(1, Ordering::Relaxed);
        }
        agents.remove(token);
        drop(agents);
        self.candidates.write_safe().remove(token);
        self.direct.write_safe().remove(token);
        // The QUIC side is gone — drop its hostname routes too (#23 BP4a), UNLESS
        // a live TCP-fallback registration for this same token still exists (#661,
        // found live via a real field trial: a token's hostname binding can be
        // served by either transport, and this function only ever looks at the
        // QUIC 'agents' map going empty. Clearing routes unconditionally here
        // wiped a perfectly healthy TCP-fallback-only tunnel's real, working
        // routing the moment an UNRELATED QUIC registration for the same token
        // (e.g. a stale reprobe connection finally detected as dead) reached
        // zero -- with nothing to automatically re-populate it until some other
        // event happened to trigger a fresh register_host call, stranding real
        // traffic for anywhere from tens of seconds to minutes with no error
        // logged that pointed at the actual cause.
        if !self.has_tcp_agent(token) {
            self.clear_hosts_for(token);
            // ADR-0025 Decision 6: same #661 reasoning as the hostname-route clear
            // just above -- the QUIC side alone going empty is not "disconnected"
            // while a TCP-fallback registration for the same token is still live,
            // so `connected_since` (which "uptime" is computed from) must not be
            // cleared out from under a tunnel that is still actually serving.
            self.note_established_if_long(token);
            self.connected_since.lock_safe().remove(token);
            self.close_tunnel_session(token, "registration-closed");
        }
    }

    /// Remove **all** Agent tunnels (and candidate + direct + tcp) for `token` —
    /// a full teardown, regardless of how many redundant Agents serve it.
    /// Holds `registration_lock` for the same #282 reason as
    /// [`remove_registration`](Self::remove_registration).
    pub fn remove(&self, token: &RoutingToken) {
        let _guard = self.registration_lock.lock_safe();
        self.remove_locked(token, "removed");
    }

    /// Shared by [`remove`](Self::remove) and [`revoke_token`](Self::revoke_token)
    /// -- assumes `registration_lock` is already held by the caller (it is NOT
    /// reentrant, so this must never call back into `remove`). `reason` is what
    /// the token's session-history row records (#776): `"removed"` / `"revoked"`.
    fn remove_locked(&self, token: &RoutingToken, reason: &str) {
        // #359: unlike remove_registration's single-id retain, this always
        // drops the token's *entire* entry -- gauges move by however many
        // registrations it actually held, not by a flat 1, and only if it
        // was ever inserted (registration_count() > 0 -> a real, non-empty
        // entry, matching register_locked's own invariant that an entry is
        // never left empty in the map).
        if let Some(v) = self.agents.write_safe().remove(token) {
            if !v.is_empty() {
                self.active_tunnels_gauge.fetch_sub(1, Ordering::Relaxed);
                self.total_registrations_gauge.fetch_sub(v.len() as u64, Ordering::Relaxed);
            }
        }
        self.candidates.write_safe().remove(token);
        self.direct.write_safe().remove(token);
        self.tcp_agents.lock_safe().remove(token);
        // AUF-20261011-049 (B1): a full teardown drops the key pin too -- the
        // tunnel is gone, and the next Agent's binding pins it afresh.
        self.agent_pins.lock_safe().remove(token);
        self.clear_hosts_for(token);
        // ADR-0025 Decision 6: unlike `remove_registration`, this always tears
        // down BOTH transports (the `tcp_agents.remove` above), so unlike that
        // function this needs no #661 has_tcp_agent guard -- it is unconditionally
        // a full disconnect.
        self.note_established_if_long(token);
        self.connected_since.lock_safe().remove(token);
        self.close_tunnel_session(token, reason);
    }

    /// Revoke `token` (#27 RB3): tear down its live registrations and any hostname
    /// mappings, and mark it so a reconnecting Agent cannot re-register it. This
    /// is what makes a customer's "revoke" actually stop the tunnel — without the
    /// revoked set, the Agent's reconnect loop would simply register again.
    pub fn revoke_token(&self, token: &RoutingToken) {
        // #421: hold registration_lock across BOTH the revoked-insert and the
        // teardown -- otherwise a concurrent register call could read
        // `is_revoked() == false` before the insert below, then complete its
        // own (separately locked) registration AFTER this function's teardown
        // has already run, leaving the token both revoked and registered,
        // permanently (nothing else ever sweeps it again). See
        // `register_with_candidate_unless_revoked`'s own doc for the
        // registration-side half of this fix.
        let _guard = self.registration_lock.lock_safe();
        self.revoked.write_safe().insert(token.clone());
        self.remove_locked(token, "revoked"); // also clears the token's hostname routes (#23 BP4a)
        // #554: wake every live relay so it can re-check its own token and cut itself.
        // Dropping the registration above only stops NEW connections; an already-spliced
        // `copy_bidirectional` consults nothing and would keep carrying traffic for a
        // tunnel the customer just revoked -- measured, not assumed.
        self.revocation_tick.send_modify(|n| *n += 1);
        // #281: also drop any host_auth grant(s) for this token, so a revoked
        // token can never re-authorize a hostname bind on a later reconnect --
        // clear_hosts_for (inside remove_locked()) only wipes the *active*
        // routing table, not the separate, otherwise-permanent authorization
        // grant.
        self.clear_host_auth_for(token);
        // #779: a revoked token's access policy must not linger either -- the map is
        // keyed by token and nothing else would ever sweep it.
        self.access_policies.write_safe().remove(token);
    }

    /// Whether `token` has been revoked (#27 RB3).
    pub fn is_revoked(&self, token: &RoutingToken) -> bool {
        self.revoked.read_safe().contains(token)
    }

    /// Seed the revoked set from the control plane's durable record (#327
    /// boot-time replay) — unlike [`revoke_token`](Self::revoke_token), this
    /// never calls [`remove`](Self::remove): at boot nothing is registered
    /// yet, so there's nothing to tear down, only the future re-registration
    /// to refuse.
    pub fn seed_revoked_tokens(&self, tokens: impl IntoIterator<Item = RoutingToken>) {
        let mut set = self.revoked.write_safe();
        set.extend(tokens);
    }

    /// Configure the shared admin secret that authenticates the `'R'` revoke op
    /// (#27 RB3). Set from `CT_EDGE_ADMIN_TOKEN` at startup.
    pub fn set_admin_token(&self, token: [u8; 32]) {
        *self.admin_token.lock_safe() = Some(token);
    }

    /// Configure the previous admin secret (#862), set from `CT_EDGE_ADMIN_TOKEN_PREVIOUS`
    /// at startup. It is accepted by [`Self::admin_revoke_ok`] and by nothing that sends.
    pub fn set_admin_token_previous(&self, token: [u8; 32]) {
        *self.admin_token_previous.lock_safe() = Some(token);
    }

    /// Configure the durable connection-source audit log (#603). `None` (the
    /// default) leaves every accept path's audit-log call a no-op -- set from
    /// `CT_EDGE_AUDIT_LOG_PATH` at startup once step 6 wires it.
    pub fn set_audit_log(&self, log: std::sync::Arc<crate::audit_log::SqliteAuditLog>) {
        *self.audit_log.lock_safe() = Some(log);
    }

    /// Arm the client-address frame toward the control plane's upstreams (once, at start).
    pub fn set_client_addr_emit(&self, emit: std::sync::Arc<crate::client_addr::ClientAddrEmit>) {
        let _ = self.client_addr_emit.set(emit);
    }

    /// Restrict hostnames to source networks (once, at start).
    pub fn set_source_allow(&self, allow: crate::source_allow::SourceAllow) {
        let _ = self.source_allow.set(allow);
    }

    /// Whether a browser connection for `host` from `source` may be relayed (`None`: the leg
    /// does not know the client's address).
    pub fn source_admitted(&self, host: &str, source: Option<std::net::IpAddr>) -> bool {
        self.source_allow.get().is_none_or(|a| a.admits(host, source))
    }

    /// The client-address frame writer, when the operator turned the feature on.
    pub fn client_addr_emit(&self) -> Option<&std::sync::Arc<crate::client_addr::ClientAddrEmit>> {
        self.client_addr_emit.get()
    }

    /// The configured audit log, if any (#603).
    pub fn audit_log(&self) -> Option<std::sync::Arc<crate::audit_log::SqliteAuditLog>> {
        self.audit_log.lock_safe().clone()
    }

    /// Constant-time check that `auth` matches the configured admin secret, or -- during a
    /// rotation (#862) -- the verify-only previous one. Both comparisons always run, so
    /// timing does not reveal which of the two matched. Always `false` when no admin token
    /// is configured (revocation disabled), whatever the previous slot holds.
    pub fn admin_revoke_ok(&self, auth: &[u8; 32]) -> bool {
        let Some(expected) = *self.admin_token.lock_safe() else {
            return false;
        };
        let by_current = ct_common::ct::eq(auth, &expected);
        let by_previous = match *self.admin_token_previous.lock_safe() {
            Some(prev) => ct_common::ct::eq(auth, &prev),
            None => false,
        };
        by_current | by_previous
    }

    /// Register an Agent tunnel unless its token has been revoked (#27 RB3).
    /// Returns the registration id, or `None` if the token is revoked — the
    /// registration path the serve loop uses so a revoked token stays down even
    /// as its Agent keeps reconnecting.
    ///
    /// #421: checked and registered under ONE `registration_lock` hold, not a
    /// separate `is_revoked` read followed by a separately-locked `register`
    /// call — see [`register_with_candidate_unless_revoked`]'s doc for the
    /// exact TOCTOU that split shape allowed.
    pub fn register_unless_revoked(&self, token: RoutingToken, handle: H) -> Option<u64> {
        let _guard = self.registration_lock.lock_safe();
        if self.is_revoked(&token) {
            return None;
        }
        Some(self.register_locked(token, handle))
    }

    /// [`register_with_candidate`], but atomically refuses a revoked token
    /// (#411, #421): holds `registration_lock` across the revocation check AND
    /// the register itself, so a concurrent [`revoke_token`](Self::revoke_token)
    /// can't complete inside the gap between a separate check and a separate
    /// register call. Before this, `is_revoked` and the register were two
    /// independent lock acquisitions — a revoke that ran entirely between them
    /// left the token both revoked and registered, permanently (nothing else
    /// ever sweeps it again, since `revoke_token`'s own teardown had already
    /// run). Proved with a real multi-threaded stress test
    /// (`revoke_and_register_race_never_leaves_a_revoked_token_registered_421`),
    /// not just that the functions look right in isolation.
    pub fn register_with_candidate_unless_revoked(
        &self,
        token: RoutingToken,
        handle: H,
        candidate: SocketAddr,
    ) -> Option<u64> {
        let _guard = self.registration_lock.lock_safe();
        if self.is_revoked(&token) {
            return None;
        }
        let id = self.register_locked(token.clone(), handle);
        self.candidates.write_safe().insert(token, candidate);
        Some(id)
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (B1) --
    /// [`register_with_candidate_unless_revoked`](Self::register_with_candidate_unless_revoked)
    /// with the agent-key check in front of it. `proof` is the ALREADY verified
    /// binding (`Some`) or nothing at all (`None`, every Agent in the field at
    /// rc.2 / 0.7.39). Returns the registration id and the handles of the
    /// registrations that a repin removed -- **the caller closes them**, this
    /// function never touches a connection.
    ///
    /// Rules: revoke as before. Proven and no pin -> pin it. Proven, same key
    /// -> admit and move `issued_at` forward. Proven, different key, strictly
    /// newer -> repin, remove the entries of the old key and the unproven ones
    /// and hand them back (N10). Proven, different key, not newer ->
    /// `foreign_key` (`stale_binding` if older than the pin): refused on
    /// `Enforce`, admitted and counted on `Log` with the pin unchanged.
    /// Unproven -> refused on `Enforce`, admitted and counted on `Log`.
    ///
    /// LOG-NEUTRAL: in `Log` admission and the order inside `agents` are
    /// exactly `register_with_candidate_unless_revoked`'s -- a proven
    /// registration does NOT outrank an unproven one (H1 deliberately left
    /// out, the console decides after M3). The single exception is the repin by
    /// a strictly newer proven binding, which no Agent in the field can reach.
    ///
    /// BESTAND JE REGISTRIERUNG (N13): `registration_lock` is global per Edge,
    /// and `register_locked` -> [`note_connected`](Self::note_connected) ->
    /// `tunnel_history.open_session` runs SQLite per registration underneath
    /// it. That is taken as-is until measurement M3 (slice 8). Everything this
    /// slice adds under the lock is HashMap work; the cryptography runs before
    /// the call. No new lock.
    pub fn register_with_candidate_checked(
        &self,
        token: RoutingToken,
        handle: H,
        candidate: SocketAddr,
        mode: AgentKeyMode,
        proof: Option<ProvenKey>,
        remote: Option<std::net::IpAddr>,
    ) -> Result<(u64, Vec<H>), AgentKeyReason> {
        self.register_checked_inner(token, handle, candidate, mode, proof, None, remote)
    }

    /// scimbe/ct-agent#524: a registration whose proof FAILED (`failed`: why). In `Log` mode it is
    /// admitted like any unproven one and counted under the real reason, so that putting proofs in
    /// front of tunnels never costs one a registration (an unknown issuer, a stale binding, a bad
    /// signature, a missing issuer key all keep working until `Enforce`); in `Enforce` it is refused.
    pub fn register_with_failed_proof(
        &self,
        token: RoutingToken,
        handle: H,
        candidate: SocketAddr,
        mode: AgentKeyMode,
        failed: AgentKeyReason,
        remote: Option<std::net::IpAddr>,
    ) -> Result<(u64, Vec<H>), AgentKeyReason> {
        self.register_checked_inner(token, handle, candidate, mode, None, Some(failed), remote)
    }

    #[allow(clippy::too_many_arguments)]
    fn register_checked_inner(
        &self,
        token: RoutingToken,
        handle: H,
        candidate: SocketAddr,
        mode: AgentKeyMode,
        proof: Option<ProvenKey>,
        failed: Option<AgentKeyReason>,
        remote: Option<std::net::IpAddr>,
    ) -> Result<(u64, Vec<H>), AgentKeyReason> {
        // Taken exactly once, like `register_with_candidate_unless_revoked`.
        let _guard = self.registration_lock.lock_safe();
        let mode = self.agent_key_mode_locked(&token, mode);
        if self.is_revoked(&token) {
            return Err(AgentKeyReason::Revoked);
        }
        let refusing = mode == AgentKeyMode::Enforce;
        let action = if refusing {
            AgentKeyAction::Refused
        } else {
            AgentKeyAction::Admitted
        };
        let mut removed: Vec<H> = Vec::new();
        let mut proves_pin = false;
        match proof.as_ref() {
            Some(p) => match self.pin_proven_locked(&token, p) {
                PinOutcome::Accepted => proves_pin = true,
                PinOutcome::Repinned => {
                    proves_pin = true;
                    removed = self.take_registrations_locked(&token);
                    // The replaced key's TCP parks go too; one proven with the key now pinned stays.
                    self.drop_tcp_parks_locked(&token, |parked| parked.as_ref().is_some_and(|k| k.key == p.key));
                    self.note_agent_key_violation(
                        &token,
                        AgentKeyReason::ForeignKey,
                        AgentKeyAction::Repinned,
                        mode,
                        remote,
                    );
                }
                PinOutcome::Rejected(reason) => {
                    self.note_agent_key_violation(&token, reason, action, mode, remote);
                    if refusing {
                        return Err(reason);
                    }
                }
            },
            None => {
                let reason = failed.unwrap_or_else(|| self.unproven_reason_locked(&token));
                self.note_agent_key_violation(&token, reason, action, mode, remote);
                if refusing {
                    return Err(reason);
                }
            }
        }
        // #1187 (1): this proof just made the tunnel `Enforce` under
        // `CT_EDGE_AGENT_KEY_ENFORCE_PROVEN` -- the unproven holders admitted
        // while it was on `Log` go now, exactly like a switch by policy.
        if proves_pin
            && mode == AgentKeyMode::Log
            && self.agent_key_mode_for(&token) == AgentKeyMode::Enforce
        {
            removed.extend(self.enforce_tunnel_locked(&token));
        }
        if self.duplicate_holder_locked(&token, candidate) {
            self.note_agent_key_violation(
                &token,
                AgentKeyReason::DuplicateHolder,
                AgentKeyAction::Admitted,
                mode,
                remote,
            );
        }
        let id = self.register_locked(token.clone(), handle);
        self.candidates
            .write_safe()
            .insert(token.clone(), candidate);
        if proves_pin {
            self.agent_pins
                .lock_safe()
                .entry(token.clone())
                .or_default()
                .proven_ids
                .insert(id);
            self.note_agent_key_proven(&token);
        }
        Ok((id, removed))
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N10) --
    /// what a proven binding does to `token`'s pin. Only HashMap work;
    /// `registration_lock` is assumed held by the caller.
    fn pin_proven_locked(&self, token: &RoutingToken, proof: &ProvenKey) -> PinOutcome {
        // scimbe/ct-agent#524: a binding issued at or before the owner's reset (the floor is the
        // second of the reset; the control plane issues above it) never pins anything.
        let floor = self.agent_key_floor_for(token);
        if floor > 0 && proof.issued_at <= floor {
            return PinOutcome::Rejected(AgentKeyReason::StaleBinding);
        }
        let mut pins = self.agent_pins.lock_safe();
        let entry = pins.entry(token.clone()).or_default();
        let Some(current) = entry.pin.clone() else {
            entry.pin = Some(proof.clone());
            return PinOutcome::Accepted;
        };
        if current.key == proof.key {
            if proof.issued_at > current.issued_at {
                entry.pin = Some(proof.clone());
            }
            return PinOutcome::Accepted;
        }
        if proof.issued_at > current.issued_at {
            entry.pin = Some(proof.clone());
            // Nothing is proven for the NEW pin yet -- the registration that
            // carried it is admitted (and recorded) by the caller.
            entry.proven_ids.clear();
            return PinOutcome::Repinned;
        }
        if proof.issued_at < current.issued_at {
            PinOutcome::Rejected(AgentKeyReason::StaleBinding)
        } else {
            PinOutcome::Rejected(AgentKeyReason::ForeignKey)
        }
    }

    /// CADS-Tunnel#1187 (1): is `token` still held by a live registration
    /// whose source address differs from `candidate`'s? The last stored
    /// candidate is the newest live holder's address. Same IP, other port is
    /// the tolerated reconnect overlap (#8), not a second host.
    /// `registration_lock` is assumed held.
    fn duplicate_holder_locked(&self, token: &RoutingToken, candidate: SocketAddr) -> bool {
        let live = self
            .agents
            .read_safe()
            .get(token)
            .is_some_and(|v| !v.is_empty());
        if !live {
            return false;
        }
        self.candidates
            .read_safe()
            .get(token)
            .is_some_and(|prev| prev.ip().to_canonical() != candidate.ip().to_canonical())
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (B2) --
    /// which unproven shape `token` currently has: alone, next to a live
    /// proven registration, or next to only unproven ones (the tolerated
    /// reconnect overlap of #8).
    fn unproven_reason_locked(&self, token: &RoutingToken) -> AgentKeyReason {
        let live: Vec<u64> = self
            .agents
            .read_safe()
            .get(token)
            .map_or_else(Vec::new, |v| v.iter().map(|(id, _)| *id).collect());
        if live.is_empty() {
            return AgentKeyReason::Unproven;
        }
        let beside_proven = self
            .agent_pins
            .lock_safe()
            .get(token)
            .is_some_and(|pin| live.iter().any(|id| pin.proven_ids.contains(id)));
        if beside_proven {
            AgentKeyReason::UnprovenBesideProven
        } else {
            AgentKeyReason::SecondUnproven
        }
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N10) --
    /// drop every live registration of `token` and hand the handles back for
    /// the caller to close. `registration_lock` is assumed held, so this must
    /// never call [`remove_registration`](Self::remove_registration), which
    /// takes that lock itself (it is NOT reentrant). Unlike that function this
    /// leaves candidates, hostname routes and the TCP pool alone: the
    /// repinning registration takes the tunnel over in the same breath.
    fn take_registrations_locked(&self, token: &RoutingToken) -> Vec<H> {
        let Some(v) = self.agents.write_safe().remove(token) else {
            return Vec::new();
        };
        if v.is_empty() {
            return Vec::new();
        }
        self.active_tunnels_gauge.fetch_sub(1, Ordering::Relaxed);
        self.total_registrations_gauge
            .fetch_sub(v.len() as u64, Ordering::Relaxed);
        v.into_iter().map(|(_, handle)| handle).collect()
    }

    /// Drop the TCP-fallback parks of `token` that `keep` does not want (registration_lock held),
    /// as [`enforce_tunnel_locked`](Self::enforce_tunnel_locked) drops the whole pool: the Agent's
    /// wait ends and it registers again. A park of the key now in force is what `keep` is for --
    /// a replaced or reset key takes only its own parks with it. Returns how many went.
    fn drop_tcp_parks_locked(&self, token: &RoutingToken, keep: impl Fn(&Option<ProvenKey>) -> bool) -> usize {
        let mut pool = self.tcp_agents.lock_safe();
        let Some(queue) = pool.get_mut(token) else { return 0 };
        let before = queue.len();
        queue.retain(|park| keep(&park.proof));
        let gone = before - queue.len();
        if queue.is_empty() {
            pool.remove(token);
        }
        drop(pool);
        for _ in 0..gone {
            saturating_dec(&self.tcp_parked_gauge);
        }
        gone
    }

    /// [`park_tcp_agent`], but atomically refuses a revoked token (#411): the
    /// TCP-fallback registration path previously had no revocation check at
    /// all, so a revoked token could still be queued as a waiting agent
    /// forever. Holds `registration_lock` across the check for the same reason
    /// as [`register_with_candidate_unless_revoked`].
    pub fn park_tcp_agent_unless_revoked(
        &self,
        token: RoutingToken,
    ) -> Option<oneshot::Receiver<BoxedStream>> {
        let _guard = self.registration_lock.lock_safe();
        if self.is_revoked(&token) {
            return None;
        }
        // #510: delegate to `park_tcp_agent` so this (the production 'A'/'K'
        // path) counts `tcp_parks`/`tcp_parked_gauge` exactly like the plain
        // path -- it used to skip both while `deliver_to_tcp_agent` always
        // decremented, wrapping the gauge to u64::MAX on first delivery.
        Some(self.park_tcp_agent(token))
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N3/N8) --
    /// [`park_tcp_agent_unless_revoked`](Self::park_tcp_agent_unless_revoked)
    /// for every park site, with the agent-key check in front. `None` means
    /// revoked OR refused by `Enforce`, so the call sites in `serve.rs` keep
    /// testing exactly one `Option`.
    ///
    /// The TCP fallback registration WITHOUT a proof (roles `'A'`/`'K'`/`'B'`/`'L'`/`'F'`, as every agent
    /// before role `'P'` sends them): on `Enforce` the park is refused as
    /// `unproven_tcp` and nothing is queued; on `Log` it is parked as it is
    /// today and counted. EVERY TCP park counts as `unproven_tcp`, including
    /// one from an Agent that has already proven itself over QUIC on the same
    /// tunnel (B4) -- which is why a tunnel that still uses the fallback never
    /// reaches [`agent_key_ready_for_enforce`](Self::agent_key_ready_for_enforce).
    pub fn park_tcp_agent_checked(
        &self,
        token: RoutingToken,
        mode: AgentKeyMode,
        remote: Option<std::net::IpAddr>,
    ) -> Option<oneshot::Receiver<BoxedStream>> {
        let _guard = self.registration_lock.lock_safe();
        let mode = self.agent_key_mode_locked(&token, mode);
        if self.is_revoked(&token) {
            return None;
        }
        let refusing = mode == AgentKeyMode::Enforce;
        self.note_agent_key_violation(
            &token,
            AgentKeyReason::UnprovenTcp,
            if refusing {
                AgentKeyAction::Refused
            } else {
                AgentKeyAction::Admitted
            },
            mode,
            remote,
        );
        if refusing {
            return None;
        }
        Some(self.park_tcp_agent(token))
    }

    /// scimbe/ct-agent#524: [`park_tcp_agent_checked`](Self::park_tcp_agent_checked) for a TCP
    /// fallback registration that CARRIED a proof (role `'P'`, made over that connection's TLS
    /// exporter value). `outcome` is what the proof came to: a verified key, or the reason it
    /// failed. The same rules as a QUIC registration (`register_checked_inner`): a verified key is
    /// pinned or checked against the pin (a different, newer key repins and hands back the QUIC
    /// registrations of the old one for the caller to close); a key that does not fit the pin, or a
    /// proof that failed, is counted under its real reason and refused on `Enforce`, admitted on
    /// `Log`. A proven park is NOT an `unproven_tcp` observation. Returns the park (if any) and
    /// the handles a repin removed.
    pub fn park_tcp_agent_proven(
        &self,
        token: RoutingToken,
        mode: AgentKeyMode,
        outcome: Result<ProvenKey, AgentKeyReason>,
        remote: Option<std::net::IpAddr>,
    ) -> (Option<oneshot::Receiver<BoxedStream>>, Vec<H>) {
        let _guard = self.registration_lock.lock_safe();
        let mode = self.agent_key_mode_locked(&token, mode);
        if self.is_revoked(&token) {
            return (None, Vec::new());
        }
        let refusing = mode == AgentKeyMode::Enforce;
        let action = if refusing { AgentKeyAction::Refused } else { AgentKeyAction::Admitted };
        let mut removed: Vec<H> = Vec::new();
        let mut proves_pin = false;
        let outcome_key = outcome.as_ref().ok().cloned();
        match outcome {
            Ok(p) => match self.pin_proven_locked(&token, &p) {
                PinOutcome::Accepted => proves_pin = true,
                PinOutcome::Repinned => {
                    proves_pin = true;
                    removed = self.take_registrations_locked(&token);
                    self.drop_tcp_parks_locked(&token, |parked| parked.as_ref().is_some_and(|k| k.key == p.key));
                    self.note_agent_key_violation(&token, AgentKeyReason::ForeignKey, AgentKeyAction::Repinned, mode, remote);
                }
                PinOutcome::Rejected(reason) => {
                    self.note_agent_key_violation(&token, reason, action, mode, remote);
                    if refusing {
                        return (None, removed);
                    }
                }
            },
            Err(reason) => {
                self.note_agent_key_violation(&token, reason, action, mode, remote);
                if refusing {
                    return (None, removed);
                }
            }
        }
        if proves_pin && mode == AgentKeyMode::Log && self.agent_key_mode_for(&token) == AgentKeyMode::Enforce {
            removed.extend(self.enforce_tunnel_locked(&token));
        }
        let tag = if proves_pin { outcome_key } else { None };
        let parked = self.park_tcp_agent_tagged(token.clone(), tag);
        if proves_pin {
            // What makes a tunnel ready for `Enforce` (the same count a QUIC proof makes).
            self.note_agent_key_proven(&token);
        }
        (Some(parked), removed)
    }

    /// Would [`park_tcp_agent_proven`](Self::park_tcp_agent_proven) refuse this proof on `Enforce`
    /// because of the pin (a stale binding, a key other than the pinned one that is not newer)?
    /// Read-only: the browser-plane roles ask before they bind a hostname and ack, so a refusal is
    /// a `NO` on the wire and not a silent park that never happens.
    pub fn tcp_proof_conflicts_with_pin(&self, token: &RoutingToken, proof: &ProvenKey) -> Option<AgentKeyReason> {
        let floor = self.agent_key_floor_for(token);
        if floor > 0 && proof.issued_at <= floor {
            return Some(AgentKeyReason::StaleBinding);
        }
        let pins = self.agent_pins.lock_safe();
        let current = pins.get(token).and_then(|e| e.pin.clone())?;
        if current.key == proof.key || proof.issued_at > current.issued_at {
            return None;
        }
        Some(if proof.issued_at < current.issued_at { AgentKeyReason::StaleBinding } else { AgentKeyReason::ForeignKey })
    }

    /// trace: AUF-20261011-049 -- the mode a registration is judged by, with
    /// `registration_lock` held. The caller read its mode before taking the
    /// lock (and, for a proving Agent, before a handshake that can take
    /// seconds); a switch to `Enforce` in between has already evicted what was
    /// there and must refuse what arrives late. So `Enforce` in force wins over
    /// a stale `Log`. The other direction is left to the caller: one that read
    /// `Enforce` is refused once and simply reconnects.
    fn agent_key_mode_locked(
        &self,
        token: &RoutingToken,
        read_by_caller: AgentKeyMode,
    ) -> AgentKeyMode {
        if self.agent_key_mode_for(token) == AgentKeyMode::Enforce {
            AgentKeyMode::Enforce
        } else {
            read_by_caller
        }
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N15) --
    /// the mode `token` runs in. `Log` for every tunnel until
    /// [`set_agent_key_policy`](Self::set_agent_key_policy) says otherwise.
    pub fn agent_key_mode_for(&self, token: &RoutingToken) -> AgentKeyMode {
        let hash = agent_key_token_hash(token);
        let by_policy = self.agent_key_policy.lock_safe().mode_for(&hash);
        if by_policy == AgentKeyMode::Enforce {
            return AgentKeyMode::Enforce;
        }
        // #1187 (1): the policy guard is released before the pin map is taken
        // -- never both at once.
        if self.agent_key_enforce_proven.load(Ordering::Relaxed)
            && self
                .agent_pins
                .lock_safe()
                .get(token)
                .is_some_and(|pin| pin.pin.is_some())
        {
            return AgentKeyMode::Enforce;
        }
        AgentKeyMode::Log
    }

    /// CADS-Tunnel#1187 (1): put `CT_EDGE_AGENT_KEY_ENFORCE_PROVEN` in force.
    /// Set once at startup, before the first registration.
    pub fn set_agent_key_enforce_proven(&self, on: bool) {
        self.agent_key_enforce_proven.store(on, Ordering::Relaxed);
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N8) --
    /// the binding issuers the Edge accepts, for the verifying call site.
    pub fn agent_key_issuers(&self) -> Vec<[u8; 32]> {
        let mut all = self.agent_key_policy.lock_safe().issuers.clone();
        for key in self.agent_key_cp_issuers.lock_safe().iter() {
            if !all.contains(key) {
                all.push(*key);
            }
        }
        all
    }

    /// scimbe/ct-agent#524: the issuers the control plane announced (the current key and the
    /// previous one while an issuer rotation is rolling out). Replaces the last announcement.
    pub fn set_agent_key_cp_issuers(&self, issuers: Vec<[u8; 32]>) {
        *self.agent_key_cp_issuers.lock_safe() = issuers;
    }

    /// scimbe/ct-agent#524: put the control plane's per-tunnel binding floors (`sha256(token)` ->
    /// signed floor note) in force. Per tunnel the note with the higher `seq` wins, whatever the
    /// floors say: a replayed or older answer (a control plane restored from an older database
    /// signs lower numbers) lowers nothing, while a deliberate lowering by the operator carries a
    /// higher one. An answer with fewer entries lowers nothing either, and an entry goes only when
    /// its tunnel is gone for good (revoked). The notes are kept as given, signature included: the
    /// control plane believes only its own signatures when they are reported back. A binding
    /// issued at or before its tunnel's floor is refused as `stale_binding`; a registration proven
    /// by a pin at or below the floor is dropped (returned for the caller to close), so a leaked
    /// key stops serving as soon as the owner's reset reaches this Edge.
    pub fn merge_agent_key_floors(&self, floors: HashMap<[u8; 32], FloorNote>) -> Vec<H> {
        let _guard = self.registration_lock.lock_safe();
        // The tunnels whose floor rose with this merge (an owner's reset, an operator's change).
        let mut raised: HashMap<[u8; 32], u64> = HashMap::new();
        {
            let mut held = self.agent_key_floors.lock_safe();
            for (hash, note) in floors {
                let have = held.get(&hash).map(|n| (n.seq, n.floor));
                match have {
                    Some((seq, _)) if seq >= note.seq => {}
                    _ => {
                        if note.floor > have.map_or(0, |(_, f)| f) {
                            raised.insert(hash, note.floor);
                        }
                        held.insert(hash, note);
                    }
                }
            }
            // Gone for good: a revoked token never registers again, its floor is dead weight.
            for token in self.revoked.read_safe().iter() {
                held.remove(&agent_key_token_hash(token));
            }
        }
        // A reset key's TCP parks end with it: those proven by a binding at or below the new floor,
        // and those that proved nothing (a thief's parks in log mode look like this). A park proven
        // by a binding issued after the floor stays.
        if !raised.is_empty() {
            let pooled: Vec<RoutingToken> = self.tcp_agents.lock_safe().keys().cloned().collect();
            for token in pooled {
                if let Some(&floor) = raised.get(&agent_key_token_hash(&token)) {
                    self.drop_tcp_parks_locked(&token, |parked| parked.as_ref().is_some_and(|k| k.issued_at > floor));
                }
            }
        }
        let tokens: Vec<RoutingToken> = self.agent_pins.lock_safe().keys().cloned().collect();
        let mut removed: Vec<H> = Vec::new();
        for token in tokens {
            let floor = self.agent_key_floor_for(&token);
            if floor == 0 {
                continue;
            }
            let stale_ids: HashSet<u64> = {
                let mut pins = self.agent_pins.lock_safe();
                match pins.get_mut(&token) {
                    Some(entry) if entry.pin.as_ref().is_some_and(|p| p.issued_at <= floor) => {
                        entry.pin = None;
                        std::mem::take(&mut entry.proven_ids)
                    }
                    _ => continue,
                }
            };
            let mut agents = self.agents.write_safe();
            let Some(v) = agents.get_mut(&token) else { continue };
            let before = v.len();
            for (id, handle) in std::mem::take(v) {
                if stale_ids.contains(&id) {
                    removed.push(handle);
                } else {
                    v.push((id, handle));
                }
            }
            let evicted = before - v.len();
            self.total_registrations_gauge.fetch_sub(evicted as u64, Ordering::Relaxed);
            if v.is_empty() {
                if evicted > 0 {
                    self.active_tunnels_gauge.fetch_sub(1, Ordering::Relaxed);
                }
                agents.remove(&token);
            }
        }
        removed
    }

    /// The floor of `token`'s tunnel, `0` when the control plane set none.
    pub fn agent_key_floor_for(&self, token: &RoutingToken) -> u64 {
        self.agent_key_floors.lock_safe().get(&agent_key_token_hash(token)).map_or(0, |n| n.floor)
    }

    /// Every floor held, for the state file and for telling the control plane what this Edge knows.
    pub fn agent_key_floors_snapshot(&self) -> Vec<([u8; 32], FloorNote)> {
        self.agent_key_floors.lock_safe().iter().map(|(h, n)| (*h, *n)).collect()
    }

    /// The control plane's database note as last given; kept as given.
    pub fn agent_key_db_note(&self) -> Option<DbNote> {
        *self.agent_key_db.lock_safe()
    }

    /// Take over a database note: a higher counter of the held database replaces it. A note of
    /// ANOTHER database is not taken here (the caller settles that through the pin, see
    /// [`adopt_agent_key_authority`](Self::adopt_agent_key_authority)): it must never clear the
    /// floors on its own.
    pub fn note_agent_key_db(&self, note: DbNote) {
        let mut held = self.agent_key_db.lock_safe();
        match *held {
            Some(have) if have.id != note.id => {}
            Some(have) if have.counter >= note.counter => {}
            _ => *held = Some(note),
        }
    }

    pub fn agent_key_pin(&self) -> Option<AuthorityPin> {
        *self.agent_key_pin.lock_safe()
    }

    /// The note key in force (the pinned one).
    pub fn agent_key_note_key(&self) -> Option<[u8; 32]> {
        self.agent_key_pin().map(|p| p.key)
    }

    /// First contact: remember which database and note key notes are accepted from.
    pub fn pin_agent_key_authority(&self, pin: AuthorityPin) {
        *self.agent_key_pin.lock_safe() = Some(pin);
    }

    /// An operator's decision to accept another database (a control plane rebuilt on purpose):
    /// the pin moves, and the floors and database note of the old one -- which mean nothing to
    /// the new one -- go.
    pub fn adopt_agent_key_authority(&self, pin: AuthorityPin) {
        self.agent_key_floors.lock_safe().clear();
        *self.agent_key_db.lock_safe() = None;
        *self.agent_key_pin.lock_safe() = Some(pin);
    }

    pub fn note_agent_key_authority_refused(&self) {
        self.agent_key_authority_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn agent_key_authority_refused(&self) -> u64 {
        self.agent_key_authority_refused.load(Ordering::Relaxed)
    }

    /// The issuers the control plane announced last (for the state file).
    pub fn agent_key_cp_issuers(&self) -> Vec<[u8; 32]> {
        self.agent_key_cp_issuers.lock_safe().clone()
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (N4) --
    /// put a new policy in force and clean up after it: every tunnel that goes
    /// from `Log` to `Enforce` loses each registration that is not proven for
    /// its pin, and its whole TCP-fallback pool. The removed QUIC handles come
    /// back for the caller to close (this module never owns a connection), and
    /// every removed registration counts one `evicted_on_enforce`.
    ///
    /// Held under `registration_lock` for the whole switch, so a registration
    /// cannot slip in between the mode change and the eviction -- no new lock
    /// (N13): the eviction is HashMap work, exactly like a teardown.
    pub fn set_agent_key_policy(
        &self,
        default: AgentKeyMode,
        enforce_set: HashSet<[u8; 32]>,
        enforce_file: Option<std::path::PathBuf>,
        issuers: Vec<[u8; 32]>,
    ) -> Vec<H> {
        let _guard = self.registration_lock.lock_safe();
        let next = AgentKeyPolicy {
            default,
            enforce_set,
            enforce_file,
            issuers,
        };
        let newly = self.swap_agent_key_policy_locked(next);
        let mut removed: Vec<H> = Vec::new();
        for token in &newly {
            removed.extend(self.enforce_tunnel_locked(token));
        }
        removed
    }

    /// Put `next` in force and report the tunnels that newly run on `Enforce`
    /// -- live QUIC registrations and parked TCP-fallback slots both count.
    /// `registration_lock` is assumed held.
    fn swap_agent_key_policy_locked(&self, next: AgentKeyPolicy) -> Vec<RoutingToken> {
        let mut policy = self.agent_key_policy.lock_safe();
        let mut tokens: Vec<RoutingToken> = self.agents.read_safe().keys().cloned().collect();
        for token in self.tcp_agents.lock_safe().keys() {
            if !tokens.contains(token) {
                tokens.push(token.clone());
            }
        }
        let newly: Vec<RoutingToken> = tokens
            .into_iter()
            .filter(|token| {
                let hash = agent_key_token_hash(token);
                next.mode_for(&hash) == AgentKeyMode::Enforce
                    && policy.mode_for(&hash) == AgentKeyMode::Log
            })
            .collect();
        *policy = next;
        newly
    }

    /// Drop everything unproven on `token` because it just went to `Enforce`:
    /// every registration whose id is not in the tunnel's proven set, plus the
    /// entire TCP-fallback pool (the unproven fallback roles carry no proof, B4; an agent that proves
    /// itself with role `'P'` registers again, proven).
    /// Dropping a parked `oneshot::Sender` ends the Agent's wait on the other
    /// side (`serve.rs:2728-2735` reads that as `TryRecvError::Closed`).
    /// `registration_lock` is assumed held, so this must never call back into
    /// [`remove_registration`](Self::remove_registration), which takes it.
    fn enforce_tunnel_locked(&self, token: &RoutingToken) -> Vec<H> {
        // The pin map is read and released BEFORE `agents` is locked -- one
        // lock order, see `agent_pins`'s doc.
        let proven: HashSet<u64> = self
            .agent_pins
            .lock_safe()
            .get(token)
            .map_or_else(HashSet::new, |pin| pin.proven_ids.clone());
        let mut removed: Vec<H> = Vec::new();
        {
            let mut agents = self.agents.write_safe();
            if let Some(v) = agents.get_mut(token) {
                let before = v.len();
                for (id, handle) in std::mem::take(v) {
                    if proven.contains(&id) {
                        v.push((id, handle));
                    } else {
                        removed.push(handle);
                    }
                }
                let evicted = before - v.len();
                // #359: the gauges move with the real removal, exactly like
                // `remove_registration`'s own correction.
                self.total_registrations_gauge
                    .fetch_sub(evicted as u64, Ordering::Relaxed);
                if v.is_empty() {
                    if evicted > 0 {
                        self.active_tunnels_gauge.fetch_sub(1, Ordering::Relaxed);
                    }
                    agents.remove(token);
                }
            }
        }
        self.tcp_agents.lock_safe().remove(token);
        // Counted per removed registration, and only once every guard above is
        // released: the counter map has its own mutex.
        for _ in 0..removed.len() {
            self.note_agent_key_violation(
                token,
                AgentKeyReason::EvictedOnEnforce,
                AgentKeyAction::Evicted,
                AgentKeyMode::Enforce,
                None,
            );
        }
        removed
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 (H4) --
    /// re-read the enforce list from the stored path and put it in force,
    /// keeping the default mode and the issuers. An unreadable file or a
    /// single unparsable line changes NOTHING: the list in force stays, no
    /// registration is removed, and the error says which line to fix. The
    /// reload route in `admin.rs` only ever gets `EdgeState`, which is why
    /// both the path and the issuers live in this struct (N8).
    pub fn reload_agent_key_policy_from_file(&self) -> Result<Vec<H>, ReloadError> {
        let (default, path, issuers) = {
            let policy = self.agent_key_policy.lock_safe();
            (
                policy.default,
                policy.enforce_file.clone(),
                policy.issuers.clone(),
            )
        };
        let Some(path) = path else {
            return Err(ReloadError::Unreadable("no enforce-list path set".into()));
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|e| ReloadError::Unreadable(format!("{}: {e}", path.display())))?;
        // Parsed in full BEFORE anything is put in force, so a bad line can
        // never leave half a list behind.
        let enforce_set = parse_enforce_list(&text)?;
        Ok(self.set_agent_key_policy(default, enforce_set, Some(path), issuers))
    }

    /// Whether `token` currently has at least one live Agent tunnel.
    pub fn is_known(&self, token: &RoutingToken) -> bool {
        self.agents
            .read_safe()
            .get(token)
            .is_some_and(|v| !v.is_empty())
    }

    /// #799 load-test finding (Expert Rust): how long a token whose TCP-fallback
    /// pool has just gone empty still counts as resolvable. `park_tcp_agent`
    /// refreshes `last_seen` on every re-park, but under a real burst
    /// (many parallel client requests draining the pool faster than the Agent
    /// re-parks) the pool can sit briefly empty between one slot's consumption
    /// and the next park -- a single-hop dial+TLS+register, well under a
    /// second on a healthy path. Without this grace window, a fallback-only
    /// token (never QUIC-registered, so `is_known` is false) failed
    /// `is_resolvable` on exactly that gap and the 'C' admission arms
    /// fast-failed with "unknown routing token" instead of reaching the
    /// bounded deliver wait (`wait_for_tcp_agent`) that would have caught the
    /// replacement park moments later. Reproduced: 24/30 immediate misses
    /// against a pool of 6 under 30 concurrent clients.
    const TCP_FALLBACK_RESOLVABLE_GRACE_SECS: u64 = 2;

    /// Whether `token` resolves to *any* registered Agent -- QUIC
    /// ([`Self::is_known`]), a currently-parked TCP-fallback slot
    /// ([`Self::has_tcp_agent`]), or one that was parked within the last
    /// [`Self::TCP_FALLBACK_RESOLVABLE_GRACE_SECS`] (#472/#799). This is the
    /// admission gate the rendezvous ('C') paths must run **before**
    /// [`Self::rendezvous_allowed`]: the rate limiter is keyed on the routing
    /// token the Client itself supplies, so a flooder rotating random tokens
    /// got a fresh limiter budget and a fresh map entry on every attempt when
    /// the limiter was checked first -- the per-token cap never actually
    /// engaged against that attack shape. Gating on this first means only
    /// tokens that resolve to a real tunnel ever occupy a limiter slot.
    /// #472's invariant still holds with the grace window: `last_seen` only
    /// has an entry for a token that has genuinely registered or parked at
    /// least once, so an attacker's never-seen random token gets no entry at
    /// all and is rejected exactly as before -- the window only extends
    /// resolvability for a token that was legitimately live moments ago, and
    /// it correctly ages back out to unresolvable once truly abandoned.
    pub fn is_resolvable(&self, token: &RoutingToken) -> bool {
        self.is_known(token)
            || self.has_tcp_agent(token)
            || self.last_seen.lock_safe().get(token).is_some_and(|&last_seen| {
                Self::wall_now().saturating_sub(last_seen) <= Self::TCP_FALLBACK_RESOLVABLE_GRACE_SECS
            })
    }
}

impl<H: Clone> Default for EdgeState<H> {
    fn default() -> Self {
        Self::new()
    }
}

/// Decrements a gauge without going below zero. A compare-exchange loop
/// rather than `fetch_update`, which newer toolchains deprecate under a name
/// the workspace's minimum Rust version does not have yet.
fn saturating_dec(gauge: &AtomicU64) {
    let mut current = gauge.load(Ordering::Relaxed);
    while current != 0 {
        match gauge.compare_exchange_weak(
            current,
            current - 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(seen) => current = seen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(b: u8) -> RoutingToken {
        RoutingToken([b; 32])
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    fn note_violation(state: &EdgeState<u32>, t: &RoutingToken, reason: AgentKeyReason) {
        state.note_agent_key_violation(
            t,
            reason,
            AgentKeyAction::Admitted,
            AgentKeyMode::Log,
            None,
        );
    }

    #[test]
    fn join_penalty_is_per_v6_slash_64_and_survives_a_flood_of_fresh_sources() {
        let p = JoinRefusalPenalty::new();
        let t0 = 1_000_000u64;
        let bad: std::net::IpAddr = "2001:db8:aa:bb::1".parse().unwrap();
        for _ in 0..JOIN_REFUSALS_PER_MINUTE {
            p.note_definitive_refusal(bad, t0);
        }
        let same_64: std::net::IpAddr = "2001:db8:aa:bb:dead:beef::9".parse().unwrap();
        assert!(p.penalized(same_64, t0), "another address of the same /64 is shed too");
        // 3 x the table size of fresh sources, each refused once, must not release it.
        for n in 0..(3 * JOIN_REFUSAL_MAX_TRACKED_IPS as u32) {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000u32 + n));
            p.note_definitive_refusal(ip, t0);
        }
        assert!(p.penalized(bad, t0), "the penalised /64 stays penalised");
        assert!(p.tracked_ips() <= JOIN_REFUSAL_MAX_TRACKED_IPS);
    }

    #[test]
    fn agent_key_count_049_counts_and_proofs_are_per_tunnel() {
        // B2: the tally is keyed by sha256(token), so tunnel A's observations
        // never show up on tunnel B -- the whole point of binding a join
        // token to one tunnel instead of to a tenant.
        let state = EdgeState::<u32>::new();
        let (t1, t2) = (token(1), token(2));
        let (h1, h2) = (agent_key_token_hash(&t1), agent_key_token_hash(&t2));
        note_violation(&state, &t1, AgentKeyReason::Unproven);
        note_violation(&state, &t1, AgentKeyReason::Unproven);
        note_violation(&state, &t2, AgentKeyReason::Unproven);
        note_violation(&state, &t2, AgentKeyReason::ForeignKey);
        state.note_agent_key_proven(&t1);
        state.note_agent_key_proven(&t1);

        assert_eq!(
            state.agent_key_violations_for(&h1, AgentKeyReason::Unproven),
            2
        );
        assert_eq!(
            state.agent_key_violations_for(&h2, AgentKeyReason::Unproven),
            1
        );
        assert_eq!(
            state.agent_key_violations_for(&h1, AgentKeyReason::ForeignKey),
            0
        );
        assert_eq!(
            state.agent_key_violations_by_reason(AgentKeyReason::Unproven),
            3
        );
        assert_eq!(state.agent_key_violations_total(), 4);
        assert_eq!(state.agent_key_proofs_admitted_for(&h1), 2);
        assert_eq!(state.agent_key_proofs_admitted_for(&h2), 0);
        assert_eq!(state.agent_key_proofs_admitted_total(), 2);
    }

    #[test]
    fn agent_key_count_049_ready_for_enforce_needs_a_proof_and_a_clean_tally() {
        // B2 / conservative voice: no tunnel goes to Enforce without a proof,
        // and `second_unproven` (a reconnect overlapping itself, #8) is the
        // only observation that is tolerated.
        let t = token(7);
        let h = agent_key_token_hash(&t);

        let state = EdgeState::<u32>::new();
        assert!(!state.agent_key_ready_for_enforce(&h), "no proof yet");
        note_violation(&state, &t, AgentKeyReason::SecondUnproven);
        assert!(!state.agent_key_ready_for_enforce(&h), "still no proof");

        let proven_only_tolerated = EdgeState::<u32>::new();
        proven_only_tolerated.note_agent_key_proven(&t);
        note_violation(&proven_only_tolerated, &t, AgentKeyReason::SecondUnproven);
        assert!(proven_only_tolerated.agent_key_ready_for_enforce(&h));

        let beside_proven = EdgeState::<u32>::new();
        beside_proven.note_agent_key_proven(&t);
        note_violation(&beside_proven, &t, AgentKeyReason::UnprovenBesideProven);
        assert!(
            !beside_proven.agent_key_ready_for_enforce(&h),
            "unproven_beside_proven counts and blocks Enforce"
        );

        let over_tcp = EdgeState::<u32>::new();
        over_tcp.note_agent_key_proven(&t);
        note_violation(&over_tcp, &t, AgentKeyReason::UnprovenTcp);
        assert!(
            !over_tcp.agent_key_ready_for_enforce(&h),
            "unproven_tcp counts and blocks Enforce"
        );
    }

    #[test]
    fn agent_key_count_049_thousand_repeats_count_fully_but_log_once_per_window() {
        // N18: the counter is the complete record, the line is throttled per
        // (tunnel, reason).
        let state = EdgeState::<u32>::new();
        let t = token(9);
        let h = agent_key_token_hash(&t);
        for _ in 0..1000 {
            note_violation(&state, &t, AgentKeyReason::BadProof);
        }
        assert_eq!(
            state.agent_key_violations_for(&h, AgentKeyReason::BadProof),
            1000
        );
        assert_eq!(state.agent_key_log_lines_total(), 1, "one line per window");
        // A different reason on the same tunnel is its own throttle key.
        note_violation(&state, &t, AgentKeyReason::Timeout);
        assert_eq!(state.agent_key_log_lines_total(), 2);
    }

    #[test]
    fn agent_key_count_049_log_line_carries_no_token_hex() {
        // N6: only 8 hex of the token *hash*, never the Routing Token.
        let t = token(0xab);
        let h = agent_key_token_hash(&t);
        let raw_hex: String = t.0.iter().map(|b| format!("{b:02x}")).collect();
        let line = agent_key_violation_line(
            &h,
            AgentKeyReason::UnprovenBesideProven,
            AgentKeyAction::Admitted,
            AgentKeyMode::Log,
            Some(std::net::IpAddr::from([198, 51, 100, 7])),
        );
        let prefix = agent_key_hash_prefix(&h);
        assert_eq!(prefix.len(), 8);
        assert_eq!(
            line,
            format!(
                "ct-edge: agent_key_violation mode=log action=admitted \
                 reason=unproven_beside_proven tunnel={prefix} remote=198.51.100.7"
            )
        );
        assert!(!line.contains(&raw_hex), "no raw token hex in the line");
        assert!(!line.contains("abab"), "no raw token hex in the line");

        let without_remote = agent_key_violation_line(
            &h,
            AgentKeyReason::Unproven,
            AgentKeyAction::Refused,
            AgentKeyMode::Enforce,
            None,
        );
        assert!(without_remote.ends_with("remote=-"), "{without_remote}");
    }

    #[test]
    fn agent_key_count_049_snapshot_and_observed_since() {
        // B2: the snapshot names the tunnel only by hash prefix and reports
        // when this process started observing.
        let state = EdgeState::<u32>::new();
        let t = token(3);
        note_violation(&state, &t, AgentKeyReason::Unproven);
        state.note_agent_key_proven(&t);
        let (rows, observed_since) = state.agent_key_snapshot();
        assert!(observed_since > 0, "observed_since is set at construction");
        assert_eq!(observed_since, state.agent_key_observed_since());
        assert_eq!(rows.len(), 1);
        let (prefix, mode, reasons, proofs, ready) = &rows[0];
        assert_eq!(*prefix, agent_key_hash_prefix(&agent_key_token_hash(&t)));
        assert_eq!(*mode, AgentKeyMode::Log, "every tunnel defaults to log");
        assert_eq!(reasons.get(&AgentKeyReason::Unproven).copied(), Some(1));
        assert_eq!(*proofs, 1);
        assert!(!ready, "an unproven observation blocks Enforce");
    }

    #[test]
    fn connection_cap_admits_up_to_max_then_sheds_and_recovers_on_release() {
        // #95/#119: the load-shedding cap admits at most `max` concurrent connections
        // (each admitted connection holds its permit for its lifetime). Over the cap
        // `try_admit` returns `None` so the accept loop sheds cheaply, and dropping a
        // permit (a connection closed) frees a slot for the next admission. This is the
        // mechanism every edge accept loop — QUIC, the TCP fallback, and the `:443` front
        // door (#119) — relies on to bound a pre-auth connection flood.
        let cap = ConnectionCap::new(2);
        assert_eq!(cap.available(), 2);
        let p1 = cap.try_admit().expect("1st admitted");
        let _p2 = cap.try_admit().expect("2nd admitted");
        assert_eq!(cap.available(), 0, "at the cap");
        assert!(cap.try_admit().is_none(), "over the cap -> shed");
        drop(p1); // a connection closed, releasing its slot
        assert_eq!(cap.available(), 1);
        let _p3 = cap.try_admit().expect("a freed slot admits the next");
        assert!(cap.try_admit().is_none(), "full again after re-admitting");
    }

    #[test]
    fn register_then_route() {
        let state = EdgeState::new();
        state.register(token(1), 42u32);
        assert_eq!(state.route(&token(1)), Some(42));
        assert!(state.is_known(&token(1)));
    }

    #[test]
    fn tunnel_status_reflects_registration_count() {
        // Monitoring feature v1 (2026-08-01): never registered -> false; one live
        // registration -> true; a second redundant one (#8) -> still true.
        let state = EdgeState::new();
        assert!(!state.tunnel_status(&token(1)), "never registered -> not connected");
        let id_a = state.register(token(1), 1u32);
        assert!(state.tunnel_status(&token(1)));
        let id_b = state.register(token(1), 2u32);
        assert!(state.tunnel_status(&token(1)), "still connected with two redundant agents");
        // Evicting one of two still leaves it connected; evicting the last does not.
        state.remove_registration(&token(1), id_a);
        assert!(state.tunnel_status(&token(1)), "one of two evicted -> still connected");
        state.remove_registration(&token(1), id_b);
        assert!(!state.tunnel_status(&token(1)), "last one evicted -> not connected");
        // A different, never-registered token is unaffected.
        assert!(!state.tunnel_status(&token(2)));
    }

    #[test]
    fn tunnel_bytes_accumulate_per_token_and_split_by_direction() {
        // Monitoring feature byte counters (2026-08-01): per-token
        // client->agent / agent->client totals, additive across multiple
        // relays, isolated per token, unaffected by registration state
        // (note_relay never touches `agents`).
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.tunnel_bytes(&token(1)), (0, 0), "never relayed -> (0, 0)");
        state.note_relay(&token(1), 100, 40, RelayKind::DataPlane);
        assert_eq!(state.tunnel_bytes(&token(1)), (100, 40));
        state.note_relay(&token(1), 25, 5, RelayKind::DataPlane);
        assert_eq!(state.tunnel_bytes(&token(1)), (125, 45), "accumulates across relays");
        // A different token has its own independent counters.
        assert_eq!(state.tunnel_bytes(&token(2)), (0, 0));
        state.note_relay(&token(2), 7, 3, RelayKind::DataPlane);
        assert_eq!(state.tunnel_bytes(&token(2)), (7, 3));
        assert_eq!(state.tunnel_bytes(&token(1)), (125, 45), "token 1 unaffected by token 2's relay");
        // The fleet-wide total (#10 O2) still reflects both directions of both tokens.
        assert_eq!(state.relay_bytes_total(), 125 + 45 + 7 + 3);
    }

    fn wall_now_for_test() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn connected_since_is_set_on_first_registration_and_cleared_on_full_disconnect() {
        // ADR-0025 Decision 6: the admin console's "uptime" input.
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(60);
        assert_eq!(state.connection_timing(&t), (None, None), "never registered -> no timing at all");

        let before = wall_now_for_test();
        let id_a = state.register(t.clone(), 1);
        let after = wall_now_for_test();
        let (since, seen) = state.connection_timing(&t);
        let since = since.expect("connected_since set on first registration");
        let seen = seen.expect("last_seen set on first registration");
        assert!(since >= before && since <= after, "connected_since is real wall-clock, not a placeholder");
        assert_eq!(since, seen, "first-ever activity: both timestamps coincide");

        // A second, redundant registration (#8) must NOT push connected_since
        // forward -- the streak already started with the first agent.
        let id_b = state.register(t.clone(), 2);
        assert_eq!(state.connection_timing(&t).0, Some(since), "redundant registration does not reset the streak start");

        // Evicting one of two redundant agents leaves the tunnel connected.
        state.remove_registration(&t, id_a);
        assert_eq!(state.connection_timing(&t).0, Some(since), "still connected -> streak start unchanged");

        // Evicting the LAST agent -> fully disconnected -> connected_since is
        // cleared, but last_seen is NOT (the whole point of "last seen").
        state.remove_registration(&t, id_b);
        let (since3, seen3) = state.connection_timing(&t);
        assert_eq!(since3, None, "fully disconnected -> no live streak to report");
        assert!(seen3.is_some(), "last-seen must survive disconnect -- that's what it's for");
    }

    #[test]
    fn park_tcp_agent_also_sets_connected_since_and_last_seen_for_a_fallback_only_tunnel() {
        // #544's own "either transport counts as connected" contract, extended to
        // the ADR-0025 timing fields -- a fallback-only Agent must not be invisible
        // to the admin console's uptime column just because it never used QUIC.
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(61);
        assert_eq!(state.connection_timing(&t), (None, None));
        let _rx = state.park_tcp_agent(t.clone());
        let (since, seen) = state.connection_timing(&t);
        assert!(since.is_some() && seen.is_some());
    }

    #[test]
    fn connected_since_survives_a_quic_teardown_while_a_tcp_fallback_registration_is_still_live_661() {
        // Same #661 scenario `remove_registration`'s own hosts-clearing guard
        // already covers -- connected_since must not be wiped out from under a
        // tunnel that is still actually serving over the OTHER transport.
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(62);
        let id = state.register(t.clone(), 1);
        let since_before = state.connection_timing(&t).0.expect("connected via QUIC");
        let _rx = state.park_tcp_agent(t.clone()); // also live over TCP fallback now
        state.remove_registration(&t, id); // QUIC side drops...
        assert_eq!(
            state.connection_timing(&t).0,
            Some(since_before),
            "TCP fallback still live -> streak must not reset (#661)"
        );
    }

    #[test]
    fn note_relay_advances_activity_without_fabricating_or_resetting_a_connection() {
        let state: EdgeState<u32> = EdgeState::new();
        // A relay against an ALREADY-registered token is activity, not a new
        // connection -- connected_since must not move.
        let registered = token(63);
        state.register(registered.clone(), 1);
        let since = state.connection_timing(&registered).0.unwrap();
        state.note_relay(&registered, 10, 5, RelayKind::DataPlane);
        assert_eq!(state.connection_timing(&registered).0, Some(since));

        // A relay against a token that was NEVER registered (note_relay never
        // touches `agents`, per its own doc comment) must set last_seen but must
        // NOT fabricate a connected_since -- relaying alone proves activity, not
        // a live registration.
        let never_registered = token(64);
        state.note_relay(&never_registered, 1, 1, RelayKind::DataPlane);
        let (since, seen) = state.connection_timing(&never_registered);
        assert_eq!(since, None, "relaying alone is not a registration");
        assert!(seen.is_some());
    }

    #[test]
    fn remove_clears_connected_since_unconditionally_but_keeps_last_seen() {
        // Unlike `remove_registration` (single-id, #661-guarded), `remove` tears
        // down BOTH transports at once -- always a real full disconnect.
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(65);
        state.register(t.clone(), 1);
        let _rx = state.park_tcp_agent(t.clone());
        state.remove(&t);
        let (since, seen) = state.connection_timing(&t);
        assert_eq!(since, None, "remove() is a full disconnect regardless of transport");
        assert!(seen.is_some(), "last-seen still survives");
    }

    #[test]
    fn rendezvous_rate_limit_off_by_default_then_caps_per_token_per_window() {
        let state: EdgeState<u32> = EdgeState::new();
        // Off by default: any number of rendezvous is allowed.
        for _ in 0..100 {
            assert!(state.rendezvous_allowed(&token(1), 0), "no cap until enabled (#86)");
        }
        // Enable a cap of 2 per window.
        state.set_rendezvous_limit(2);
        assert!(state.rendezvous_allowed(&token(1), 0), "1st allowed");
        assert!(state.rendezvous_allowed(&token(1), 0), "2nd allowed");
        assert!(!state.rendezvous_allowed(&token(1), 0), "3rd in the window rejected");
        // A different token has its own budget.
        assert!(state.rendezvous_allowed(&token(2), 0), "per-token budget is independent");
        // A new window resets the budget.
        assert!(state.rendezvous_allowed(&token(1), 1), "next window resets the cap");
    }

    #[test]
    fn host_bind_authorization_gates_binds_when_required() {
        // #23 BP4b: with authorization required, only the CP-authorized (host,
        // token) pair may bind; unauthorized host or wrong token is refused.
        let state = EdgeState::<u32>::new();
        // Legacy (not required): any bind allowed.
        assert!(state.host_bind_allowed("x.test", &token(1)));

        state.require_host_auth();
        assert!(!state.host_bind_allowed("x.test", &token(1)), "nothing allowed until authorized");

        state.authorize_host("X.Test", token(1)); // case-insensitive
        assert!(state.host_bind_allowed("x.test", &token(1)), "authorized pair allowed");
        assert!(!state.host_bind_allowed("x.test", &token(2)), "wrong token refused");
        assert!(!state.host_bind_allowed("y.test", &token(1)), "unauthorized host refused");
    }

    #[test]
    fn authorized_token_for_names_the_actual_mismatch_639() {
        // #639 follow-up: a refused bind's log line needs to name BOTH the
        // presented and the actually-authorized token, not just "refused" --
        // this is the accessor that makes that possible.
        let state = EdgeState::<u32>::new();
        // Legacy (auth never required): nothing on file to name.
        assert_eq!(state.authorized_token_for("x.test"), None);

        state.require_host_auth();
        assert_eq!(state.authorized_token_for("x.test"), None, "required but nothing authorized yet");

        state.authorize_host("X.Test", token(1)); // case-insensitive, same as host_bind_allowed
        assert_eq!(state.authorized_token_for("x.test"), Some(token(1)));
        assert_eq!(
            state.authorized_token_for("y.test"),
            None,
            "a different, never-authorized hostname has nothing on file"
        );

        state.unauthorize_host("x.test");
        assert_eq!(state.authorized_token_for("x.test"), None, "de-authorized host has nothing on file again");
    }

    #[test]
    fn dump_host_auth_reflects_current_authorizations_or_none_if_never_required() {
        let state = EdgeState::<u32>::new();
        assert_eq!(state.dump_host_auth(), None, "authorization never required -> None, not empty");

        state.require_host_auth();
        assert_eq!(state.dump_host_auth(), Some(vec![]), "required but nothing authorized yet -> empty");

        state.authorize_host("a.test", token(1));
        state.authorize_host("b.test", token(2));
        let mut dump = state.dump_host_auth().unwrap();
        dump.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(dump, vec![("a.test".to_string(), token(1)), ("b.test".to_string(), token(2))]);
    }

    /// ADR-0030: a web application host and its key origin are two hostnames of one token, as
    /// two replayed (token, hostname) pairs; revoking the token ends both.
    #[test]
    fn two_hostnames_of_one_token_replay_side_by_side_and_one_revoke_ends_both() {
        let state = EdgeState::<u32>::new();
        state.require_host_auth();
        state.authorize_host("app.test", token(7));
        state.authorize_host("app-keys.test", token(7));
        state.authorize_host("other.test", token(8));
        assert!(state.host_bind_allowed("app.test", &token(7)) && state.host_bind_allowed("app-keys.test", &token(7)));
        assert!(!state.host_bind_allowed("app-keys.test", &token(8)), "not by another token");
        state.revoke_token(&token(7));
        assert!(!state.host_bind_allowed("app.test", &token(7)) && !state.host_bind_allowed("app-keys.test", &token(7)));
        assert!(state.host_bind_allowed("other.test", &token(8)));
        assert_eq!(state.dump_host_auth().unwrap(), vec![("other.test".to_string(), token(8))]);
    }

    /// ADR-0030: a key origin, which no agent binds itself, is routed to the agent that has bound its
    /// application host, if both are authorized for the same token. No other unbound name is.
    #[test]
    fn a_key_origin_routes_to_the_agent_of_its_application_host_adr_0030() {
        let state = EdgeState::<u32>::new();
        state.require_host_auth();
        state.authorize_host("app.test", token(7));
        state.authorize_host("app-keys.test", token(7));
        state.authorize_host("other-keys.test", token(8));
        assert_eq!(state.route_host("app-keys.test"), None, "no agent has bound anything yet");
        state.register_host("app.test", token(7)).unwrap();
        assert_eq!(state.route_host("app.test"), Some(token(7)));
        assert_eq!(state.route_host("app-keys.test"), Some(token(7)), "the key origin follows the agent of its token");
        assert_eq!(state.route_host("other-keys.test"), None, "another token has no agent");
        state.authorize_host("second.test", token(7));
        assert_eq!(state.route_host("second.test"), None, "only a key origin follows, not any authorized name");
        state.authorize_host("mixed.test", token(7));
        state.authorize_host("mixed-keys.test", token(8));
        state.register_host("mixed.test", token(7)).unwrap();
        assert_eq!(state.route_host("mixed-keys.test"), None, "authorized for another token than its application host");
        assert_eq!(state.route_host("never-authorized.test"), None);
        state.revoke_token(&token(7));
        assert_eq!(state.route_host("app-keys.test"), None, "revoke ends both names");
        assert_eq!(state.route_host("app.test"), None);
    }

    #[test]
    fn unauthorize_host_drops_exactly_that_entry_281() {
        let state = EdgeState::<u32>::new();
        state.require_host_auth();
        state.authorize_host("a.test", token(1));
        state.authorize_host("b.test", token(2));

        state.unauthorize_host("a.test");
        assert!(!state.host_bind_allowed("a.test", &token(1)), "de-authorized host no longer binds");
        assert!(state.host_bind_allowed("b.test", &token(2)), "the other authorization is untouched");

        // A no-op on an unknown host, or when authorization was never required.
        state.unauthorize_host("never-authorized.test");
        let fresh = EdgeState::<u32>::new();
        fresh.unauthorize_host("x.test"); // must not panic
    }

    #[test]
    fn revoke_token_drops_its_host_auth_grants_so_a_later_reconnect_cant_rebind_281() {
        // #281: authorize_host's grant otherwise persisted forever -- a customer
        // revoking their tunnel at the control plane must also stop a
        // still-reconnecting Agent from re-binding a hostname it was
        // previously (but no longer) authorized for.
        let state = EdgeState::<u32>::new();
        state.require_host_auth();
        state.authorize_host("app.example.com", token(1));
        state.authorize_host("other.example.com", token(2));
        assert!(state.host_bind_allowed("app.example.com", &token(1)));

        state.revoke_token(&token(1));

        assert!(
            !state.host_bind_allowed("app.example.com", &token(1)),
            "the revoked token's host authorization is gone, not just its live registration"
        );
        assert!(
            state.host_bind_allowed("other.example.com", &token(2)),
            "an unrelated token's authorization survives"
        );
    }

    #[test]
    fn host_normalization_collapses_trailing_dot_and_rejects_junk() {
        // #23 BP4b-d: bind/lookup normalize identically; malformed hosts refused.
        let state = EdgeState::<u32>::new();
        assert!(state.register_host("App.Example.", token(7)).is_ok());
        assert_eq!(state.route_host("app.example"), Some(token(7)));
        assert_eq!(state.route_host("app.example."), Some(token(7)), "trailing dot collapses");
        assert_eq!(
            state.register_host("bad host", token(8)),
            Err(HostBindRefusal::MalformedHostname),
            "malformed hostname refused at bind"
        );
        assert_eq!(state.route_host("bad host"), None);
    }

    #[test]
    fn cert_tier_defaults_to_not_gelb_and_is_toggleable_both_ways() {
        // #233: a fresh boot (or any hostname the control plane never pushed a
        // tier for) must default to false -- that's what keeps every existing,
        // already-gruen hostname on ordinary passthrough with zero config.
        let state = EdgeState::<u32>::new();
        assert!(!state.is_gelb("app.example"), "never marked -> not gelb, the safe default");

        state.set_cert_tier("App.Example.", true);
        assert!(state.is_gelb("app.example"), "normalized the same way register_host/route_host do");

        // Gelb -> Grün: the control plane reverts the tier once the hostname's
        // own real cert exists, and passthrough must resume.
        state.set_cert_tier("app.example", false);
        assert!(!state.is_gelb("app.example"));

        // A malformed hostname is a silent no-op, same as register_host.
        state.set_cert_tier("bad host", true);
        assert!(!state.is_gelb("bad host"));
    }

    #[test]
    fn host_binding_is_takeover_safe_and_cleared_on_agent_drop() {
        // #23 BP4a: first bind wins; a conflicting bind can't steal the route;
        // the binding is cleared when the tunnel's last agent drops.
        let state = EdgeState::new();
        let (t1, t2) = (token(1), token(2));
        let id = state.register(t1.clone(), 5u32);

        // First bind wins; rebinding the SAME token (reconnect) is idempotent-OK.
        assert!(state.register_host("app.example", t1.clone()).is_ok());
        assert!(state.register_host("app.example", t1.clone()).is_ok(), "same-token rebind ok");
        assert_eq!(state.route_host("app.example"), Some(t1.clone()));

        // #360: bind a SECOND, different hostname to the same token. This is
        // the case the hosts_by_token reverse index has to get right -- one
        // token owning multiple hostnames, all of which must be found and
        // cleared on teardown, not just the first one ever bound.
        assert!(state.register_host("app-2.example", t1.clone()).is_ok());
        assert_eq!(state.route_host("app-2.example"), Some(t1.clone()));

        // A conflicting bind to a DIFFERENT token is refused; route untouched.
        assert_eq!(
            state.register_host("app.example", t2.clone()),
            Err(HostBindRefusal::BoundToDifferentToken),
            "takeover refused"
        );
        assert_eq!(state.route_host("app.example"), Some(t1.clone()), "original route intact");

        // When the tunnel's last agent drops, BOTH stale host routes are
        // cleared -- proving the reverse index tracked the full set owned by
        // this token, not just the most recently bound one.
        state.remove_registration(&t1, id);
        assert_eq!(state.route_host("app.example"), None, "host route cleared on drop");
        assert_eq!(state.route_host("app-2.example"), None, "second host route also cleared on drop");

        // ...so the hostnames are now free for a different tunnel to claim.
        assert!(state.register_host("app.example", t2.clone()).is_ok());
        assert_eq!(state.route_host("app.example"), Some(t2));
    }

    #[test]
    fn admin_revoke_ok_requires_the_configured_secret() {
        // #27 RB3: the 'R' revoke op authenticates against CT_EDGE_ADMIN_TOKEN.
        let state = EdgeState::<u32>::new();
        let secret = [0x11u8; 32];
        // Unconfigured -> revocation disabled, every auth rejected.
        assert!(!state.admin_revoke_ok(&secret));
        state.set_admin_token(secret);
        assert!(state.admin_revoke_ok(&secret), "correct secret accepted");
        let mut wrong = secret;
        wrong[31] ^= 1;
        assert!(!state.admin_revoke_ok(&wrong), "wrong secret rejected");
    }

    #[test]
    fn admin_revoke_ok_accepts_the_previous_secret_during_rotation_862() {
        let state = EdgeState::<u32>::new();
        let (current, previous, unrelated) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        state.set_admin_token(current);
        // no previous configured: the old secret is refused
        assert!(!state.admin_revoke_ok(&previous));
        state.set_admin_token_previous(previous);
        assert!(state.admin_revoke_ok(&current), "current accepted");
        assert!(state.admin_revoke_ok(&previous), "previous accepted");
        assert!(!state.admin_revoke_ok(&unrelated), "unrelated rejected");
        assert!(!state.admin_revoke_ok(&[0u8; 32]), "all-zero rejected");
    }

    #[test]
    fn admin_revoke_ok_stays_disabled_without_a_current_secret_even_with_a_previous_862() {
        let state = EdgeState::<u32>::new();
        state.set_admin_token_previous([0x22u8; 32]);
        assert!(!state.admin_revoke_ok(&[0x22u8; 32]), "revocation stays disabled without a current secret");
    }

    #[test]
    fn admin_revoke_ok_with_previous_equal_to_current_behaves_as_before_862() {
        let state = EdgeState::<u32>::new();
        let s = [0x44u8; 32];
        state.set_admin_token(s);
        state.set_admin_token_previous(s);
        assert!(state.admin_revoke_ok(&s));
        assert!(!state.admin_revoke_ok(&[0x45u8; 32]));
    }

    #[test]
    fn revoke_token_drops_registration_and_blocks_reregistration() {
        // #27 RB3: revoke tears down the live tunnel and refuses re-registration,
        // so a reconnecting agent can't defeat a customer's "revoke".
        let state = EdgeState::new();
        let t = token(9);
        let _ = state.register_host("app.example", t.clone());
        state.register(t.clone(), 1u32);
        state.register(t.clone(), 4u32); // a second, redundant registration (#8)
        assert_eq!(state.active_tunnels(), 1);
        assert_eq!(state.total_registrations(), 2, "both redundant registrations counted");

        state.revoke_token(&t);
        // #359: remove() tears down the whole token's entry in one shot --
        // both gauges must reflect the real count that was actually there,
        // not just decrement by one regardless of how many registrations
        // the token held.
        assert_eq!(state.active_tunnels(), 0, "revoke drops the live registration");
        assert_eq!(state.total_registrations(), 0, "revoke drops every redundant registration too");
        assert!(state.is_revoked(&t));
        assert_eq!(state.route_host("app.example"), None, "hostname mapping cleared");

        // A reconnecting agent cannot re-register the revoked token.
        assert!(state.register_unless_revoked(t.clone(), 2u32).is_none());
        assert_eq!(state.active_tunnels(), 0, "still no tunnel after a blocked re-register");

        // A different (unrevoked) token registers normally.
        assert!(state.register_unless_revoked(token(10), 3u32).is_some());
        assert_eq!(state.active_tunnels(), 1);
    }

    #[test]
    fn revoke_clears_the_gelb_tier_so_a_re_bound_hostname_starts_neutral_426() {
        // #426: `gelb_hosts` is keyed purely by hostname (Gelb/Grün is a
        // property of the hostname's cert tier, not of any one token) --
        // `revoke_token`'s teardown never touched it, so a re-bound hostname
        // silently inherited whatever tier flag the PREVIOUS tenant's token
        // left behind, independent of the new tenant's own actual cert state.
        let state = EdgeState::<u32>::new();
        let old_owner = token(11);
        let _ = state.register_host("shared.example", old_owner.clone());
        state.set_cert_tier("shared.example", true); // old tenant is Gelb
        assert!(state.is_gelb("shared.example"));

        state.revoke_token(&old_owner);
        assert!(
            !state.is_gelb("shared.example"),
            "revoke must clear the hostname's tier flag, not just its routing/auth"
        );

        // A different tenant/token now binds the SAME hostname (e.g. after
        // re-provisioning) -- it must start neutral (not-Gelb), not inherit
        // the old tenant's tier.
        let new_owner = token(12);
        assert!(state.register_host("shared.example", new_owner).is_ok());
        assert!(
            !state.is_gelb("shared.example"),
            "a freshly re-bound hostname must never inherit a previous tenant's Gelb/Grün tier"
        );
    }

    #[test]
    fn register_with_candidate_unless_revoked_refuses_a_revoked_token_411_421() {
        // #421: the atomic QUIC-role-'A' registration path -- direct functional
        // check that a revoked token is refused, distinct from the concurrency
        // stress test below which proves it can't be raced around.
        let state = EdgeState::new();
        let t = token(1);
        state.revoke_token(&t);
        assert!(
            state
                .register_with_candidate_unless_revoked(t.clone(), 1u32, "127.0.0.1:1".parse().unwrap())
                .is_none(),
            "a revoked token must never acquire a live registration"
        );
        assert!(!state.is_known(&t));

        let live = token(2);
        assert!(
            state
                .register_with_candidate_unless_revoked(live.clone(), 2u32, "127.0.0.1:2".parse().unwrap())
                .is_some(),
            "an unrevoked token registers normally"
        );
        assert!(state.is_known(&live));
    }

    #[test]
    fn park_tcp_agent_unless_revoked_refuses_a_revoked_token_411() {
        // #411: the TCP-fallback registration path previously had NO revocation
        // check at all -- `park_tcp_agent` would happily queue a revoked token
        // forever. Direct functional check that the new atomic entry point
        // refuses it instead.
        let state = EdgeState::<u32>::new();
        let t = token(3);
        state.revoke_token(&t);
        assert!(
            state.park_tcp_agent_unless_revoked(t).is_none(),
            "a revoked token must never be parked as a waiting TCP-fallback agent"
        );

        let live = token(4);
        assert!(
            state.park_tcp_agent_unless_revoked(live).is_some(),
            "an unrevoked token parks normally"
        );
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    fn note(floor: u64, seq: u64) -> FloorNote {
        FloorNote { floor, seq, change: [0; 16], sig: [0; 64] }
    }

    fn proof(key: u8, issued_at: u64) -> ProvenKey {
        ProvenKey {
            key: [key; 32],
            issued_at,
        }
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    fn cand(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    fn count(state: &EdgeState<u32>, t: &RoutingToken, reason: AgentKeyReason) -> u64 {
        state.agent_key_violations_for(&agent_key_token_hash(t), reason)
    }

    fn cand_ip(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], port))
    }

    /// #1187 (1): a second live holder from another host is counted as
    /// `duplicate_holder`; a reconnect from the same host (other port) is not.
    #[test]
    fn duplicate_holder_from_a_second_host_is_counted_1187() {
        let state = EdgeState::<u32>::new();
        let t = token(71);
        let reg = |h: u32, c: SocketAddr| {
            state
                .register_with_candidate_checked(t.clone(), h, c, AgentKeyMode::Log, None, None)
                .expect("Log admits")
        };
        reg(1, cand_ip(1, 4000));
        reg(2, cand_ip(1, 4001));
        assert_eq!(
            count(&state, &t, AgentKeyReason::DuplicateHolder),
            0,
            "same host, new port: the reconnect overlap of #8"
        );
        reg(3, cand_ip(2, 4000));
        assert_eq!(count(&state, &t, AgentKeyReason::DuplicateHolder), 1);
        assert_eq!(
            state.agent_key_violations_by_reason(AgentKeyReason::DuplicateHolder),
            1
        );
        assert_eq!(state.route(&t), Some(3), "Log still admits: newest wins");

        let fresh = token(72);
        let (id, _) = state
            .register_with_candidate_checked(fresh.clone(), 9, cand_ip(1, 1), AgentKeyMode::Log, None, None)
            .unwrap();
        state.remove_registration(&fresh, id);
        state
            .register_with_candidate_checked(fresh.clone(), 10, cand_ip(2, 1), AgentKeyMode::Log, None, None)
            .unwrap();
        assert_eq!(
            count(&state, &fresh, AgentKeyReason::DuplicateHolder),
            0,
            "a new host after the old one is gone is a move, not a duplicate"
        );
    }

    /// #1187 (1): `duplicate_holder` alone never keeps a proven tunnel out of
    /// the enforce readiness verdict -- it is an alert, not a key observation.
    #[test]
    fn duplicate_holder_is_tolerated_by_enforce_readiness_1187() {
        let state = EdgeState::<u32>::new();
        let t = token(73);
        state.note_agent_key_proven(&t);
        note_violation(&state, &t, AgentKeyReason::DuplicateHolder);
        assert!(state.agent_key_ready_for_enforce(&agent_key_token_hash(&t)));
    }

    /// #1187 (1): with enforce-proven off (the default) a pinned tunnel stays
    /// on `Log`; switched on, the first proof moves it to `Enforce`, evicts the
    /// unproven holder that was there and refuses the next unproven one.
    #[test]
    fn enforce_proven_moves_a_pinned_tunnel_to_enforce_1187() {
        let off = EdgeState::<u32>::new();
        let t = token(74);
        off.register_with_candidate_checked(t.clone(), 1, cand(1), AgentKeyMode::Log, Some(proof(1, 100)), None)
            .unwrap();
        assert_eq!(off.agent_key_mode_for(&t), AgentKeyMode::Log, "default unchanged");
        assert!(off
            .register_with_candidate_checked(t.clone(), 2, cand(2), AgentKeyMode::Log, None, None)
            .is_ok());

        let on = EdgeState::<u32>::new();
        on.set_agent_key_enforce_proven(true);
        let t = token(75);
        on.register_with_candidate_checked(t.clone(), 1, cand(1), AgentKeyMode::Log, None, None)
            .expect("no pin yet: Log admits the old, unproven Agent");
        assert_eq!(on.agent_key_mode_for(&t), AgentKeyMode::Log);
        let (_id, removed) = on
            .register_with_candidate_checked(t.clone(), 2, cand(2), AgentKeyMode::Log, Some(proof(1, 100)), None)
            .expect("the proof pins the tunnel");
        assert_eq!(removed, vec![1], "the unproven holder is evicted for the caller to close");
        assert_eq!(on.agent_key_mode_for(&t), AgentKeyMode::Enforce);
        assert_eq!(on.route(&t), Some(2));
        assert!(
            on.register_with_candidate_checked(t.clone(), 3, cand(3), AgentKeyMode::Log, None, None)
                .is_err(),
            "a stale caller-read Log does not let an unproven holder back in"
        );
        assert_eq!(on.route(&t), Some(2), "the proven Agent keeps the hostname");
    }

    #[test]
    fn enforce_refuses_a_foreign_proven_key_and_keeps_the_pin_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(41);
        let (_id, removed) = state
            .register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Enforce,
                Some(proof(1, 100)),
                None,
            )
            .expect("the first proven registration pins the tunnel");
        assert!(removed.is_empty(), "a fresh pin removes nothing");
        assert_eq!(
            state.register_with_candidate_checked(
                t.clone(),
                11,
                cand(2),
                AgentKeyMode::Enforce,
                Some(proof(2, 100)),
                None,
            ),
            Err(AgentKeyReason::ForeignKey),
            "a different proven key of the same age must not take the tunnel over"
        );
        assert_eq!(
            state.route(&t),
            Some(10),
            "the pinned Agent keeps the route"
        );
    }

    /// A replaced key's TCP parks go with it (as enforcing a tunnel drops its whole pool), without
    /// costing the tunnel anything beyond a normal re-registration: the park that replaces the key
    /// stays, and so does one proven with the key in force.
    #[test]
    fn a_repinned_key_takes_only_its_own_tcp_parks_with_it_524() {
        let state = EdgeState::<u32>::new();
        let t = token(70);
        let ok = |k: u8, at: u64| Ok(proof(k, at));
        let log = AgentKeyMode::Log;
        let (a, _) = state.park_tcp_agent_proven(t.clone(), log, ok(1, 100), None);
        let (b, _) = state.park_tcp_agent_proven(t.clone(), log, ok(1, 100), None);
        let unproven = state.park_tcp_agent(t.clone());
        assert_eq!(state.tcp_parked_for(&t), 3);
        // The same key again (a pool grows): nothing leaves.
        let (c, _) = state.park_tcp_agent_proven(t.clone(), log, ok(1, 100), None);
        assert_eq!(state.tcp_parked_for(&t), 4);
        // A newer key replaces it: all of the old key's parks and the unproven one go, the new one parks.
        let (d, _) = state.park_tcp_agent_proven(t.clone(), log, ok(2, 200), None);
        assert_eq!(state.tcp_parked_for(&t), 1, "only the park of the key now in force");
        // The dropped parks' waiting ends (their senders are gone).
        for mut rx in [a.unwrap(), b.unwrap(), c.unwrap(), unproven] {
            assert!(matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        }
        let mut d = d.unwrap();
        assert!(matches!(d.try_recv(), Err(oneshot::error::TryRecvError::Empty)), "the new key's park is alive");
        assert_eq!(state.tcp_parked_gauge.load(Ordering::Relaxed), 1);
    }

    /// The same when the key is replaced by a QUIC registration: the old key's TCP parks go too.
    #[test]
    fn a_key_replaced_over_quic_ends_the_tcp_parks_of_the_old_one_524() {
        let state = EdgeState::<u32>::new();
        let t = token(72);
        let log = AgentKeyMode::Log;
        let (old, _) = state.park_tcp_agent_proven(t.clone(), log, Ok(proof(1, 100)), None);
        let mut old = old.unwrap();
        // The same key registering over QUIC takes nothing with it.
        state.register_with_candidate_checked(t.clone(), 10, cand(1), log, Some(proof(1, 100)), None).unwrap();
        assert_eq!(state.tcp_parked_for(&t), 1);
        // A newer key takes the tunnel over: the old key's park ends.
        state.register_with_candidate_checked(t.clone(), 11, cand(2), log, Some(proof(2, 200)), None).unwrap();
        assert_eq!(state.tcp_parked_for(&t), 0);
        assert!(matches!(old.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
    }

    /// An owner's reset (a floor raised) ends the TCP parks of the reset key and the parks that
    /// proved nothing; a park proven by a binding issued after the floor stays.
    #[test]
    fn a_raised_floor_ends_the_tcp_parks_of_the_reset_key_only_524() {
        let state = EdgeState::<u32>::new();
        let t = token(71);
        let log = AgentKeyMode::Log;
        let (old, _) = state.park_tcp_agent_proven(t.clone(), log, Ok(proof(1, 100)), None);
        let mut unproven = state.park_tcp_agent(t.clone());
        assert_eq!(state.tcp_parked_for(&t), 2);
        // The first sight of a floor of 0 raises nothing.
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(0, 1))]));
        assert_eq!(state.tcp_parked_for(&t), 2);
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(150, 2))]));
        assert_eq!(state.tcp_parked_for(&t), 0, "the reset key's park and the unproven one are gone");
        let mut old = old.unwrap();
        assert!(matches!(old.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        assert!(matches!(unproven.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        // The owner's new key parks proven (issued after the floor), and survives the same floor again
        // and a further rise below its binding.
        let (fresh, _) = state.park_tcp_agent_proven(t.clone(), log, Ok(proof(2, 200)), None);
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(150, 2))]));
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(180, 3))]));
        assert_eq!(state.tcp_parked_for(&t), 1, "proven with the current key: stays");
        let mut fresh = fresh.unwrap();
        assert!(matches!(fresh.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        // A floor above it takes it too.
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(250, 4))]));
        assert_eq!(state.tcp_parked_for(&t), 0);
    }

    #[test]
    fn a_floor_refuses_older_bindings_also_for_a_fresh_pin_and_drops_the_old_pin_524() {
        let state = EdgeState::<u32>::new();
        let t = token(61);
        state
            .register_with_candidate_checked(t.clone(), 10, cand(1), AgentKeyMode::Enforce, Some(proof(1, 100)), None)
            .expect("pinned");
        // The owner resets the agent key at 150: the live registration under the old pin goes.
        let removed = state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(150, 1))]));
        assert_eq!(removed, vec![10], "the registration proven by the old pin is handed back to close");
        assert_eq!(state.route(&t), None);
        // The old key's binding is refused -- the pin is gone, so only the floor says no.
        assert_eq!(
            state.register_with_candidate_checked(t.clone(), 11, cand(1), AgentKeyMode::Enforce, Some(proof(1, 100)), None),
            Err(AgentKeyReason::StaleBinding)
        );
        // At the floor itself is still too old (the old key's renewal in the second of the reset);
        // one second above is the first that is not.
        assert_eq!(
            state.register_with_candidate_checked(t.clone(), 13, cand(1), AgentKeyMode::Enforce, Some(proof(1, 150)), None),
            Err(AgentKeyReason::StaleBinding)
        );
        // The new key's binding, issued after the reset, is admitted.
        state
            .register_with_candidate_checked(t.clone(), 12, cand(2), AgentKeyMode::Enforce, Some(proof(2, 160)), None)
            .expect("a binding issued after the reset pins");
        // Another tunnel is not affected, and an empty list lifts the floor.
        let other = token(62);
        state
            .register_with_candidate_checked(other.clone(), 20, cand(3), AgentKeyMode::Enforce, Some(proof(3, 100)), None)
            .expect("other tunnel");
        // An answer without the tunnel, or with an older note, lowers nothing (a restored older
        // control-plane database signs lower numbers); only a revoked tunnel's entry goes.
        assert!(state.merge_agent_key_floors(HashMap::new()).is_empty());
        assert_eq!(state.agent_key_floor_for(&t), 150);
        assert!(state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(90, 1))])).is_empty());
        assert_eq!(state.agent_key_floor_for(&t), 150, "the same number does not replace the held note");
        assert!(state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(9_000_000, 0))])).is_empty());
        assert_eq!(state.agent_key_floor_for(&t), 150, "an older number does not, whatever its floor says");
        assert_eq!(
            state.register_with_candidate_checked(t.clone(), 14, cand(1), AgentKeyMode::Enforce, Some(proof(1, 100)), None),
            Err(AgentKeyReason::StaleBinding)
        );
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(400, 2))]));
        assert_eq!(state.agent_key_floor_for(&t), 400, "a newer note raises it");
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&t), note(120, 3))]));
        assert_eq!(state.agent_key_floor_for(&t), 120, "and a still newer one (the operator's) lowers it");
        state.revoke_token(&t);
        state.merge_agent_key_floors(HashMap::new());
        assert_eq!(state.agent_key_floor_for(&t), 0, "the tunnel is gone for good: its entry goes");
        assert!(state.agent_key_floor_for(&other) == 0);
        let db = |id: u8, counter: u64| DbNote { id: [id; 16], counter, sig: [0; 64] };
        state.note_agent_key_db(db(1, 5));
        state.note_agent_key_db(db(1, 3));
        assert_eq!(state.agent_key_db_note().unwrap().counter, 5, "the counter of a database only rises");
        state.merge_agent_key_floors(HashMap::from([(agent_key_token_hash(&other), note(50, 9))]));
        assert_eq!(state.agent_key_floor_for(&other), 50);
        state.note_agent_key_db(db(2, 1));
        assert_eq!(state.agent_key_db_note().unwrap().id, [1; 16], "another database does not replace the note on its own");
        assert_eq!(state.agent_key_floor_for(&other), 50, "and clears nothing");
        state.adopt_agent_key_authority(AuthorityPin { db: [2; 16], key: [5; 32] });
        assert_eq!(state.agent_key_floor_for(&other), 0, "only an operator's acceptance drops the old database's notes");
        assert!(state.agent_key_db_note().is_none());
    }

    #[test]
    fn control_plane_issuers_join_the_env_issuers_and_survive_a_policy_set_524() {
        let state = EdgeState::<u32>::new();
        state.set_agent_key_policy(AgentKeyMode::Log, HashSet::new(), None, vec![[1u8; 32]]);
        state.set_agent_key_cp_issuers(vec![[2u8; 32], [1u8; 32]]);
        assert_eq!(state.agent_key_issuers(), vec![[1u8; 32], [2u8; 32]], "merged, without duplicates");
        state.set_agent_key_policy(AgentKeyMode::Log, HashSet::new(), None, vec![[3u8; 32]]);
        assert_eq!(state.agent_key_issuers(), vec![[3u8; 32], [2u8; 32], [1u8; 32]], "a policy reload keeps the announced keys");
        state.set_agent_key_cp_issuers(Vec::new());
        assert_eq!(state.agent_key_issuers(), vec![[3u8; 32]]);
    }

    #[test]
    fn a_flood_of_made_up_tokens_cannot_keep_a_real_tunnel_from_showing_a_proof_finding_20() {
        let state = EdgeState::<u32>::new();
        for i in 0..(AGENT_KEY_MAX_TRACKED as u32 + 50) {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&i.to_be_bytes());
            state.note_agent_key_violation(
                &RoutingToken(raw),
                AgentKeyReason::Unproven,
                AgentKeyAction::Admitted,
                AgentKeyMode::Log,
                None,
            );
        }
        assert!(state.agent_key_untracked_total() > 0, "the map really was full");
        let real = RoutingToken([0xee; 32]);
        state.note_agent_key_proven(&real);
        assert_eq!(state.agent_key_proofs_admitted_for(&agent_key_token_hash(&real)), 1, "the proof is counted");
        assert!(state.agent_key_ready_for_enforce(&agent_key_token_hash(&real)));
        // A tunnel that has proven something is never the one dropped to make room.
        for i in 0..(AGENT_KEY_MAX_TRACKED as u32 + 50) {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&(i + 10_000).to_be_bytes());
            state.note_agent_key_proven(&RoutingToken(raw));
        }
        assert_eq!(state.agent_key_proofs_admitted_for(&agent_key_token_hash(&real)), 1);
    }

    #[test]
    fn log_admits_a_foreign_proven_key_and_only_counts_it_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(42);
        state
            .register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Log,
                Some(proof(1, 100)),
                None,
            )
            .expect("the first proven registration pins the tunnel");
        let (_id, removed) = state
            .register_with_candidate_checked(
                t.clone(),
                11,
                cand(2),
                AgentKeyMode::Log,
                Some(proof(2, 100)),
                None,
            )
            .expect("Log never refuses");
        assert!(removed.is_empty(), "Log evicts nothing");
        assert_eq!(count(&state, &t, AgentKeyReason::ForeignKey), 1);
        assert_eq!(
            state.route(&t),
            Some(11),
            "Log keeps register_with_candidate_unless_revoked's order: newest wins"
        );
        assert!(
            state
                .register_with_candidate_checked(
                    t.clone(),
                    12,
                    cand(3),
                    AgentKeyMode::Enforce,
                    Some(proof(1, 100)),
                    None,
                )
                .is_ok(),
            "the pin is unchanged, so the pinned key still passes on Enforce"
        );
    }

    #[test]
    fn enforce_refuses_an_unproven_registration_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(43);
        assert_eq!(
            state.register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Enforce,
                None,
                None,
            ),
            Err(AgentKeyReason::Unproven)
        );
        assert!(!state.is_known(&t), "nothing was registered");
    }

    #[test]
    fn enforce_set_after_the_caller_read_log_still_refuses_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(45);
        let mut enforce_set = HashSet::new();
        enforce_set.insert(agent_key_token_hash(&t));
        state.set_agent_key_policy(AgentKeyMode::Log, enforce_set, None, Vec::new());
        assert_eq!(
            state.register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Log,
                None,
                None,
            ),
            Err(AgentKeyReason::Unproven),
            "a mode read before the switch must not admit into an enforced tunnel"
        );
        assert!(!state.is_known(&t), "nothing was registered");
        assert!(
            state
                .park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None)
                .is_none(),
            "the TCP fallback is judged by the mode in force as well"
        );
        assert_eq!(state.tcp_parked_for(&t), 0, "nothing was parked");
    }

    #[test]
    fn a_caller_that_read_enforce_is_not_downgraded_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(46);
        assert!(
            state
                .park_tcp_agent_checked(t.clone(), AgentKeyMode::Enforce, None)
                .is_none(),
            "Enforce read by the caller stands even if the policy says Log by now"
        );
    }

    #[test]
    fn log_names_the_unproven_shape_per_tunnel_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let alone = token(44);
        for (handle, port) in [(10, 1), (11, 2)] {
            state
                .register_with_candidate_checked(
                    alone.clone(),
                    handle,
                    cand(port),
                    AgentKeyMode::Log,
                    None,
                    None,
                )
                .expect("Log admits an unproven registration");
        }
        assert_eq!(count(&state, &alone, AgentKeyReason::Unproven), 1);
        assert_eq!(count(&state, &alone, AgentKeyReason::SecondUnproven), 1);

        let beside = token(45);
        state
            .register_with_candidate_checked(
                beside.clone(),
                20,
                cand(3),
                AgentKeyMode::Log,
                Some(proof(1, 100)),
                None,
            )
            .expect("proven registrations are admitted");
        state
            .register_with_candidate_checked(
                beside.clone(),
                21,
                cand(4),
                AgentKeyMode::Log,
                None,
                None,
            )
            .expect("Log admits an unproven registration next to a proven one");
        assert_eq!(
            count(&state, &beside, AgentKeyReason::UnprovenBesideProven),
            1
        );
        assert_eq!(count(&state, &beside, AgentKeyReason::Unproven), 0);
    }

    #[test]
    fn a_newer_binding_repins_and_hands_back_the_old_handle_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(46);
        state
            .register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Enforce,
                Some(proof(1, 100)),
                None,
            )
            .expect("the first proven registration pins the tunnel");
        let (_id, removed) = state
            .register_with_candidate_checked(
                t.clone(),
                11,
                cand(2),
                AgentKeyMode::Enforce,
                Some(proof(2, 200)),
                None,
            )
            .expect("a strictly newer proven binding takes the tunnel over");
        assert_eq!(
            removed,
            vec![10],
            "exactly the old pin's handle comes back for the caller to close"
        );
        assert_eq!(state.route(&t), Some(11));
        assert_eq!(
            state.register_with_candidate_checked(
                t.clone(),
                12,
                cand(3),
                AgentKeyMode::Enforce,
                Some(proof(3, 150)),
                None,
            ),
            Err(AgentKeyReason::StaleBinding),
            "a binding older than the pin is stale, not a repin"
        );
        assert_eq!(state.route(&t), Some(11));
    }

    #[test]
    fn remove_registration_drops_the_proven_id_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(47);
        let (proven_id, _) = state
            .register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Log,
                Some(proof(1, 100)),
                None,
            )
            .expect("proven registrations are admitted");
        state
            .register_with_candidate_checked(t.clone(), 11, cand(2), AgentKeyMode::Log, None, None)
            .expect("Log admits an unproven registration");
        assert_eq!(count(&state, &t, AgentKeyReason::UnprovenBesideProven), 1);

        state.remove_registration(&t, proven_id);
        state
            .register_with_candidate_checked(t.clone(), 12, cand(3), AgentKeyMode::Log, None, None)
            .expect("Log admits an unproven registration");
        assert_eq!(
            count(&state, &t, AgentKeyReason::UnprovenBesideProven),
            1,
            "the proven registration is gone, so nothing sits beside it any more"
        );
        assert_eq!(count(&state, &t, AgentKeyReason::SecondUnproven), 1);
    }

    #[test]
    fn a_revoked_token_is_refused_before_the_key_check_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(48);
        state.revoke_token(&t);
        assert_eq!(
            state.register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Log,
                Some(proof(1, 100)),
                None,
            ),
            Err(AgentKeyReason::Revoked)
        );
        assert!(!state.is_known(&t));
        assert!(state
            .park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None)
            .is_none());
        assert!(!state.has_tcp_agent(&t));
    }

    #[test]
    fn tcp_parks_count_as_unproven_and_enforce_refuses_them_agent_key_049() {
        let state = EdgeState::<u32>::new();
        let t = token(49);
        assert!(
            state
                .park_tcp_agent_checked(t.clone(), AgentKeyMode::Enforce, None)
                .is_none(),
            "the fallback carries no proof, so Enforce refuses it"
        );
        assert!(!state.has_tcp_agent(&t), "Enforce parks nothing");
        assert_eq!(count(&state, &t, AgentKeyReason::UnprovenTcp), 1);

        let parked = state.park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None);
        assert!(parked.is_some(), "Log parks as it does today");
        assert!(state.has_tcp_agent(&t));
        assert_eq!(count(&state, &t, AgentKeyReason::UnprovenTcp), 2);

        state
            .register_with_candidate_checked(
                t.clone(),
                10,
                cand(1),
                AgentKeyMode::Log,
                Some(proof(1, 100)),
                None,
            )
            .expect("proven registrations are admitted");
        let after_proof = state.park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None);
        assert!(
            after_proof.is_some(),
            "B4: a proven QUIC registration does not make the next TCP park proven"
        );
        assert_eq!(
            count(&state, &t, AgentKeyReason::UnprovenTcp),
            3,
            "every TCP park counts, even from an Agent already proven over QUIC"
        );
        assert!(
            !state.agent_key_ready_for_enforce(&agent_key_token_hash(&t)),
            "a tunnel that still uses the fallback never reaches Enforce"
        );
    }

    #[test]
    fn register_host_refuses_a_revoked_token_411() {
        // #411: neither the QUIC 'H' arm nor the TCP-fallback 'B' arm checked
        // revocation before calling `register_host` -- fixed inside
        // `register_host` itself so no caller can forget it.
        let state = EdgeState::<u32>::new();
        let t = token(5);
        state.revoke_token(&t);
        assert_eq!(
            state.register_host("revoked.example", t),
            Err(HostBindRefusal::Revoked),
            "a revoked token must never be able to bind a public hostname"
        );
        assert_eq!(state.route_host("revoked.example"), None);
    }

    #[test]
    fn revoke_and_register_race_never_leaves_a_revoked_token_registered_421() {
        // #421: real, multi-threaded proof that the TOCTOU this issue described
        // is actually closed, not just that the individual functions look right
        // in isolation. Before the fix, `register_with_candidate_unless_revoked`'s
        // predecessor did a bare `is_revoked` read, then a SEPARATE
        // `register_with_candidate` call with no lock spanning both -- a
        // concurrent `revoke_token` that ran entirely inside that gap left the
        // token both revoked AND registered, permanently (nothing ever swept it
        // again). Hammering register/revoke concurrently from real OS threads
        // and asserting the invariant after every round is the same "prove the
        // actual property, not just that code changed" style used elsewhere
        // this session for concurrency claims.
        use std::sync::Arc;

        let state = Arc::new(EdgeState::new());

        // A FRESH token every round (revocation is permanent in the real API,
        // so reusing one token would only genuinely race on round 0 -- every
        // later round would see `is_revoked` already true before its threads
        // even start, which can't exercise the timing-sensitive window this
        // test exists to stress).
        for round in 0u32..300 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&round.to_be_bytes());
            let t = RoutingToken(bytes);

            let mut handles = Vec::new();
            for i in 0..4u16 {
                let state = Arc::clone(&state);
                let t = t.clone();
                handles.push(std::thread::spawn(move || {
                    let addr = format!("127.0.0.1:{}", 10_000 + i).parse().unwrap();
                    let _ = state.register_with_candidate_unless_revoked(t, u32::from(i), addr);
                }));
            }
            {
                let state = Arc::clone(&state);
                let t = t.clone();
                handles.push(std::thread::spawn(move || {
                    state.revoke_token(&t);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }

            // The invariant this issue exists to guarantee: once revoked (and
            // every round DOES revoke it), the token can never be found with a
            // live registration, no matter how the register/revoke threads in
            // this round happened to interleave.
            assert!(state.is_revoked(&t), "sanity: revoke always runs each round");
            assert!(
                !state.is_known(&t),
                "round {round}: a revoked token ended up with a live registration -- the race is not closed"
            );
        }
    }

    #[test]
    fn revoke_and_browser_plane_admit_race_never_leaves_a_revoked_token_parked_665() {
        // #665: `admit_tcp_agent_b` (serve.rs's shared 'B'/'L'/'F' admission body)
        // calls `register_host` then, separately, parks -- two independent
        // `registration_lock` acquisitions, not one held across both. Before this
        // fix the second step was a plain `park_tcp_agent`, which never checks
        // revocation at all, so a `revoke_token` landing in the gap between the
        // two acquisitions left a revoked token parked as a live waiting Agent
        // anyway. Same "prove the actual property with real threads" style as
        // #421's `revoke_and_register_race_never_leaves_a_revoked_token_registered_421`
        // -- this races the exact two-call composition `admit_tcp_agent_b` now
        // performs (`register_host` then `park_tcp_agent_unless_revoked`), not
        // just one of the two primitives in isolation.
        use std::sync::Arc;

        let state: Arc<EdgeState<u32>> = Arc::new(EdgeState::new());

        for round in 0u32..300 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&round.to_be_bytes());
            let t = RoutingToken(bytes);
            let host = format!("round-{round}.example");
            state.authorize_host(&host, t.clone());

            let mut handles = Vec::new();
            {
                let state = Arc::clone(&state);
                let t = t.clone();
                let host = host.clone();
                handles.push(std::thread::spawn(move || {
                    // Mirrors admit_tcp_agent_b's own two-step body exactly.
                    if state.register_host(&host, t.clone()).is_ok() {
                        let _ = state.park_tcp_agent_unless_revoked(t);
                    }
                }));
            }
            {
                let state = Arc::clone(&state);
                let t = t.clone();
                handles.push(std::thread::spawn(move || {
                    state.revoke_token(&t);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }

            assert!(state.is_revoked(&t), "sanity: revoke always runs each round");
            assert!(
                !state.has_tcp_agent(&t),
                "round {round}: a revoked token ended up parked as a live waiting TCP-fallback agent -- the race is not closed"
            );
        }
    }

    #[test]
    fn seed_revoked_tokens_blocks_registration_without_touching_a_live_one_327() {
        // #327: boot-time replay from the control plane's durable record must
        // block re-registration of a previously-revoked token, exactly like a
        // live `revoke_token` call would -- but must never tear down anything,
        // since at boot there's nothing registered yet to tear down.
        let state = EdgeState::new();
        let seeded = token(20);
        let live = token(21);
        assert_eq!(state.active_tunnels(), 0, "sanity: nothing registered before seeding");

        state.seed_revoked_tokens(vec![seeded.clone()]);
        assert!(state.is_revoked(&seeded));
        assert_eq!(state.active_tunnels(), 0, "seeding never registers or removes anything");

        // The seeded token can't be registered (mirrors a live revoke's effect).
        assert!(state.register_unless_revoked(seeded, 1u32).is_none());
        // An unrelated, unrevoked token still registers normally.
        assert!(state.register_unless_revoked(live.clone(), 2u32).is_some());
        assert!(!state.is_revoked(&live));
        assert_eq!(state.active_tunnels(), 1);
    }

    #[test]
    fn route_unknown_is_none() {
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.route(&token(9)), None);
        assert!(!state.is_known(&token(9)));
    }

    #[test]
    fn redundant_agents_fail_over_on_registration_drop() {
        // #8 R1: two Agents register the same token; routing prefers the most
        // recent, and evicting one registration fails over to the other without
        // disturbing it — the whole point of Agent redundancy.
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(1);
        let a = state.register(t.clone(), 10); // Agent A
        let b = state.register(t.clone(), 20); // Agent B (more recent)
        assert_eq!(state.registration_count(&t), 2, "both agents registered");
        assert_eq!(state.route(&t), Some(20), "most-recent agent serves");
        // #359: one token, two redundant registrations -- active_tunnels counts
        // the token once, total_registrations counts each real registration.
        assert_eq!(state.active_tunnels(), 1, "one distinct token, however many redundant agents");
        assert_eq!(state.total_registrations(), 2);

        // Agent B's connection drops → evict just B → fail over to A.
        state.remove_registration(&t, b);
        assert_eq!(state.route(&t), Some(10), "failover to the surviving agent");
        assert_eq!(state.registration_count(&t), 1);
        assert!(state.is_known(&t), "tunnel still up on one agent");
        assert_eq!(state.active_tunnels(), 1, "the token is still live on the surviving agent");
        assert_eq!(state.total_registrations(), 1);

        // Evicting an already-gone id is a no-op (idempotent) -- must not
        // double-decrement the gauges for a registration that was never real.
        state.remove_registration(&t, b);
        assert_eq!(state.route(&t), Some(10));
        assert_eq!(state.active_tunnels(), 1, "a no-op eviction must not touch the gauge");
        assert_eq!(state.total_registrations(), 1, "a no-op eviction must not touch the gauge");

        // Last agent drops → tunnel is gone and its metadata is cleaned up.
        state.remove_registration(&t, a);
        assert_eq!(state.route(&t), None, "no agents left");
        assert!(!state.is_known(&t));
        assert_eq!(state.registration_count(&t), 0);
        assert_eq!(state.active_tunnels(), 0, "the last real registration is gone");
        assert_eq!(state.total_registrations(), 0);
    }

    #[test]
    fn remove_drops_route() {
        let state = EdgeState::new();
        state.register(token(1), 42u32);
        state.remove(&token(1));
        assert_eq!(state.route(&token(1)), None);
        assert!(!state.is_known(&token(1)));
    }

    #[test]
    fn register_with_candidate_records_and_routes() {
        let state = EdgeState::new();
        let cand: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
        state.register_with_candidate(token(2), 7u32, cand);
        assert_eq!(state.route(&token(2)), Some(7), "handle routable");
        assert_eq!(state.candidate(&token(2)), Some(cand), "candidate recorded");
    }

    #[test]
    fn remove_registration_never_leaves_a_live_agent_without_its_candidate_282() {
        // #282: a concurrent register_with_candidate that races a remove_registration
        // teardown for the same token must never end up "live in agents but missing
        // its candidate/hosts" -- exercised as a stress test (genuine thread
        // concurrency, not a hand-crafted single interleaving) because the four maps
        // involved are independent mutexes with no combined lock; this can't assert
        // zero residual race window (documented on remove_registration itself), only
        // that the invariant holds under real contention across many iterations.
        use std::sync::Arc;
        let state = Arc::new(EdgeState::<u32>::new());
        let t = token(42);
        let cand: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();

        std::thread::scope(|scope| {
            for _ in 0..4 {
                let state = Arc::clone(&state);
                let t = t.clone();
                scope.spawn(move || {
                    for i in 0..200u64 {
                        let id = state.register_with_candidate(t.clone(), i as u32, cand);
                        // The invariant this bug violated: while this registration is
                        // live, its candidate must be present.
                        if state.registration_count(&t) > 0 {
                            assert!(
                                state.candidate(&t).is_some(),
                                "a live registration with no candidate (#282 regression)"
                            );
                        }
                        state.remove_registration(&t, id);
                    }
                });
            }
        });
    }

    #[test]
    fn remove_registration_leaves_hostname_routing_intact_when_a_tcp_fallback_agent_is_still_live_661() {
        // #661: found live via a real field trial -- a token's hostname binding
        // can be served by EITHER transport (QUIC 'agents' or the TCP-fallback
        // pool), but remove_registration used to decide whether to wipe the
        // hostname route by looking ONLY at whether the QUIC 'agents' map for
        // this token had gone empty. A perfectly healthy, still-parked
        // TCP-fallback registration for the SAME token got its real, working
        // hostname routing wiped the moment an unrelated QUIC registration
        // (e.g. a stale reprobe connection finally detected as dead) reached
        // zero -- stranding real traffic with nothing to automatically
        // re-populate the route.
        let state = EdgeState::<u32>::new();
        let t = token(61);
        let cand: std::net::SocketAddr = "203.0.113.9:4433".parse().unwrap();

        // A live TCP-fallback registration for this token -- keep the receiver
        // alive so `has_tcp_agent` sees it as live, same as a real parked pool
        // worker awaiting a Client.
        let _parked = state.park_tcp_agent(t.clone());
        assert!(state.has_tcp_agent(&t), "the park above must register as live");

        // The token's ONLY hostname binding was actually established via the
        // TCP-fallback ('B'/'L') path in the real bug -- register_host is the
        // same call either transport uses.
        state.register_host("kali.test", t.clone()).expect("hostname binds cleanly");
        assert_eq!(state.route_host("kali.test"), Some(t.clone()), "sanity: routed before teardown");

        // A SEPARATE, unrelated QUIC registration for the same token (e.g. a
        // stale reprobe) now gets torn down.
        let id = state.register_with_candidate(t.clone(), 1u32, cand);
        state.remove_registration(&t, id);

        assert_eq!(
            state.route_host("kali.test"),
            Some(t.clone()),
            "a live TCP-fallback registration must keep the hostname routed even after \
             an unrelated QUIC registration for the same token is torn down (#661 regression)"
        );
    }

    #[test]
    fn candidate_unknown_is_none() {
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.candidate(&token(9)), None);
    }

    #[test]
    fn remove_drops_candidate() {
        let state = EdgeState::new();
        let cand: std::net::SocketAddr = "198.51.100.4:4433".parse().unwrap();
        state.register_with_candidate(token(3), 1u32, cand);
        state.remove(&token(3));
        assert_eq!(state.candidate(&token(3)), None);
    }

    #[test]
    fn advertise_and_look_up_direct_endpoint() {
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        state.advertise_direct(token(4), addr, vec![1, 2, 3, 4]);
        assert_eq!(state.direct_endpoint(&token(4)), Some((addr, vec![1, 2, 3, 4])));
        assert_eq!(state.direct_endpoint(&token(5)), None, "unknown → None");
    }

    #[test]
    fn remove_drops_direct_endpoint() {
        let state = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        state.advertise_direct(token(6), addr, vec![9, 9]);
        state.register(token(6), 1u32);
        state.remove(&token(6));
        assert_eq!(state.direct_endpoint(&token(6)), None);
    }

    /// #665: unlike every other registration arm ('A'/'K'/'H'), `advertise_direct`
    /// had no revocation check at all -- a revoked Agent's own reconnect loop
    /// could deterministically (no race needed) keep re-advertising a direct
    /// endpoint forever, which a client could then dial to reach the origin P2P
    /// directly, bypassing `until_revoked()` entirely.
    #[test]
    fn advertise_direct_refuses_a_revoked_token_665() {
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let revoked = token(7);
        state.revoke_token(&revoked);
        assert!(
            !state.advertise_direct(revoked.clone(), addr, vec![1, 2, 3]),
            "a revoked token must never acquire a live direct-path advertisement"
        );
        assert_eq!(state.direct_endpoint(&revoked), None, "the refused advertisement must not be recorded");

        let live = token(8);
        assert!(state.advertise_direct(live.clone(), addr, vec![4, 5, 6]), "an unrevoked token advertises normally");
        assert_eq!(state.direct_endpoint(&live), Some((addr, vec![4, 5, 6])));
    }

    fn many_token(i: usize) -> RoutingToken {
        let mut t = [0u8; 32];
        t[..8].copy_from_slice(&(i as u64).to_be_bytes());
        t[31] = 0xd1;
        RoutingToken(t)
    }

    #[test]
    fn advertise_direct_is_bounded_and_evicts_unregistered_entries_first() {
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        assert!(
            !state.advertise_direct(token(1), addr, vec![0; DIRECT_CERT_MAX_LEN + 1]),
            "oversized certificate refused"
        );
        assert_eq!(state.direct_endpoint(&token(1)), None);

        // Flood: fill the map with tokens that never register.
        for i in 0..DIRECT_ENDPOINTS_MAX {
            assert!(state.advertise_direct(many_token(i), addr, vec![1]));
        }
        assert_eq!(state.direct.read_safe().len(), DIRECT_ENDPOINTS_MAX);
        // A legitimate Agent still gets in, displacing a flooded entry; the map stays bounded.
        assert!(state.advertise_direct(token(2), addr, vec![2]));
        assert_eq!(state.direct_endpoint(&token(2)), Some((addr, vec![2])));
        assert_eq!(state.direct.read_safe().len(), DIRECT_ENDPOINTS_MAX);
        // Re-advertising an existing entry never needs room.
        assert!(state.advertise_direct(token(2), addr, vec![3]));
    }

    #[test]
    fn advertise_direct_eventually_finds_an_evictable_entry_behind_live_ones() {
        // All but one entry belong to live tunnels: the bounded sample must not keep
        // looking at the same live keys forever.
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        for i in 0..DIRECT_ENDPOINTS_MAX - 1 {
            state.register(many_token(i), i as u32);
            assert!(state.advertise_direct(many_token(i), addr, vec![1]));
        }
        assert!(state.advertise_direct(token(4), addr, vec![1]), "the single unregistered entry");
        let attempts = DIRECT_ENDPOINTS_MAX / DIRECT_EVICTION_SAMPLE + 1;
        let admitted = (0..attempts).any(|_| state.advertise_direct(token(5), addr, vec![2]));
        assert!(admitted, "rotation reaches the evictable entry within one full pass");
        assert_eq!(state.direct_endpoint(&token(4)), None, "it was the one evicted");
        assert!(state.direct_endpoint(&many_token(0)).is_some(), "live tunnels untouched");
    }

    #[test]
    fn advertise_direct_never_evicts_a_live_tunnel() {
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        for i in 0..DIRECT_ENDPOINTS_MAX {
            state.register(many_token(i), i as u32);
            assert!(state.advertise_direct(many_token(i), addr, vec![1]));
        }
        assert!(!state.advertise_direct(token(3), addr, vec![1]), "full of live tunnels: refuse, don't evict");
        assert!(state.direct_endpoint(&many_token(0)).is_some());
    }

    /// #665: belt-and-suspenders alongside `advertise_direct`'s own refusal --
    /// even if a stale entry somehow still exists in `self.direct` for a token
    /// that gets revoked afterward, `direct_endpoint` must never hand it out.
    #[test]
    fn direct_endpoint_returns_none_for_a_revoked_token_even_with_a_stale_entry_665() {
        let state: EdgeState<u32> = EdgeState::new();
        let addr: std::net::SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let t = token(9);
        assert!(state.advertise_direct(t.clone(), addr, vec![7, 7]), "advertised while still live");
        assert_eq!(state.direct_endpoint(&t), Some((addr, vec![7, 7])), "readable before revoke");

        state.revoke_token(&t);
        assert_eq!(
            state.direct_endpoint(&t),
            None,
            "must return the no-endpoint sentinel once revoked, even though revoke_token's own \
             self.direct sweep already independently removes the entry"
        );
    }

    #[tokio::test]
    async fn tcp_agent_park_then_deliver_hands_over_the_stream() {
        // issue #3 / P1.2c-3: a parked TCP agent receives the Client's stream.
        let state: EdgeState<u32> = EdgeState::new();
        let rx = state.park_tcp_agent(token(7));
        assert!(state.has_tcp_agent(&token(7)));
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(
            state.deliver_to_tcp_agent(&token(7), client).is_ok(),
            "delivery to a parked agent succeeds"
        );
        assert!(rx.await.is_ok(), "the agent receives the client stream");
        assert!(!state.has_tcp_agent(&token(7)), "registration consumed (single-use)");
    }

    #[tokio::test]
    async fn the_tcp_fallback_path_is_visible_in_metrics_not_silently_invisible() {
        // Live incident, 2026-08-13 (sort.bunsenbrenner.org): the TLS-TCP fallback
        // path used to touch NO metric at all -- park_tcp_agent writes to its own
        // `tcp_agents` map, while only the QUIC `register_locked` bumped
        // registrations/active_tunnels/total_registrations. An Agent reachable only
        // over :4433 (the normal case when a network blocks the QUIC ports) was
        // therefore indistinguishable, in every metric, from an Agent that never
        // connected at all: the counters stayed flat no matter how often it
        // reconnected or served traffic. Two independent observers read those flat
        // counters and drew opposite, equally-wrong conclusions. Pin the fix.
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.tcp_parks_total(), 0);
        assert_eq!(state.tcp_parked(), 0);
        assert_eq!(state.tcp_deliveries_total(), 0);

        let rx = state.park_tcp_agent(token(21));
        assert_eq!(state.tcp_parks_total(), 1, "a park is counted -- this is the churn signal");
        assert_eq!(state.tcp_parked(), 1, "and is visible as currently-waiting");

        // The QUIC-only metrics stay flat, exactly as before -- that is correct
        // (no QUIC registration happened) and is precisely why the fallback needs
        // its own series rather than being folded into theirs.
        assert_eq!(state.active_tunnels(), 0, "fallback parks are not QUIC registrations");
        assert_eq!(state.registrations_total(), 0);

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(state.deliver_to_tcp_agent(&token(21), client).is_ok());
        assert!(rx.await.is_ok());
        assert_eq!(state.tcp_deliveries_total(), 1, "a consumed slot is counted");
        assert_eq!(state.tcp_parked(), 0, "and no longer counted as waiting");
        assert_eq!(state.tcp_parks_total(), 1, "the cumulative park count does not decrease");

        // Churn is legible: a pool that keeps re-parking drives parks_total up while
        // the gauge oscillates -- the signal that was missing during the incident.
        for _ in 0..3 {
            let _rx = state.park_tcp_agent(token(21));
            let c: BoxedStream = Box::new(tokio::io::duplex(16).0);
            let _ = state.deliver_to_tcp_agent(&token(21), c);
        }
        assert_eq!(state.tcp_parks_total(), 4, "every re-park is visible");
        assert_eq!(state.tcp_parked(), 0);
    }

    #[tokio::test]
    async fn tcp_parked_for_is_per_token_and_never_leaks_across_tokens_589() {
        // #589: `tcp_parked_for` (#544) had zero test coverage before CADS-Tunnel#589
        // started leaning on it in the "no agent tunnel" error enrichment -- the
        // operator-visible pool-depth number at give-up time now depends on this
        // being right per-token, not just in aggregate.
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.tcp_parked_for(&token(40)), 0, "an unknown token has no parked slots");

        let _rx_a1 = state.park_tcp_agent(token(40));
        assert_eq!(state.tcp_parked_for(&token(40)), 1);
        assert_eq!(state.tcp_parked_for(&token(41)), 0, "a different token is unaffected");

        let _rx_a2 = state.park_tcp_agent(token(40));
        assert_eq!(state.tcp_parked_for(&token(40)), 2, "additive -- both parks count (#229)");

        let _rx_b1 = state.park_tcp_agent(token(41));
        assert_eq!(state.tcp_parked_for(&token(40)), 2, "still unaffected by the other token");
        assert_eq!(state.tcp_parked_for(&token(41)), 1);

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(state.deliver_to_tcp_agent(&token(40), client).is_ok());
        assert_eq!(state.tcp_parked_for(&token(40)), 1, "one slot consumed, one remains");
    }

    #[tokio::test]
    async fn a_parked_slot_whose_agent_vanished_still_leaves_the_gauge_consistent() {
        // The receiver being dropped (agent gone) must not leak the gauge: the slot
        // is consumed either way, otherwise tcp_parked drifts upward forever and
        // becomes as misleading as the missing metric it replaced.
        let state: EdgeState<u32> = EdgeState::new();
        let rx = state.park_tcp_agent(token(22));
        assert_eq!(state.tcp_parked(), 1);
        drop(rx); // the agent went away before a client arrived

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let res = state.deliver_to_tcp_agent(&token(22), client);
        assert!(res.is_err(), "a vanished agent hands the stream back");
        assert_eq!(state.tcp_parked(), 0, "the slot is still released -- no gauge leak");
        assert_eq!(state.tcp_deliveries_total(), 0, "but it is NOT counted as a delivery");
    }

    #[tokio::test]
    async fn the_production_park_path_counts_metrics_and_the_gauge_never_wraps_510() {
        // #510: `park_tcp_agent_unless_revoked` -- the path the production 'A'/'K'
        // roles take -- used to skip both counters while `deliver_to_tcp_agent`
        // always decremented the gauge, so the FIRST delivery wrapped tcp_parked
        // to u64::MAX and /metrics reported nonsense from then on.
        let state: EdgeState<u32> = EdgeState::new();
        let rx = state.park_tcp_agent_unless_revoked(token(23)).expect("not revoked");
        assert_eq!(state.tcp_parks_total(), 1, "the production path counts the park");
        assert_eq!(state.tcp_parked(), 1, "and the gauge");

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(state.deliver_to_tcp_agent(&token(23), client).is_ok());
        assert!(rx.await.is_ok());
        assert_eq!(state.tcp_parked(), 0, "gauge returns to 0 -- no u64 wrap");

        // Even a miscounted extra decrement must saturate at 0, never wrap: the
        // gauge is an operator-facing reading, and u64::MAX reads as an outage.
        let stray: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let _rx2 = state.park_tcp_agent(token(23));
        let _ = state.deliver_to_tcp_agent(&token(23), stray);
        let extra: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let _ = state.deliver_to_tcp_agent(&token(23), extra); // no slot: Err, no decrement
        assert_eq!(state.tcp_parked(), 0, "saturated, not wrapped");
    }

    /// #522: the periodic reaper drops DEAD TCP-fallback parks (dropped receivers)
    /// without touching live ones, keeping the gauge honest -- the fix for corpse
    /// accumulation between browser deliveries (a crash-loop / duplicate-process
    /// flood that eventually left a token with only dead parks and 000'd it).
    #[tokio::test]
    async fn reap_dead_tcp_parks_drops_corpses_keeps_live_and_fixes_the_gauge_522() {
        let state: EdgeState<u32> = EdgeState::new();
        // Two tokens: token 30 gets 3 parks (2 will die), token 31 gets 1 (stays live).
        let d1 = state.park_tcp_agent(token(30));
        let live30 = state.park_tcp_agent(token(30));
        let d2 = state.park_tcp_agent(token(30));
        let live31 = state.park_tcp_agent(token(31));
        assert_eq!(state.tcp_parked(), 4);
        drop(d1);
        drop(d2); // two corpses on token 30

        let reaped = state.reap_dead_tcp_parks();
        assert_eq!(reaped, 2, "exactly the two dropped receivers are reaped");
        assert_eq!(state.tcp_reaped_total(), 2, "the reaped counter tracks it for /metrics");
        assert_eq!(state.tcp_parked(), 2, "gauge reflects only the live pool now");
        assert!(state.has_tcp_agent(&token(30)), "the live park on token 30 survives");
        assert!(state.has_tcp_agent(&token(31)), "the untouched token stays");

        // A live park still delivers after a reap -- the reaper never harmed it.
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(state.deliver_to_tcp_agent(&token(30), client).is_ok());
        assert!(live30.await.is_ok());
        // Reaping again with everything either delivered or live is a no-op.
        drop(live31); // now token 31's only park is a corpse
        assert_eq!(state.reap_dead_tcp_parks(), 1);
        assert!(!state.has_tcp_agent(&token(31)), "the emptied token's queue is dropped");
        assert_eq!(state.tcp_parked(), 0);
    }

    #[test]
    fn reap_tick_secs_ago_distinguishes_never_ticked_from_a_recent_tick_775() {
        // #775: found live 2026-09-08 -- tcp_reaped_total staying flat is equally
        // consistent with "reaper alive, nothing dead to reap" and "reaper's
        // detached tick loop panicked and silently died". This is the liveness
        // signal that actually distinguishes them.
        let state: EdgeState<u32> = EdgeState::new();
        assert_eq!(state.reap_tick_secs_ago(1_000), None, "never ticked yet (fresh state)");

        state.note_reap_tick(1_000);
        assert_eq!(state.reap_tick_secs_ago(1_000), Some(0), "just ticked, 0s ago");
        assert_eq!(state.reap_tick_secs_ago(1_015), Some(15), "15s have passed since that tick");

        // A later tick moves the clock forward regardless of whether anything was
        // reaped that time -- the whole point is it's independent of tcp_reaped_total.
        state.note_reap_tick(1_015);
        assert_eq!(state.reap_tick_secs_ago(1_015), Some(0), "fresh tick resets the age");
    }

    #[test]
    fn age_out_stale_history_prunes_only_a_dead_tokens_old_entries_775() {
        // CADS-Tunnel#775 item 1: tunnel_bytes/last_seen otherwise grow forever, one
        // entry per distinct routing token the operator has ever provisioned.
        let state: EdgeState<u32> = EdgeState::new();

        // A token that relayed once, long ago, and is not registered on either
        // transport right now -- exactly the case that must age out.
        let dead = token(50);
        state.note_relay(&dead, 10, 20, RelayKind::DataPlane);
        let long_ago = EdgeState::<u32>::wall_now().saturating_sub(100);
        state.note_connected(&dead, long_ago, crate::tunnel_history::TRANSPORT_TCP_FALLBACK);

        // A token seen just as long ago, but STILL currently registered (QUIC) --
        // must survive regardless of how stale last_seen looks.
        let quiet_but_live = token(51);
        state.register(quiet_but_live.clone(), 1u32);
        state.note_connected(&quiet_but_live, long_ago, crate::tunnel_history::TRANSPORT_QUIC);

        // A token seen recently -- must survive, it isn't old enough yet.
        let recent = token(52);
        state.note_relay(&recent, 1, 1, RelayKind::DataPlane);

        assert_eq!(
            state.age_out_stale_history(EdgeState::<u32>::wall_now(), 50),
            1,
            "only the dead, truly-stale token is pruned"
        );

        let (_since, seen) = state.connection_timing(&dead);
        assert!(seen.is_none(), "dead token's last_seen is gone");
        assert_eq!(state.tunnel_bytes(&dead), (0, 0), "dead token's byte counters are gone too");

        let (_since, seen) = state.connection_timing(&quiet_but_live);
        assert!(seen.is_some(), "still-registered token's last_seen survives despite its age");

        let (_since, seen) = state.connection_timing(&recent);
        assert!(seen.is_some(), "recently-seen token is untouched");
    }

    #[tokio::test]
    async fn deliver_draining_consumes_dead_slots_and_hands_back_when_none_live_510() {
        // #510: the drain loop (#505) lived inline on the primary serve paths only;
        // this pins the shared entry point both primary AND recovery paths use now.
        let state: EdgeState<u32> = EdgeState::new();
        let dead = state.park_tcp_agent(token(24));
        drop(dead); // agent vanished -- stale dead slot at the FRONT of the queue
        let live = state.park_tcp_agent(token(24));

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(
            state.deliver_to_tcp_agent_draining(&token(24), client).is_ok(),
            "a dead slot in front must be drained, not fail the delivery"
        );
        assert!(live.await.is_ok(), "the live agent behind it receives the stream");
        assert_eq!(state.tcp_parked(), 0, "both slots consumed, gauge consistent");

        // All slots dead: the stream comes back so the caller can fall through
        // to the QUIC registration instead of failing terminally.
        drop(state.park_tcp_agent(token(24)));
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(
            state.deliver_to_tcp_agent_draining(&token(24), client).is_err(),
            "no live slot: the stream is handed back for the QUIC fall-through"
        );
        assert_eq!(state.tcp_parked(), 0);
    }

    #[tokio::test]
    async fn deliver_without_parked_tcp_agent_returns_the_stream() {
        let state: EdgeState<u32> = EdgeState::new();
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(
            state.deliver_to_tcp_agent(&token(8), client).is_err(),
            "no parked agent → stream handed back so the caller can fall through"
        );
    }

    #[tokio::test]
    async fn remove_drops_parked_tcp_agent() {
        let state: EdgeState<u32> = EdgeState::new();
        let _rx = state.park_tcp_agent(token(9));
        state.remove(&token(9));
        assert!(!state.has_tcp_agent(&token(9)));
    }

    #[tokio::test]
    async fn wait_for_tcp_agent_returns_immediately_when_already_parked() {
        let state: EdgeState<u32> = EdgeState::new();
        let _rx = state.park_tcp_agent(token(10));
        let waited = tokio::time::timeout(
            Duration::from_millis(50),
            state.wait_for_tcp_agent(&token(10), Duration::from_secs(5)),
        )
        .await
        .expect("must not block when a registration is already parked");
        assert!(waited);
    }

    #[tokio::test]
    async fn wait_for_tcp_agent_wakes_up_when_a_registration_arrives_during_the_wait() {
        // #229 follow-up: a momentarily-exhausted pool (a burst of parallel
        // browser connections) should be caught by a short bounded wait once
        // the Agent's next worker cycles round and parks a fresh registration,
        // rather than the Client failing outright.
        let state: std::sync::Arc<EdgeState<u32>> = std::sync::Arc::new(EdgeState::new());
        assert!(!state.has_tcp_agent(&token(11)));

        let s = state.clone();
        let waiter = tokio::spawn(async move { s.wait_for_tcp_agent(&token(11), Duration::from_secs(5)).await });

        // Give the waiter a moment to actually be polling `notified()` before
        // the registration lands, then park one.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _rx = state.park_tcp_agent(token(11));

        let waited = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("wait_for_tcp_agent must return promptly once a registration lands")
            .expect("task did not panic");
        assert!(waited);
    }

    #[tokio::test]
    async fn wait_for_tcp_agent_times_out_when_nothing_arrives() {
        let state: EdgeState<u32> = EdgeState::new();
        let waited = tokio::time::timeout(
            Duration::from_secs(1),
            state.wait_for_tcp_agent(&token(12), Duration::from_millis(50)),
        )
        .await
        .expect("wait_for_tcp_agent must respect its own timeout");
        assert!(!waited);
    }

    /// ct-agent#329: a Client that waits and is then served counts as `delivered`, with
    /// the time it was held -- the number that showed nothing while an agent's pool sat
    /// empty for seconds. Paused clock, so the agent's 250 ms re-park is exact.
    #[tokio::test(start_paused = true)]
    async fn a_waiting_client_served_by_a_fresh_park_counts_as_delivered_with_its_wait_329() {
        let state: std::sync::Arc<EdgeState<u32>> = std::sync::Arc::new(EdgeState::new());
        let s = state.clone();
        let agent = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            s.park_tcp_agent(token(13)).await
        });

        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let outcome = state
            .wait_and_deliver_to_tcp_agent(&token(13), client, Duration::from_secs(3))
            .await;

        assert_eq!(outcome, TcpDeliverWaitOutcome::Delivered);
        assert!(agent.await.unwrap().is_ok(), "the re-parked agent got the Client's stream");
        assert_eq!(state.tcp_deliver_waits_total(TcpDeliverWaitOutcome::Delivered), 1);
        assert_eq!(
            state.tcp_deliver_wait_millis_total(TcpDeliverWaitOutcome::Delivered),
            250,
            "held exactly until the park landed"
        );
        for other in [TcpDeliverWaitOutcome::TimedOut, TcpDeliverWaitOutcome::Raced] {
            assert_eq!(state.tcp_deliver_waits_total(other), 0, "{other:?}");
            assert_eq!(state.tcp_deliver_wait_millis_total(other), 0, "{other:?}");
        }
        assert_eq!(state.tcp_deliveries_total(), 1, "still an ordinary delivery as well");
    }

    /// ct-agent#329: nothing parks within the bound -> `timed_out`, and the summed wait
    /// grows by the whole bound.
    #[tokio::test(start_paused = true)]
    async fn a_waiting_client_nobody_parks_for_counts_as_timed_out_with_the_bound_329() {
        let state: EdgeState<u32> = EdgeState::new();
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let outcome = state
            .wait_and_deliver_to_tcp_agent(&token(14), client, Duration::from_millis(3000))
            .await;

        assert_eq!(outcome, TcpDeliverWaitOutcome::TimedOut);
        assert_eq!(state.tcp_deliver_waits_total(TcpDeliverWaitOutcome::TimedOut), 1);
        assert_eq!(state.tcp_deliver_wait_millis_total(TcpDeliverWaitOutcome::TimedOut), 3000);
        for other in [TcpDeliverWaitOutcome::Delivered, TcpDeliverWaitOutcome::Raced] {
            assert_eq!(state.tcp_deliver_waits_total(other), 0, "{other:?}");
        }
        assert_eq!(state.tcp_deliveries_total(), 0);
    }

    /// ct-agent#329: the wait saw a registration, but the delivery found none usable --
    /// here a dead park (its agent side is gone); a concurrent Client taking the slot
    /// first ends in the same failed drain. Counted as `raced`, never as `timed_out`:
    /// the pool did refill, and folding the two together would hide which one happened.
    #[tokio::test(start_paused = true)]
    async fn a_registration_gone_by_delivery_counts_as_raced_not_timed_out_329() {
        let state: EdgeState<u32> = EdgeState::new();
        drop(state.park_tcp_agent(token(15)));
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        let outcome = state
            .wait_and_deliver_to_tcp_agent(&token(15), client, Duration::from_secs(3))
            .await;

        assert_eq!(outcome, TcpDeliverWaitOutcome::Raced);
        assert_eq!(state.tcp_deliver_waits_total(TcpDeliverWaitOutcome::Raced), 1);
        assert_eq!(
            state.tcp_deliver_wait_millis_total(TcpDeliverWaitOutcome::Raced),
            0,
            "the registration was already there, so nothing was waited"
        );
        assert_eq!(state.tcp_deliver_waits_total(TcpDeliverWaitOutcome::TimedOut), 0);
        assert_eq!(state.tcp_deliver_waits_total(TcpDeliverWaitOutcome::Delivered), 0);
        assert!(!state.has_tcp_agent(&token(15)), "the dead slot was drained on the way");
    }

    #[test]
    fn is_resolvable_covers_both_quic_and_tcp_fallback_agents_but_not_unknown_tokens() {
        // #472: `is_resolvable` is the known-token gate that must run before
        // the rendezvous rate limiter -- it has to recognize a token
        // registered on EITHER transport, not just QUIC (`is_known` alone),
        // or a legitimate TCP-fallback-only Client would be wrongly rejected.
        let state: EdgeState<u32> = EdgeState::new();

        let quic_token = token(20);
        state.register(quic_token.clone(), 1u32);
        assert!(state.is_resolvable(&quic_token), "known via a live QUIC agent");

        let tcp_token = token(21);
        let _rx = state.park_tcp_agent_unless_revoked(tcp_token.clone());
        assert!(state.is_resolvable(&tcp_token), "known via a parked TCP-fallback agent");

        let unknown_token = token(22);
        assert!(
            !state.is_resolvable(&unknown_token),
            "a token with no registration on either transport is not resolvable"
        );
    }

    #[test]
    fn is_resolvable_stays_true_in_the_grace_window_after_the_last_tcp_fallback_slot_drains_799() {
        // #799 load-test finding: a fallback-only token (never QUIC-registered)
        // must not fast-fail `is_resolvable` the instant its pool of parked
        // slots hits zero -- the Agent re-parks within a single dial+TLS+
        // register round trip, and the bounded deliver wait exists exactly to
        // cover that gap. Before this fix, draining the only parked slot made
        // `is_resolvable` false immediately (neither `is_known` nor
        // `has_tcp_agent` held), even though the token had just parked.
        let state: EdgeState<u32> = EdgeState::new();
        let fallback_only = token(23);

        let _rx = state.park_tcp_agent_unless_revoked(fallback_only.clone());
        assert!(state.has_tcp_agent(&fallback_only), "one slot parked");

        let stream: BoxedStream = Box::new(tokio::io::duplex(16).0);
        assert!(
            state.deliver_to_tcp_agent(&fallback_only, stream).is_ok(),
            "the one parked slot delivers"
        );
        assert!(!state.has_tcp_agent(&fallback_only), "the pool is now empty");
        assert!(!state.is_known(&fallback_only), "never QUIC-registered");

        assert!(
            state.is_resolvable(&fallback_only),
            "a token parked moments ago must stay resolvable through the grace window, \
             not fast-fail the instant its pool empties"
        );
    }

    #[test]
    fn is_resolvable_ages_back_out_once_the_grace_window_passes_799() {
        // The other half of the #472 invariant this grace window must preserve:
        // it only extends resolvability for a token that was GENUINELY live
        // recently, and it must correctly expire, not turn into a permanent
        // "once seen, forever resolvable" loophole a flooder could exploit by
        // parking once and then rotating.
        let state: EdgeState<u32> = EdgeState::new();
        let stale_token = token(24);

        // Simulate `park_tcp_agent`'s `note_connected` call, but with a
        // `last_seen` timestamp already outside the grace window -- same
        // private method the production park path uses, called directly
        // since this test lives in the same module.
        let long_ago = EdgeState::<u32>::wall_now()
            .saturating_sub(EdgeState::<u32>::TCP_FALLBACK_RESOLVABLE_GRACE_SECS + 1);
        state.note_connected(&stale_token, long_ago, crate::tunnel_history::TRANSPORT_TCP_FALLBACK);

        assert!(!state.has_tcp_agent(&stale_token), "nothing currently parked");
        assert!(!state.is_known(&stale_token), "never QUIC-registered");
        assert!(
            !state.is_resolvable(&stale_token),
            "a token last seen outside the grace window must not stay resolvable forever"
        );
    }

    #[test]
    fn unknown_token_never_occupies_a_rate_limiter_slot() {
        // #472: the fix's core invariant, isolated from the QUIC/TCP wire
        // protocol -- serve_connection's 'C' arms must check `is_resolvable`
        // before `rendezvous_allowed`, so an unresolvable token never reaches
        // (and never occupies a slot in) the limiter.
        let state: EdgeState<u32> = EdgeState::new();
        state.set_rendezvous_limit(1_000_000); // isolate the gate from the cap itself
        let unknown = token(23);

        for _ in 0..5 {
            if state.is_resolvable(&unknown) {
                state.rendezvous_allowed(&unknown, 0);
            }
        }
        assert_eq!(
            state.rendezvous_tracked_keys(),
            0,
            "an unresolvable token must never touch the rate limiter"
        );

        // A known token, by contrast, does occupy a slot -- confirms the
        // limiter itself still engages normally for tokens that pass the gate.
        state.register(unknown.clone(), 9u32);
        assert!(state.is_resolvable(&unknown));
        assert!(state.rendezvous_allowed(&unknown, 0));
        assert_eq!(state.rendezvous_tracked_keys(), 1);
    }

    #[test]
    fn connection_cap_admits_up_to_max_then_sheds_until_a_permit_frees() {
        // #86 SEC86b: the accept-loop cap admits at most `max` concurrent
        // connections and sheds the rest; dropping a held permit frees a slot.
        let cap = ConnectionCap::new(2);
        assert_eq!(cap.available(), 2);

        let a = cap.try_admit().expect("1st admitted");
        let b = cap.try_admit().expect("2nd admitted");
        assert_eq!(cap.available(), 0, "both slots taken");
        assert!(cap.try_admit().is_none(), "over the cap -> shed");

        // Releasing one held permit frees exactly one slot.
        drop(a);
        assert_eq!(cap.available(), 1);
        let c = cap.try_admit().expect("slot freed -> admits again");
        assert!(cap.try_admit().is_none(), "back at the cap");

        drop(b);
        drop(c);
        assert_eq!(cap.available(), 2, "all permits returned");
    }

    #[test]
    fn connection_cap_clones_share_one_global_budget() {
        // #86 SEC86c: the QUIC and TCP accept loops hold CLONES of one
        // ConnectionCap, so the cap must be global — a permit taken through one
        // handle is unavailable through the other (not a per-loop budget).
        let cap = ConnectionCap::new(1);
        let clone = cap.clone();
        let p = cap.try_admit().expect("global slot admitted via one handle");
        assert!(clone.try_admit().is_none(), "the clone sees the shared budget exhausted");
        drop(p);
        assert!(clone.try_admit().is_some(), "releasing frees the slot for the clone too");
    }

    #[test]
    fn join_refusal_penalty_engages_at_the_budget_and_self_clears_next_window() {
        // The 2026-08-13 storm contract: an IP stays unpenalized through its whole
        // per-window budget of definitive refusals, the budget-exceeding refusal
        // reports the escalation exactly ONCE (the caller's one log line), the IP is
        // then shed for the rest of the window, and the penalty self-clears in the
        // next window -- it is storm absorption, not a durable ban on a NAT IP.
        let p = JoinRefusalPenalty::new();
        let ip: std::net::IpAddr = "89.56.48.254".parse().unwrap();
        let t0 = 1_000_000; // an arbitrary window start (windows are t/60 buckets)

        for i in 0..JOIN_REFUSALS_PER_MINUTE - 1 {
            assert!(!p.penalized(ip, t0), "not penalized before the budget, refusal {i}");
            assert!(
                !p.note_definitive_refusal(ip, t0),
                "an in-budget refusal is not the escalation, refusal {i}"
            );
        }
        assert!(!p.penalized(ip, t0), "one refusal of budget left — still unpenalized");
        assert!(
            p.note_definitive_refusal(ip, t0),
            "the refusal that reaches the budget reports the escalation exactly once"
        );
        assert!(p.penalized(ip, t0), "now shed for the rest of the window");
        assert!(
            !p.note_definitive_refusal(ip, t0),
            "further storm refusals in the same window never re-report the escalation"
        );

        // A different IP behind a different line is completely unaffected.
        let other: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        assert!(!p.penalized(other, t0), "an unrelated IP shares no budget");

        // The next minute self-clears the penalty.
        let t1 = t0 + JOIN_REFUSAL_WINDOW_SECS;
        assert!(!p.penalized(ip, t1), "the penalty self-clears in the next window");
        assert!(!p.note_definitive_refusal(ip, t1), "and the budget is genuinely fresh");
    }

    #[test]
    fn join_refusal_penalty_is_shared_between_edge_state_and_the_broker_loop_handle() {
        // `EdgeState::join_refusal_penalty()` and the state's own record/enforce
        // methods must act on ONE budget -- the QUIC broker loop holds the Arc, the
        // `:443` arm goes through the state, and a storm that alternates transports
        // must not get double the allowance.
        let state: EdgeState<()> = EdgeState::new();
        let handle = state.join_refusal_penalty();
        let ip: std::net::IpAddr = "89.56.48.254".parse().unwrap();
        for _ in 0..=JOIN_REFUSALS_PER_MINUTE {
            let _ = state.note_definitive_join_refusal(ip, 60);
        }
        assert!(state.join_penalized(ip, 60), "recorded via the state...");
        assert!(handle.penalized(ip, 60), "...and enforced via the broker loop's Arc handle");
    }

    /// #551: the penalty's two observable numbers, and — the point of the exercise — proof
    /// that the tracked-IP bound is a REAL degradation and not a theoretical one.
    #[test]
    fn join_refusal_penalty_exposes_sheds_and_a_saturated_table_no_longer_evicts_a_penalized_ip_551() {
        let p = JoinRefusalPenalty::new();
        let window = 60;

        assert_eq!(p.shed_total(), 0, "a fresh penalty has shed nothing");
        assert_eq!(p.tracked_ips(), 0, "...and tracks nobody");
        p.note_shed();
        p.note_shed();
        assert_eq!(p.shed_total(), 2, "the counter that had no reader now has one");

        // An offender earns its penalty the honest way.
        let victim: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        for _ in 0..=JOIN_REFUSALS_PER_MINUTE {
            let _ = p.note_definitive_refusal(victim, window);
        }
        assert!(p.penalized(victim, window), "over budget, so it is shed");
        assert_eq!(p.tracked_ips(), 1);

        // Now a storm from many DISTINCT sources in the same window. Each one is a single
        // refusal -- far under the per-IP budget, so none of them is ever penalized itself.
        for i in 0..JOIN_REFUSAL_MAX_TRACKED_IPS {
            let ip: std::net::IpAddr =
                std::net::Ipv4Addr::from(0x0a00_0000u32 + i as u32).into();
            let _ = p.note_definitive_refusal(ip, window);
        }

        assert_eq!(
            p.tracked_ips(),
            JOIN_REFUSAL_MAX_TRACKED_IPS,
            "the table is capped, which is the memory bound working as designed"
        );
        assert_eq!(p.max_tracked_ips(), JOIN_REFUSAL_MAX_TRACKED_IPS);

        // The bound used to cost exactly this: the abusive IP was pushed out FIFO by traffic
        // that was individually harmless and was no longer shed (an earlier review). Now
        // an over-budget entry is never evicted for a fresh one, so the penalty holds while the
        // table is saturated; the metric above still says how close to the bound it runs.
        assert!(
            p.penalized(victim, window),
            "a saturated table must not drop an already-penalized IP"
        );
    }

    // ---- #776: durable session history wired into the registration lifecycle ----

    fn history_store() -> std::sync::Arc<crate::tunnel_history::SqliteTunnelHistory> {
        std::sync::Arc::new(crate::tunnel_history::SqliteTunnelHistory::open_in_memory().unwrap())
    }

    fn hex_of(t: &RoutingToken) -> String {
        crate::tunnel_history::routing_token_hex(t)
    }

    #[test]
    fn a_registration_flood_cannot_crowd_established_tunnels_out_of_the_history_queue() {
        let state = std::sync::Arc::new(EdgeState::<u32>::new());
        let history = history_store();
        state.set_tunnel_history_deferred(history.clone());
        let real = token(1);
        state.established.lock_safe().insert(real.clone());
        let held = history.hold_connection_for_test(); // slow disk: the queue fills
        // 20 000 fresh tokens register and vanish, as a flood does (each is 2 operations).
        for n in 0..20_000u32 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&n.to_be_bytes());
            b[31] = 0xee;
            let t = RoutingToken(b);
            let id = state.register(t.clone(), n);
            state.remove_registration(&t, id);
        }
        assert!(state.history_writes_dropped() > 0, "the flood did overflow its half of the queue");
        // The real tunnel reconnects while the queue is saturated with flood work.
        let id = state.register(real.clone(), 7);
        state.remove_registration(&real, id);
        drop(held);
        state.flush_history_writes();
        let rows = history.sessions_for(&hex_of(&real), 10).unwrap();
        assert_eq!(rows.len(), 1, "the established tunnel's open was not dropped");
        assert!(rows[0].disconnected_at.is_some(), "and neither was its close");
    }

    #[test]
    fn anonymous_tokens_filling_the_agent_key_table_cannot_stop_a_real_tunnel_from_proving_20() {
        let state: EdgeState<u32> = EdgeState::new();
        // The table is full of violation-only rows from tokens nobody proved anything for.
        for n in 0..AGENT_KEY_MAX_TRACKED as u32 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&n.to_be_bytes());
            state.note_agent_key_violation(
                &RoutingToken(b),
                AgentKeyReason::Unproven,
                AgentKeyAction::Admitted,
                AgentKeyMode::Log,
                None,
            );
        }
        let real = token(200);
        state.note_agent_key_proven(&real);
        assert_eq!(
            state.agent_key_proofs_admitted_for(&agent_key_token_hash(&real)),
            1,
            "the real tunnel's proof is kept although the table was full"
        );
        // And a flood afterwards can neither evict it nor push another violation row in.
        for n in 0..(AGENT_KEY_MAX_TRACKED as u32 + 50) {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&n.to_be_bytes());
            b[31] = 1;
            state.note_agent_key_violation(
                &RoutingToken(b),
                AgentKeyReason::Unproven,
                AgentKeyAction::Admitted,
                AgentKeyMode::Log,
                None,
            );
        }
        assert_eq!(state.agent_key_proofs_admitted_for(&agent_key_token_hash(&real)), 1);
    }

    #[test]
    fn deferred_history_keeps_sqlite_off_the_registration_path_and_keeps_order_16() {
        let state = std::sync::Arc::new(EdgeState::<u32>::new());
        let history = history_store();
        state.set_tunnel_history_deferred(history.clone());
        // A slow disk: the store's connection is busy. Registration, removal and revocation
        // must not wait for it (they used to run the INSERT under `registration_lock`).
        let held = history.hold_connection_for_test();
        let (tx, rx) = std::sync::mpsc::channel();
        let st = state.clone();
        std::thread::spawn(move || {
            for n in 0..200u8 {
                let t = token(n);
                let id = st.register(t.clone(), n as u32);
                st.remove_registration(&t, id);
            }
            st.revoke_token(&token(250));
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("registration path must not block on the history store");
        drop(held);
        state.flush_history_writes();
        // Every open was applied before its close: 200 closed rows, none left open.
        for n in 0..200u8 {
            let rows = history.sessions_for(&hex_of(&token(n)), 10).unwrap();
            assert_eq!(rows.len(), 1, "token {n}");
            assert!(rows[0].disconnected_at.is_some(), "token {n}: close applied after open");
        }
        assert_eq!(state.history_writes_dropped(), 0);
    }

    #[test]
    fn note_connected_opens_one_session_row_per_streak_with_the_transport_776() {
        let state: EdgeState<u32> = EdgeState::new();
        let history = history_store();
        state.set_tunnel_history(history.clone());
        let t = token(70);
        assert!(!history.open_session_exists(&hex_of(&t)).unwrap(), "never registered -> no row");

        let id_a = state.register(t.clone(), 1);
        assert!(history.open_session_exists(&hex_of(&t)).unwrap(), "first registration opens a session");
        let rows = history.sessions_for(&hex_of(&t), 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].transport, crate::tunnel_history::TRANSPORT_QUIC);
        assert_eq!(rows[0].disconnected_at, None);

        // A redundant registration (#8) and a fallback park mid-streak do NOT open a
        // second row -- the open one is reused (transport follows the latest).
        let id_b = state.register(t.clone(), 2);
        let _rx = state.park_tcp_agent(t.clone());
        let rows = history.sessions_for(&hex_of(&t), 10).unwrap();
        assert_eq!(rows.len(), 1, "one open session per token at a time");
        assert_eq!(rows[0].transport, crate::tunnel_history::TRANSPORT_TCP_FALLBACK);

        // A token that only ever relays (never registers) gets no row -- mirrors
        // `note_relay` never fabricating a connected_since.
        let never = token(71);
        state.note_relay(&never, 1, 1, RelayKind::DataPlane);
        assert!(!history.open_session_exists(&hex_of(&never)).unwrap());

        // Unused ids, kept so the registrations stay live for the assertions above.
        let _ = (id_a, id_b);
    }

    #[test]
    fn teardown_paths_close_the_session_with_their_reason_776() {
        let state: EdgeState<u32> = EdgeState::new();
        let history = history_store();
        state.set_tunnel_history(history.clone());

        // remove_registration: the LAST registration going (no fallback park) closes
        // the row; an earlier one of two does not.
        let a = token(72);
        let id_a = state.register(a.clone(), 1);
        let id_b = state.register(a.clone(), 2);
        state.remove_registration(&a, id_a);
        assert!(history.open_session_exists(&hex_of(&a)).unwrap(), "one of two evicted -> still open");
        state.remove_registration(&a, id_b);
        let row = &history.sessions_for(&hex_of(&a), 1).unwrap()[0];
        assert!(row.disconnected_at.is_some());
        assert_eq!(row.reason.as_deref(), Some("registration-closed"));

        // #661: a QUIC teardown with a live fallback park is NOT a close.
        let b = token(73);
        let id = state.register(b.clone(), 1);
        let _rx = state.park_tcp_agent(b.clone());
        state.remove_registration(&b, id);
        assert!(history.open_session_exists(&hex_of(&b)).unwrap(), "fallback still live -> session stays open");

        // remove(): full teardown -> "removed".
        state.remove(&b);
        let row = &history.sessions_for(&hex_of(&b), 1).unwrap()[0];
        assert_eq!(row.reason.as_deref(), Some("removed"));

        // revoke_token(): -> "revoked".
        let c = token(74);
        state.register(c.clone(), 1);
        state.revoke_token(&c);
        let row = &history.sessions_for(&hex_of(&c), 1).unwrap()[0];
        assert_eq!(row.reason.as_deref(), Some("revoked"));
        assert!(!history.open_session_exists(&hex_of(&c)).unwrap());

        // A reconnect after a close starts a NEW session (a fresh streak, not a resume).
        state.remove(&a);
        state.register(a.clone(), 3);
        assert_eq!(history.sessions_for(&hex_of(&a), 10).unwrap().len(), 2);
        assert!(history.open_session_exists(&hex_of(&a)).unwrap());
    }

    #[test]
    fn flush_writes_only_the_delta_since_the_last_flush_and_close_flushes_finally_776() {
        let state: EdgeState<u32> = EdgeState::new();
        let history = history_store();
        state.set_tunnel_history(history.clone());
        let t = token(75);
        state.register(t.clone(), 1);
        let now = wall_now_for_test();

        state.note_relay(&t, 100, 40, RelayKind::DataPlane);
        assert_eq!(state.flush_tunnel_history(now, 86_400), (1, 0), "one token flushed, nothing evicted");
        let row = &history.sessions_for(&hex_of(&t), 1).unwrap()[0];
        assert_eq!((row.bytes_in, row.bytes_out), (100, 40));

        // A second flush with no new bytes writes nothing (no double counting).
        assert_eq!(state.flush_tunnel_history(now, 86_400), (0, 0));
        let row = &history.sessions_for(&hex_of(&t), 1).unwrap()[0];
        assert_eq!((row.bytes_in, row.bytes_out), (100, 40));

        // More relay, then a close: the close path's own final flush carries the
        // unflushed remainder into the row before it is sealed.
        state.note_relay(&t, 25, 5, RelayKind::TcpFallback);
        state.remove(&t);
        let row = &history.sessions_for(&hex_of(&t), 1).unwrap()[0];
        assert_eq!((row.bytes_in, row.bytes_out), (125, 45));
        assert_eq!(row.reason.as_deref(), Some("removed"));
        // The in-memory cumulative counter is untouched by flushing.
        assert_eq!(state.tunnel_bytes(&t), (125, 45));

        // Bytes relayed while NO session is open belong to no row: they are marked
        // flushed (dropped), not carried into the next session.
        state.note_relay(&t, 7, 3, RelayKind::Browser);
        assert_eq!(state.flush_tunnel_history(now, 86_400).0, 0, "no open row -> nothing written");
        state.register(t.clone(), 2);
        state.note_relay(&t, 1, 1, RelayKind::Browser);
        state.flush_tunnel_history(now, 86_400);
        let rows = history.sessions_for(&hex_of(&t), 10).unwrap();
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (1, 1), "the new session sees only its own bytes");
    }

    #[test]
    fn flush_evicts_idle_tokens_from_every_map_but_never_a_live_one_776() {
        let state: EdgeState<u32> = EdgeState::new();
        let history = history_store();
        state.set_tunnel_history(history.clone());
        let idle = 86_400u64;
        let now = wall_now_for_test();

        // `gone`: registered, relayed, torn down -> no live registration.
        let gone = token(76);
        state.register(gone.clone(), 1);
        state.note_relay(&gone, 10, 10, RelayKind::DataPlane);
        state.remove(&gone);
        // `live`: still registered over QUIC. `parked`: live over the TCP fallback only.
        let live = token(77);
        state.register(live.clone(), 2);
        let parked = token(78);
        let _rx = state.park_tcp_agent(parked.clone());
        // `relay_only`: never registered, only relayed -> in tunnel_bytes/last_seen.
        let relay_only = token(79);
        state.note_relay(&relay_only, 5, 5, RelayKind::Browser);
        assert_eq!(state.tunnel_history_tracked_tokens(), 4);

        // Not idle yet (last_seen is "now") -> nothing evicted.
        assert_eq!(state.flush_tunnel_history(now, idle).1, 0);
        assert_eq!(state.tunnel_history_tracked_tokens(), 4);
        assert_eq!(state.tunnel_bytes(&gone), (10, 10));

        // Far enough in the future that every timestamp is stale: only the tokens with
        // no live registration on either transport go.
        let later = now + 2 * idle;
        assert_eq!(state.flush_tunnel_history(later, idle).1, 2, "gone + relay_only");
        assert_eq!(state.tunnel_history_tracked_tokens(), 2);
        assert_eq!(state.connection_timing(&gone), (None, None), "evicted from last_seen too");
        assert_eq!(state.tunnel_bytes(&gone), (0, 0), "and from tunnel_bytes");
        assert_eq!(state.tunnel_bytes(&relay_only), (0, 0));
        assert!(state.connection_timing(&live).0.is_some(), "a live QUIC registration is never evicted");
        assert!(state.connection_timing(&parked).0.is_some(), "a live fallback park is never evicted");
        // The durable row survives eviction -- that is the point.
        assert_eq!(history.sessions_for(&hex_of(&gone), 10).unwrap().len(), 1);

        // The pre-existing gap: a fallback-only tunnel whose parks all died (reaped)
        // never clears connected_since. Once it is evicted as idle, its still-open row
        // is closed at its last_seen so it cannot count as uptime forever.
        drop(_rx);
        assert_eq!(state.reap_dead_tcp_parks(), 1);
        assert!(history.open_session_exists(&hex_of(&parked)).unwrap(), "nothing closed it yet");
        assert_eq!(state.flush_tunnel_history(later, idle).1, 1);
        let row = &history.sessions_for(&hex_of(&parked), 1).unwrap()[0];
        assert_eq!(row.reason.as_deref(), Some("idle-evicted"));
        assert!(row.disconnected_at.unwrap() <= later as i64 - idle as i64, "closed at last_seen, not at eviction time");
    }

    #[test]
    fn without_a_history_store_nothing_is_evicted_and_teardown_is_unchanged_776() {
        // The default-off shape (`CT_EDGE_TUNNEL_HISTORY=off`): no store -> the maps keep
        // today's cumulative-forever behavior, and register/remove stay pure in-memory.
        let state: EdgeState<u32> = EdgeState::new();
        assert!(state.tunnel_history().is_none());
        let t = token(80);
        state.register(t.clone(), 1);
        state.note_relay(&t, 3, 4, RelayKind::DataPlane);
        state.remove(&t);
        assert_eq!(state.flush_tunnel_history(wall_now_for_test() + 10 * 86_400, 86_400), (0, 0));
        assert_eq!(state.tunnel_bytes(&t), (3, 4), "no durable record -> the in-memory total is kept");
        assert!(state.connection_timing(&t).1.is_some());
    }

    #[test]
    fn access_policy_is_evaluated_locally_and_cleared_on_revoke_779() {
        use ct_common::access_window::AccessPolicy;
        let state: EdgeState<u32> = EdgeState::new();
        let t = token(90);
        // No policy on file: unrestricted, exactly the pre-#779 behavior.
        assert!(state.access_window_open(&t, 1_000));
        assert!(state.access_policy(&t).is_none());

        // An expiry: open before it, closed at and after it -- decided from the map alone.
        state.set_access_policy(t.clone(), Some(AccessPolicy { expires_at: Some(2_000), schedule: None }));
        assert!(state.access_window_open(&t, 1_999));
        assert!(!state.access_window_open(&t, 2_000));
        assert_eq!(state.access_policy(&t).and_then(|p| p.expires_at), Some(2_000));

        // An unrestricted policy is stored as an absence, so the map holds only real limits.
        state.set_access_policy(t.clone(), Some(AccessPolicy::default()));
        assert!(state.access_policy(&t).is_none());
        assert!(state.access_window_open(&t, 5_000));

        // `None` clears an existing one.
        state.set_access_policy(t.clone(), Some(AccessPolicy { expires_at: Some(10), schedule: None }));
        assert!(!state.access_window_open(&t, 20));
        state.set_access_policy(t.clone(), None);
        assert!(state.access_window_open(&t, 20));

        // Revoke drops the policy with the token's other state.
        state.set_access_policy(t.clone(), Some(AccessPolicy { expires_at: Some(10), schedule: None }));
        state.revoke_token(&t);
        assert!(state.access_policy(&t).is_none(), "a revoked token's policy must not linger");

        // The refusal counter is a plain running total.
        assert_eq!(state.access_window_refused_total(), 0);
        assert_eq!(state.note_access_window_refused(), 1);
        assert_eq!(state.note_access_window_refused(), 2);
        assert_eq!(state.access_window_refused_total(), 2);
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049 -- a unique
    /// temp path for an enforce list, after `audit_log.rs`'s `temp_db_path`
    /// (:180-186, an `OsRng` suffix) plus this process's id. No `tempfile`
    /// dependency; every test below deletes its file again.
    fn temp_enforce_list_path() -> std::path::PathBuf {
        use rand::RngCore;
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
        std::env::temp_dir().join(format!(
            "ct_edge_enforce_{}_{name}.list",
            std::process::id()
        ))
    }

    /// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    fn proven_key(key: u8, issued_at: u64) -> ProvenKey {
        ProvenKey {
            key: [key; 32],
            issued_at,
        }
    }

    #[test]
    fn agent_key_policy_049_switch_to_enforce_evicts_the_unproven_entries() {
        // N4: the tunnel that newly runs on `Enforce` loses every unproven
        // registration and its whole TCP pool; the proven one stays, and a
        // tunnel that stays on `Log` is not touched at all.
        let state = EdgeState::<u32>::new();
        let (t, other) = (token(1), token(2));
        state
            .register_with_candidate_checked(
                t.clone(),
                100,
                cand(1),
                AgentKeyMode::Log,
                Some(proven_key(9, 10)),
                None,
            )
            .expect("a proven registration is admitted on Log");
        state
            .register_with_candidate_checked(t.clone(), 1, cand(2), AgentKeyMode::Log, None, None)
            .expect("an unproven registration is admitted on Log");
        state
            .register_with_candidate_checked(t.clone(), 2, cand(3), AgentKeyMode::Log, None, None)
            .expect("a second unproven registration is admitted on Log");
        let mut parked = state
            .park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None)
            .expect("the TCP fallback parks on Log");
        state
            .register_with_candidate_checked(
                other.clone(),
                7,
                cand(4),
                AgentKeyMode::Log,
                None,
                None,
            )
            .expect("the other tunnel registers on Log");

        let mut enforce_set = HashSet::new();
        enforce_set.insert(agent_key_token_hash(&t));
        let mut removed =
            state.set_agent_key_policy(AgentKeyMode::Log, enforce_set, None, Vec::new());
        removed.sort_unstable();

        assert_eq!(
            removed,
            vec![1, 2],
            "exactly the unproven handles come back to be closed"
        );
        assert_eq!(state.route(&t), Some(100), "the proven entry survives");
        assert_eq!(state.registration_count(&t), 1);
        assert!(
            !state.has_tcp_agent(&t),
            "the tunnel's whole TCP pool is dropped"
        );
        assert!(
            matches!(
                parked.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            ),
            "dropping the parked sender ends the Agent's side"
        );
        assert_eq!(
            state.agent_key_violations_for(
                &agent_key_token_hash(&t),
                AgentKeyReason::EvictedOnEnforce
            ),
            2,
            "one evicted_on_enforce per removed registration"
        );
        assert_eq!(state.route(&other), Some(7), "the Log tunnel is untouched");
        assert_eq!(state.registration_count(&other), 1);
    }

    #[test]
    fn agent_key_policy_049_mode_is_per_tunnel() {
        // N15: a default plus a set of token hashes, never a global switch.
        let state = EdgeState::<u32>::new();
        let (t, other) = (token(1), token(2));
        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Log);
        assert_eq!(state.agent_key_mode_for(&other), AgentKeyMode::Log);

        let mut enforce_set = HashSet::new();
        enforce_set.insert(agent_key_token_hash(&t));
        state.set_agent_key_policy(AgentKeyMode::Log, enforce_set, None, vec![[4u8; 32]]);

        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Enforce);
        assert_eq!(state.agent_key_mode_for(&other), AgentKeyMode::Log);
        assert_eq!(state.agent_key_issuers(), vec![[4u8; 32]]);
    }

    #[test]
    fn agent_key_policy_049_reload_of_an_unreadable_file_changes_nothing() {
        // H4: no path stored -> Err; a path that cannot be read -> Err, with
        // the mode and the live registrations exactly as they were.
        let state = EdgeState::<u32>::new();
        let t = token(1);
        state
            .register_with_candidate_checked(t.clone(), 1, cand(1), AgentKeyMode::Log, None, None)
            .expect("register on Log to have something to lose");
        assert!(matches!(
            state.reload_agent_key_policy_from_file(),
            Err(ReloadError::Unreadable(_))
        ));

        let path = temp_enforce_list_path();
        let mut enforce_set = HashSet::new();
        enforce_set.insert(agent_key_token_hash(&t));
        state.set_agent_key_policy(
            AgentKeyMode::Log,
            enforce_set,
            Some(path.clone()),
            Vec::new(),
        );
        // The switch above already evicted the unproven entry; re-register
        // with a proof (the only way into an enforced tunnel) so the reload
        // has something it could wrongly remove.
        state
            .register_with_candidate_checked(
                t.clone(),
                2,
                cand(1),
                AgentKeyMode::Enforce,
                Some(ProvenKey {
                    key: [9u8; 32],
                    issued_at: 10,
                }),
                None,
            )
            .expect("a proven registration is admitted on Enforce");
        assert!(
            matches!(
                state.reload_agent_key_policy_from_file(),
                Err(ReloadError::Unreadable(_))
            ),
            "the file was never written"
        );
        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Enforce);
        assert_eq!(state.route(&t), Some(2), "nothing is removed on an error");

        std::fs::write(&path, "not hex\n").unwrap();
        assert_eq!(
            state.reload_agent_key_policy_from_file(),
            Err(ReloadError::Invalid(1)),
            "an unparsable line names its own line number"
        );
        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Enforce);
        assert_eq!(state.route(&t), Some(2));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn agent_key_policy_049_reload_of_a_valid_file_takes_effect() {
        // H4: the list from the file is the list in force afterwards.
        let state = EdgeState::<u32>::new();
        let (t, other) = (token(1), token(2));
        let path = temp_enforce_list_path();
        state.set_agent_key_policy(
            AgentKeyMode::Log,
            HashSet::new(),
            Some(path.clone()),
            Vec::new(),
        );
        state
            .register_with_candidate_checked(t.clone(), 1, cand(1), AgentKeyMode::Log, None, None)
            .expect("register on Log");
        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Log);

        let text = format!(
            "\n{}\n  \n",
            ct_common::hex::encode(&agent_key_token_hash(&t))
        );
        std::fs::write(&path, text).unwrap();
        let removed = state
            .reload_agent_key_policy_from_file()
            .expect("a valid list reloads");

        assert_eq!(removed, vec![1], "the unproven entry is handed back");
        assert_eq!(state.agent_key_mode_for(&t), AgentKeyMode::Enforce);
        assert_eq!(state.agent_key_mode_for(&other), AgentKeyMode::Log);
        assert_eq!(state.route(&t), None);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn agent_key_policy_049_dropping_the_parked_sender_closes_the_tcp_side() {
        // The eviction's only way to end a parked TCP agent is to drop its
        // `oneshot::Sender`; this is the test that says so out loud
        // (serve.rs:2728-2735 maps `Closed` to "superseded/dropped").
        let state = EdgeState::<u32>::new();
        let t = token(3);
        let mut parked = state
            .park_tcp_agent_checked(t.clone(), AgentKeyMode::Log, None)
            .expect("the park succeeds on Log");
        assert!(state.has_tcp_agent(&t));

        let mut enforce_set = HashSet::new();
        enforce_set.insert(agent_key_token_hash(&t));
        let removed = state.set_agent_key_policy(AgentKeyMode::Log, enforce_set, None, Vec::new());

        assert!(removed.is_empty(), "no QUIC registration existed");
        assert!(!state.has_tcp_agent(&t));
        assert!(matches!(
            parked.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
    }
}
