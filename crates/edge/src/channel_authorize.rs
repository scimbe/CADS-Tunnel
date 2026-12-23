//! Agent Fabric — edge-side channel-authorize resolver (#81 SEC81c-c c-ii).
//!
//! The live broker's admission gate needs `authorize(channel, holder) ->
//! Option<operator_pubkey>` — the operator key iff the holder is a current member — but
//! the channel registry lives in the control plane. This queries the CP's
//! `POST /internal/channel/authorize` (c-i), presenting the shared edge↔CP admin token,
//! and maps the response to `Option<[u8; 32]>`.
//!
//! It is **fail-closed on authoritative refusals**: a clean 404 (genuinely not a
//! member) or 401 (bad admin token) resolves to `None` and evicts any cached entry —
//! the CP has spoken, and it said no. It is **fail-*static* on transport-class
//! failures** (#231): a timeout, connection error, or malformed 2xx body falls back to
//! the last successful resolution for this `(channel, holder)`, if one is still within
//! [`CACHE_TTL`] — a CP blip mid-restart no longer refuses *every* presenting grant
//! plane-wide just because one lookup couldn't complete, which is what made a single
//! brief CP hiccup indistinguishable from "you were never a member" (#231: "any CP
//! blip refuses the whole plane"). A holder with no prior successful resolution still
//! fails closed on a transport error, exactly as before — this only lets an
//! *already-attested* membership ride out a brief CP restart, it never invents one.
//! `CACHE_TTL` is deliberately short (seconds) to bound how long a revoked member
//! could still ride a stale cache entry after a well-timed CP blip.

use ct_common::channel::ChannelId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Hard bound on a single edge→CP authorize round-trip. Without it, `reqwest::Client::new()` has NO
/// request timeout, so a CP that accepts the TCP connection but never responds hangs `authorize().await`
/// **indefinitely** — and because authorize sits inline in the broker's admission gate
/// (`read_channel_join_on_stream`), every channel's admission then parks with no reply. From the
/// acceptor that surfaces as "admission exchange stalled (#140)" (a hang), NOT "refused" (a clean `NO`),
/// and post-#203 each new connection spawns another admit task that hangs the same way. This bound turns
/// an unresponsive CP into a fast, fail-closed refusal (the `send()` errors → `None` → `NO`) instead of
/// an unbounded stall — surfaced live on #207. 10s is generous for a same-cluster internal call while
/// still bounding the hang.
const DEFAULT_AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(10);

use ct_common::hex::encode as hex;

use ct_common::hex::decode_32 as hex_decode_32;

/// #606: same fix as [`hex_decode_32`] above, same rationale.
fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(out)
}

#[derive(Serialize)]
struct AuthorizeReq {
    channel: String,
    holder: String,
}

#[derive(Deserialize)]
struct AuthorizeResp {
    operator_pubkey: String,
    #[serde(default)]
    noise_pubkey: Option<String>,
    #[serde(default)]
    noise_attestation: Option<String>,
    /// ct-wrap: `"legacy-forward"` for a channel of that profile; absent for every other
    /// channel (and from a control plane that predates the profile).
    #[serde(default)]
    profile: Option<String>,
}

/// A resolved channel membership: the operator key (verifies the grant), the member's
/// attested Noise static key, and the holder-signed attestation over it (#72 AF4 /
/// #100 / #101) — the broker relays the key + attestation to the paired peer so an A2A
/// initiator can verify the key is genuinely the holder's before pinning it.
#[derive(Clone)]
pub struct MemberResolution {
    pub operator_pubkey: [u8; 32],
    pub noise_pubkey: Option<[u8; 32]>,
    pub noise_attestation: Option<[u8; 64]>,
    /// ct-wrap: the control plane lists this channel with profile `legacy-forward`. Members
    /// of such a channel are admitted with a grant v2 only, members of every other channel
    /// with a grant v1 only (`wrap_admission.rs`).
    pub legacy_forward: bool,
}

/// How long a successful resolution stays usable as a fail-*static* fallback after a
/// later transport-class failure for the same `(channel, holder)` (#231). Deliberately
/// short: it only needs to bridge a brief CP restart, and it bounds how long a member
/// revoked mid-outage could still ride the stale entry.
const CACHE_TTL: Duration = Duration::from_secs(30);

/// How long a definitive refusal is remembered so a repeated identical `(channel,
/// holder)` skips the CP round-trip entirely (#248-follow: live-reproduced against
/// production — a single unidentified, non-backing-off client hammered ONE never-valid
/// `(channel, holder)` pair continuously for hours, each attempt forcing a fresh CP
/// HTTP round-trip inline in the admission gate, degrading CP response latency for
/// every OTHER concurrent join enough to trip their own `channel join admission
/// exchange stalled (#140)` bound — a real member's admission stalling because of an
/// unrelated holder's junk traffic, not because of anything wrong with their own join).
/// Deliberately short relative to [`CACHE_TTL`]: it only needs to absorb a tight retry
/// loop, and a short TTL bounds how long a holder added as a member *right after* being
/// refused would have to wait before that refusal stops shadowing the new membership
/// (a legitimate registration racing a retry is the one case this must not break).
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

/// #423: how often [`ChannelAuthorizer::maybe_sweep_expired`] actually walks both caches
/// to drop expired entries. Independent of either TTL above — this bounds how long a
/// dead entry can linger past its own expiry, not how long a live one is trusted.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

type CacheKey = (ChannelId, [u8; 32]);

/// Most entries either cache holds. A join with an invented `(channel, holder)` costs one
/// control-plane lookup and one negative entry, so without a bound an anonymous peer grows
/// both maps as fast as it can connect. At the bound the oldest entry makes room.
const MAX_CACHE_ENTRIES: usize = 4096;

/// Most control-plane membership lookups in flight at once. Beyond it a lookup is not sent
/// and counts as "unresolved" (the last successful answer is used if one is fresh, otherwise
/// the join is refused and the agent retries): a flood of invented pairs can no longer put
/// the control plane, or the admission of real members behind it, under unbounded load.
const MAX_INFLIGHT_LOOKUPS: usize = 32;

/// Insert, evicting the oldest entry first when the map is at [`MAX_CACHE_ENTRIES`].
fn insert_bounded<V>(map: &mut HashMap<CacheKey, V>, key: CacheKey, value: V, stamp: impl Fn(&V) -> Instant) {
    if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&key) {
        if let Some(oldest) = map.iter().min_by_key(|(_, v)| stamp(v)).map(|(k, _)| *k) {
            map.remove(&oldest);
        }
    }
    map.insert(key, value);
}

/// Resolves channel-join authorization by querying the control plane's c-i endpoint.
#[derive(Clone)]
pub struct ChannelAuthorizer {
    client: reqwest::Client,
    url: String,
    admin_token_hex: String,
    cache: Arc<Mutex<HashMap<CacheKey, (MemberResolution, Instant)>>>,
    cache_ttl: Duration,
    negative_cache: Arc<Mutex<HashMap<CacheKey, Instant>>>,
    negative_cache_ttl: Duration,
    /// #423: both caches above check expiry lazily on read but never proactively evict an
    /// expired entry — an entry only ever leaves early via an explicit `remove` on the
    /// opposite outcome (a fresh Authorized clears `negative_cache`, a fresh Refused
    /// clears `cache`). A holder that's asked about once and never again (the #248 attack
    /// shape this cache exists to blunt: many distinct never-valid `(channel, holder)`
    /// pairs, each refused once) leaves a dead entry in `negative_cache` forever. Tracks
    /// when [`Self::maybe_sweep_expired`] last ran a full pass.
    last_swept: Arc<Mutex<Instant>>,
    sweep_interval: Duration,
    /// Bounds the lookups in flight ([`MAX_INFLIGHT_LOOKUPS`]).
    lookups: Arc<tokio::sync::Semaphore>,
}

/// How the CP responded, coarsened to the three cases [`ChannelAuthorizer::resolve`]
/// treats differently: an authoritative refusal, an authoritative grant, or something
/// that isn't really an answer at all (transport error, timeout, malformed body, a
/// non-404/401 error status) — see the module doc comment for why those three cases
/// aren't all "None".
enum Outcome {
    Authorized(MemberResolution),
    Refused,
    /// #967: the CP rejected THIS EDGE's own request (401 on `x-ct-admin-token`) --
    /// a fact about this edge's credential, not about `holder`. A drifted/rotated
    /// admin token or a CP/proxy that briefly 401s the route must not be read as
    /// authoritative revocation of every holder asked about, unlike a genuine 404
    /// ([`Outcome::Refused`]). Treated as a transport-class failure
    /// ([`Outcome::Unresolved`]'s fail-static fallback), never as a refusal.
    Unauthorized,
    Unresolved,
}

impl ChannelAuthorizer {
    /// `cp_base` is the control-plane base URL (e.g. `http://control-plane:8090`);
    /// `admin_token` is the shared edge↔CP admin secret the CP verifies. The authorize round-trip is
    /// bounded by [`DEFAULT_AUTHORIZE_TIMEOUT`] so an unresponsive CP fails closed fast instead of
    /// hanging the admission gate (#207).
    pub fn new(cp_base: &str, admin_token: &[u8; 32]) -> Self {
        Self::with_timeout(cp_base, admin_token, DEFAULT_AUTHORIZE_TIMEOUT)
    }

    /// Like [`new`](Self::new) but with an explicit per-request `timeout` on the authorize round-trip.
    /// A CP that never responds makes `send()` error at `timeout`, which resolves fail-closed to `None`
    /// (a refusal) — never an unbounded hang.
    pub fn with_timeout(cp_base: &str, admin_token: &[u8; 32], timeout: Duration) -> Self {
        Self::with_timeout_and_cache_ttl(cp_base, admin_token, timeout, CACHE_TTL)
    }

    /// Like [`with_timeout`](Self::with_timeout) but with an explicit fail-static cache
    /// TTL (#231) — exposed mainly so tests can use a short TTL instead of waiting out
    /// the real [`CACHE_TTL`].
    pub fn with_timeout_and_cache_ttl(
        cp_base: &str,
        admin_token: &[u8; 32],
        timeout: Duration,
        cache_ttl: Duration,
    ) -> Self {
        Self::with_ttls(cp_base, admin_token, timeout, cache_ttl, NEGATIVE_CACHE_TTL)
    }

    /// Like [`with_timeout_and_cache_ttl`](Self::with_timeout_and_cache_ttl) but with an
    /// explicit negative-cache TTL too (#248-follow) — exposed mainly so tests can use a
    /// short TTL instead of waiting out the real [`NEGATIVE_CACHE_TTL`].
    pub fn with_ttls(
        cp_base: &str,
        admin_token: &[u8; 32],
        timeout: Duration,
        cache_ttl: Duration,
        negative_cache_ttl: Duration,
    ) -> Self {
        Self::with_ttls_and_sweep_interval(cp_base, admin_token, timeout, cache_ttl, negative_cache_ttl, SWEEP_INTERVAL)
    }

    /// Like [`with_ttls`](Self::with_ttls) but with an explicit sweep interval too
    /// (#423) — exposed mainly so tests can use a short interval instead of waiting out
    /// the real [`SWEEP_INTERVAL`].
    pub fn with_ttls_and_sweep_interval(
        cp_base: &str,
        admin_token: &[u8; 32],
        timeout: Duration,
        cache_ttl: Duration,
        negative_cache_ttl: Duration,
        sweep_interval: Duration,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(timeout)
                // #231: no idle-connection reuse. This call is low-frequency (once per
                // channel join) and latency-insensitive relative to a fresh TCP
                // handshake on a same-cluster hop, so pooling buys little — and a
                // pooled connection surviving a CP restart in a half-dead state (sent,
                // but never gets a reply until OS-level TCP timeouts kick in, well
                // past DEFAULT_AUTHORIZE_TIMEOUT's per-request bound in the worst case)
                // is exactly the kind of "not really unresolved, but not really
                // resolved either" state this whole fix is trying to eliminate. A
                // fresh connection per call fails fast and predictably instead.
                .pool_max_idle_per_host(0)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            url: format!(
                "{}/internal/channel/authorize",
                cp_base.trim_end_matches('/')
            ),
            admin_token_hex: hex(admin_token),
            cache: Arc::new(Mutex::new(HashMap::new())),
            cache_ttl,
            negative_cache: Arc::new(Mutex::new(HashMap::new())),
            negative_cache_ttl,
            // Backdated so the FIRST real call is eligible to sweep immediately rather
            // than waiting out a full interval from process start (matters for a
            // just-created authorizer under sustained load from the very first request).
            last_swept: Arc::new(Mutex::new(Instant::now() - sweep_interval)),
            sweep_interval,
            lookups: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_LOOKUPS)),
        }
    }

    /// #423: opportunistically drop every already-expired entry from both caches, at
    /// most once per [`Self::sweep_interval`] (amortized — checked on every
    /// [`Self::resolve`] call, but the actual O(n) sweep only runs when the interval has
    /// elapsed, the same "amortized O(1) per call" shape `KeyedRateLimiter`'s window
    /// sweep uses). A holder still within its TTL is untouched regardless of how long
    /// it's been in the map — this only removes entries the lazy expiry check on read
    /// would already treat as gone, it never changes `resolve`'s observable behavior.
    fn maybe_sweep_expired(&self) {
        let Ok(mut last) = self.last_swept.lock() else { return };
        if last.elapsed() < self.sweep_interval {
            return;
        }
        *last = Instant::now();
        drop(last);
        if let Ok(mut cache) = self.cache.lock() {
            let ttl = self.cache_ttl;
            cache.retain(|_, (_, at)| at.elapsed() < ttl);
        }
        if let Ok(mut neg) = self.negative_cache.lock() {
            let ttl = self.negative_cache_ttl;
            neg.retain(|_, at| at.elapsed() < ttl);
        }
    }

    /// The operator public key iff `holder` is a current member of `channel`, else
    /// `None` (fail-closed on an authoritative non-member/bad-token refusal; see
    /// [`Self::resolve`] for the fail-*static* behavior on transport-class failures).
    /// This is the broker's grant-verification gate; [`Self::resolve`] additionally
    /// carries the member's Noise key.
    pub async fn authorize(&self, channel: &ChannelId, holder: &[u8; 32]) -> Option<[u8; 32]> {
        self.resolve(channel, holder).await.map(|m| m.operator_pubkey)
    }

    /// [`Self::query`] under the in-flight bound: no permit means no lookup (`Unresolved`).
    async fn query_bounded(&self, channel: &ChannelId, holder: &[u8; 32]) -> Outcome {
        let Ok(_permit) = self.lookups.clone().try_acquire_owned() else {
            eprintln!("ct-edge: channel authorize: {MAX_INFLIGHT_LOOKUPS} control-plane lookups already in flight; not asking for another");
            return Outcome::Unresolved;
        };
        self.query(channel, holder).await
    }

    async fn query(&self, channel: &ChannelId, holder: &[u8; 32]) -> Outcome {
        // #231 follow-up: every Unresolved branch below used to return silently — the
        // ONE outcome the fail-static cache exists to tolerate had no log line at all,
        // so a real transport-class incident (CP unreachable, non-success status, a
        // malformed response) was indistinguishable from routine operation in the
        // edge's own log, even though it's exactly the condition operators most need to
        // see. Pure observability: no change to which Outcome is returned, only that
        // it's now visible.
        let resp = match self
            .client
            .post(&self.url)
            .header("x-ct-admin-token", &self.admin_token_hex)
            .json(&AuthorizeReq {
                channel: hex(&channel.0),
                holder: hex(holder),
            })
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "ct-edge: channel-authorize UNRESOLVED [transport] channel={} holder={}: {e}",
                    hex(&channel.0),
                    hex(holder)
                );
                return Outcome::Unresolved; // timeout / connection error
            }
        };
        // A clean, authoritative "no" from the CP — it definitely resolved the
        // request, and definitely said this holder isn't (or can't be proven to be) a
        // member. Anything else non-success is an infrastructure problem, not an
        // answer, and falls through to Unresolved below.
        //
        // #696 follow-up: this branch used to return silently, same gap #231 already
        // fixed for the Unresolved branches above. A CP-side incident lasting longer
        // than CACHE_TTL is invisible to `authorize()`'s Option<[u8;32]> return value —
        // it collapses to the SAME None a genuine Refused produces — so this is the one
        // place in the whole call chain that can still tell the two apart, from the
        // actual HTTP status the CP returned. Also names 404 vs. 401 explicitly: they're
        // handled identically by this function today, but a run of 401s (a drifted/
        // misconfigured x-ct-admin-token on this edge) has a very different fix than a
        // run of genuine 404s (this holder really isn't a member).
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            eprintln!(
                "ct-edge: channel-authorize REFUSED [status={}] channel={} holder={}",
                resp.status(),
                hex(&channel.0),
                hex(holder)
            );
            return Outcome::Refused;
        }
        // #967: a 401 says the CP rejected THIS EDGE's own x-ct-admin-token -- it
        // says nothing about `holder`. Previously folded into Refused above, so a
        // drifted/misconfigured token (or a CP/proxy briefly 401ing the route) was
        // read as authoritative revocation of every holder asked about, cutting
        // live sessions and defeating #231's fail-static cache for all of them.
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            eprintln!(
                "ct-edge: channel-authorize UNAUTHORIZED [this edge's own admin token, not a holder verdict] channel={} holder={}",
                hex(&channel.0),
                hex(holder)
            );
            return Outcome::Unauthorized;
        }
        if !resp.status().is_success() {
            eprintln!(
                "ct-edge: channel-authorize UNRESOLVED [status={}] channel={} holder={}",
                resp.status(),
                hex(&channel.0),
                hex(holder)
            );
            return Outcome::Unresolved;
        }
        let Ok(body) = resp.json::<AuthorizeResp>().await else {
            eprintln!(
                "ct-edge: channel-authorize UNRESOLVED [unparseable-body] channel={} holder={}",
                hex(&channel.0),
                hex(holder)
            );
            return Outcome::Unresolved; // 2xx with an unparseable body — CP-side bug, not a refusal
        };
        let Some(operator_pubkey) = hex_decode_32(&body.operator_pubkey) else {
            eprintln!(
                "ct-edge: channel-authorize UNRESOLVED [bad-operator-pubkey] channel={} holder={}",
                hex(&channel.0),
                hex(holder)
            );
            return Outcome::Unresolved;
        };
        Outcome::Authorized(MemberResolution {
            operator_pubkey,
            noise_pubkey: body.noise_pubkey.as_deref().and_then(hex_decode_32),
            noise_attestation: body.noise_attestation.as_deref().and_then(hex_decode_64),
            legacy_forward: body.profile.as_deref() == Some(crate::wrap_admission::PROFILE_LEGACY_FORWARD),
        })
    }

    /// Resolve the full membership — operator key plus the member's attested Noise
    /// key (when the registry has one) — iff `holder` is a current member (#72 AF4 /
    /// #100).
    ///
    /// Fail-closed on an authoritative refusal (CP 404/401): returns `None` and evicts
    /// any cached entry for this `(channel, holder)`, so a revoked member can't keep
    /// riding a stale positive result. Fail-*static* on a transport-class failure
    /// (#231) — timeout, connection error, malformed body, or any other non-success
    /// status: falls back to the last successful resolution for this `(channel,
    /// holder)` if it's still within [`CACHE_TTL`], rather than refusing a
    /// currently-legitimate member just because one lookup couldn't complete. A holder
    /// with no prior successful resolution still fails closed on a transport failure —
    /// this never admits anyone the CP hasn't actually vouched for at some point.
    /// #555: is this holder **definitively** no longer a member — a clean, authoritative
    /// refusal, as opposed to "we could not ask"?
    ///
    /// [`Self::resolve`] flattens both into `None`, which is right where it is used: an
    /// ADMISSION must fail closed, and an unproven claim is refused. Ending a call already
    /// in progress is the opposite situation. The membership was proven once; a control-plane
    /// blip is not evidence against it, and treating it as such would drop every conversation
    /// on the edge the moment the CP restarted. So only `Outcome::Refused` counts here —
    /// `Unresolved` deliberately answers `false`.
    pub async fn definitively_not_a_member(&self, channel: &ChannelId, holder: &[u8; 32]) -> bool {
        let key: CacheKey = (*channel, *holder);
        if let Ok(neg) = self.negative_cache.lock() {
            if neg.get(&key).is_some_and(|at| at.elapsed() < self.negative_cache_ttl) {
                return true;
            }
        }
        let refused = matches!(self.query_bounded(channel, holder).await, Outcome::Refused);
        // #696 follow-up (item 3): this authoritative refusal must evict the positive
        // `cache` entry too, not just record the negative one -- `resolve()`'s own
        // Refused branch does this (see above), but this call path bypassed it. Without
        // this, a revoked holder observed here stays in `cache` until its `cache_ttl`
        // (30s) expires; a `resolve()` call that lands *after* `negative_cache_ttl` (5s)
        // but hits a transient CP blip (`Outcome::Unresolved`) falls back to that stale
        // positive entry and re-admits a holder this function just proved is refused.
        if refused {
            if let Ok(mut cache) = self.cache.lock() {
                cache.remove(&key);
            }
            if let Ok(mut neg) = self.negative_cache.lock() {
                insert_bounded(&mut neg, key, Instant::now(), |at| *at);
            }
        }
        refused
    }

    pub async fn resolve(&self, channel: &ChannelId, holder: &[u8; 32]) -> Option<MemberResolution> {
        let resolved = self.resolve_membership(channel, holder).await;
        // ct-wrap: the admission that asked reads the channel's profile from here, whichever
        // way the answer was produced (fresh, or the fail-static entry of #231). Admission's
        // `authorize` callback carries the operator key and the Noise key; the profile takes
        // this side path so that callback keeps its shape for every existing caller.
        if let Some(m) = &resolved {
            crate::wrap_admission::note_channel_profile(channel, m.legacy_forward);
        }
        resolved
    }

    async fn resolve_membership(&self, channel: &ChannelId, holder: &[u8; 32]) -> Option<MemberResolution> {
        self.maybe_sweep_expired();
        let key: CacheKey = (*channel, *holder);
        // #248-follow: a repeated, still-fresh definitive refusal skips the CP round-trip
        // entirely — the exact fix for a tight non-backing-off retry loop hammering ONE
        // never-valid (channel, holder) pair (live-reproduced: it was degrading CP
        // latency enough to stall OTHER, unrelated members' admissions). Checked before
        // `query()`, not instead of it on a miss, so a fresh/expired entry still asks
        // the CP normally.
        if let Ok(neg) = self.negative_cache.lock() {
            if neg.get(&key).is_some_and(|at| at.elapsed() < self.negative_cache_ttl) {
                return None;
            }
        }
        match self.query_bounded(channel, holder).await {
            Outcome::Authorized(m) => {
                if let Ok(mut cache) = self.cache.lock() {
                    insert_bounded(&mut cache, key, (m.clone(), Instant::now()), |(_, at)| *at);
                }
                // A holder that just resolved successfully must never be shadowed by a
                // stale refusal from before it was added as a member.
                if let Ok(mut neg) = self.negative_cache.lock() {
                    neg.remove(&key);
                }
                Some(m)
            }
            Outcome::Refused => {
                if let Ok(mut cache) = self.cache.lock() {
                    cache.remove(&key);
                }
                if let Ok(mut neg) = self.negative_cache.lock() {
                    insert_bounded(&mut neg, key, Instant::now(), |at| *at);
                }
                None
            }
            // #967: Unauthorized is a fact about this edge's own credential, not
            // about `holder` -- fail-static exactly like Unresolved (fall back to
            // the last successful resolution if still fresh), never evicting the
            // positive cache or writing a negative entry the way Refused does.
            Outcome::Unresolved | Outcome::Unauthorized => self
                .cache
                .lock()
                .ok()
                .and_then(|cache| cache.get(&key).cloned())
                .filter(|(_, at)| at.elapsed() < self.cache_ttl)
                .map(|(m, _)| m),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};

    #[test]
    fn hex_decode_32_rejects_rather_than_panics_on_a_multi_byte_char_606() {
        let s: String = "\u{FFFD}".to_string() + &"a".repeat(61);
        assert_eq!(s.len(), 64, "byte-length guard alone would let this through");
        assert_eq!(hex_decode_32(&s), None);
    }

    #[test]
    fn hex_decode_64_rejects_rather_than_panics_on_a_multi_byte_char_606() {
        let s: String = "\u{FFFD}".to_string() + &"a".repeat(125);
        assert_eq!(s.len(), 128, "byte-length guard alone would let this through");
        assert_eq!(hex_decode_64(&s), None);
    }
    use serde_json::Value;

    // A minimal stand-in for the CP's c-i endpoint: requires the admin token, returns
    // the operator key for the one known member, 404 otherwise.
    async fn mock_authorize(
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, axum::http::StatusCode> {
        if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32]))
        {
            return Err(axum::http::StatusCode::UNAUTHORIZED);
        }
        let holder = body.get("holder").and_then(|v| v.as_str()).unwrap_or("");
        if holder == hex(&[0x33u8; 32]) {
            Ok(Json(serde_json::json!({
                "operator_pubkey": hex(&[0xEEu8; 32]),
                "noise_pubkey": hex(&[0x55u8; 32]),
                "noise_attestation": hex(&[0x66u8; 64]),
            })))
        } else {
            Err(axum::http::StatusCode::NOT_FOUND)
        }
    }

    async fn spawn_mock_cp() -> String {
        let (_handle, base) = spawn_abortable_mock_cp().await;
        base
    }

    /// Like [`spawn_mock_cp`] but returns the server task's `JoinHandle` too, so a test
    /// can `.abort()` it mid-test to simulate the CP actually going away (connection
    /// refused on the next call) rather than just pointing at a URL nothing ever
    /// listened on.
    async fn spawn_abortable_mock_cp() -> (tokio::task::JoinHandle<()>, String) {
        let app = Router::new().route("/internal/channel/authorize", post(mock_authorize));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (handle, format!("http://{addr}"))
    }

    #[tokio::test]
    async fn resolver_returns_operator_key_only_for_a_member_with_the_admin_token() {
        let base = spawn_mock_cp().await;
        let channel = ChannelId([0xC5u8; 32]);

        // Correct token + member -> the operator key.
        let good = ChannelAuthorizer::new(&base, &[0x7au8; 32]);
        assert_eq!(
            good.authorize(&channel, &[0x33u8; 32]).await,
            Some([0xEEu8; 32]),
            "member resolves the operator key"
        );
        // Correct token, non-member -> None (fail-closed on 404).
        assert_eq!(good.authorize(&channel, &[0x44u8; 32]).await, None, "non-member denied");
        // Wrong admin token -> None (fail-closed on 401).
        let bad = ChannelAuthorizer::new(&base, &[0u8; 32]);
        assert_eq!(bad.authorize(&channel, &[0x33u8; 32]).await, None, "bad token denied");
        // Unreachable CP -> None (fail-closed on transport error).
        let down = ChannelAuthorizer::new("http://127.0.0.1:1", &[0x7au8; 32]);
        assert_eq!(down.authorize(&channel, &[0x33u8; 32]).await, None, "unreachable CP denied");
    }

    #[tokio::test]
    async fn resolve_carries_the_members_attested_noise_key() {
        // #72 AF4 / #100: resolve() returns the operator key AND the member's Noise
        // key, so the broker can relay the peer key without the operator pasting it.
        let base = spawn_mock_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let good = ChannelAuthorizer::new(&base, &[0x7au8; 32]);

        let m = good.resolve(&channel, &[0x33u8; 32]).await.expect("member resolves");
        assert_eq!(m.operator_pubkey, [0xEEu8; 32], "operator key");
        assert_eq!(m.noise_pubkey, Some([0x55u8; 32]), "attested Noise key delivered");
        assert_eq!(m.noise_attestation, Some([0x66u8; 64]), "the holder attestation is delivered too (#101)");
        // A non-member still resolves to None (fail-closed).
        assert!(good.resolve(&channel, &[0x44u8; 32]).await.is_none(), "non-member denied");
    }

    #[tokio::test]
    async fn a_transport_failure_falls_back_to_the_last_successful_resolution_231() {
        // #231: the actual bug this fix addresses. A member resolves successfully once
        // (populating the cache), the CP then genuinely goes away (connection refused,
        // not just "never contacted"), and a re-resolve for the SAME (channel, holder)
        // must fail-*static* to the cached membership rather than refuse it.
        let (handle, base) = spawn_abortable_mock_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_timeout_and_cache_ttl(
            &base,
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
        );

        let first = auth.resolve(&channel, &[0x33u8; 32]).await.expect("first resolve succeeds");
        assert_eq!(first.operator_pubkey, [0xEEu8; 32]);

        handle.abort(); // the CP is now genuinely unreachable, not just never-contacted
        // Give the abort a moment to actually close the listening socket.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let second = auth
            .resolve(&channel, &[0x33u8; 32])
            .await
            .expect("a transport failure falls back to the cached membership, not None");
        assert_eq!(second.operator_pubkey, [0xEEu8; 32], "cached resolution is unchanged");

        // A DIFFERENT holder with no prior successful resolution still fails closed —
        // the cache never invents a membership the CP hasn't actually vouched for.
        assert!(
            auth.resolve(&channel, &[0x99u8; 32]).await.is_none(),
            "a holder never successfully resolved still fails closed on a transport error"
        );
    }

    #[tokio::test]
    async fn an_authoritative_refusal_evicts_the_cache_even_after_a_prior_success() {
        // #231: fail-static must never survive a CLEAN refusal. A member resolves once
        // (cached), is then revoked (the CP now genuinely says 404 for them), and the
        // very next resolve must return None and drop the cache entry — a later
        // transport failure must NOT resurrect the revoked membership from the cache.
        let member_still_valid = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = member_still_valid.clone();
        async fn revocable_authorize(
            axum::extract::State(flag): axum::extract::State<Arc<std::sync::atomic::AtomicBool>>,
            headers: axum::http::HeaderMap,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32])) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            let holder = body.get("holder").and_then(|v| v.as_str()).unwrap_or("");
            if holder == hex(&[0x33u8; 32]) && flag.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(Json(serde_json::json!({"operator_pubkey": hex(&[0xEEu8; 32])})))
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(revocable_authorize))
            .with_state(flag);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_timeout_and_cache_ttl(
            &format!("http://{addr}"),
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
        );

        assert!(auth.resolve(&channel, &[0x33u8; 32]).await.is_some(), "member resolves once (cached)");
        member_still_valid.store(false, std::sync::atomic::Ordering::SeqCst); // the CP now genuinely revokes them
        assert!(
            auth.resolve(&channel, &[0x33u8; 32]).await.is_none(),
            "a clean revocation (404) is never overridden by the cache"
        );

        // The critical property: the cache entry was actually EVICTED, not just
        // shadowed for this one call — kill the CP entirely (transport failure) and
        // re-resolve through the SAME `auth` (same cache). If eviction didn't really
        // happen, this would wrongly fall back to the pre-revocation cached Some(...).
        server.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            auth.resolve(&channel, &[0x33u8; 32]).await.is_none(),
            "the evicted key must fail closed on transport error too, not resurrect the pre-revocation cache entry"
        );
    }

    #[tokio::test]
    async fn definitively_not_a_member_evicts_the_positive_cache_too_696() {
        // #696 item 3: `membership_revoked` (edge/serve.rs) calls `definitively_not_a_member`
        // directly, never `resolve`. Before this fix, only `resolve`'s own Refused branch
        // evicted the positive `cache` entry -- a Refused observed through
        // `definitively_not_a_member` left the stale pre-revocation entry sitting in
        // `cache` until its full `cache_ttl` expired. Once the short negative-cache TTL
        // (which DID get set) expires but the longer `cache_ttl` has not, a `resolve()`
        // landing on a transient transport failure fell back to that stale entry and
        // re-admitted a holder this function had already proven refused.
        let member_still_valid = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = member_still_valid.clone();
        async fn revocable_authorize(
            axum::extract::State(flag): axum::extract::State<Arc<std::sync::atomic::AtomicBool>>,
            headers: axum::http::HeaderMap,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32])) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            let holder = body.get("holder").and_then(|v| v.as_str()).unwrap_or("");
            if holder == hex(&[0x44u8; 32]) && flag.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(Json(serde_json::json!({"operator_pubkey": hex(&[0xFFu8; 32])})))
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(revocable_authorize))
            .with_state(flag);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let channel = ChannelId([0xC6u8; 32]);
        // cache_ttl long relative to negative_cache_ttl, matching production's real
        // 30s/5s ratio -- shrunk so the test doesn't sleep for real seconds.
        let auth = ChannelAuthorizer::with_ttls(
            &format!("http://{addr}"),
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_millis(50),
        );

        assert!(auth.resolve(&channel, &[0x44u8; 32]).await.is_some(), "member resolves once (cached)");
        member_still_valid.store(false, std::sync::atomic::Ordering::SeqCst); // the CP now genuinely revokes them

        // Observed ONLY through `definitively_not_a_member` -- `resolve` is never called
        // on this key again before the transport failure below, so any eviction it
        // performs must have come from this call path.
        assert!(
            auth.definitively_not_a_member(&channel, &[0x44u8; 32]).await,
            "a clean 404 is an authoritative refusal"
        );

        // Let the short negative-cache entry expire, but stay within cache_ttl.
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Now the CP becomes genuinely unreachable (transport failure) -- `resolve`
        // falls back to the positive `cache` on Unresolved. If `definitively_not_a_member`
        // had evicted it, this must fail closed (None); if not, it wrongly resurrects
        // the pre-revocation `Some(operator_pubkey = 0xFF...)`.
        server.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            auth.resolve(&channel, &[0x44u8; 32]).await.is_none(),
            "definitively_not_a_member's refusal must evict the positive cache entry too, \
             not just the negative one -- a transport failure afterward must fail closed"
        );
    }

    #[tokio::test]
    async fn a_401_on_this_edges_own_admin_token_is_not_read_as_member_revocation_967() {
        // #967: a 401 says the CP rejected THIS EDGE's own x-ct-admin-token -- a
        // drifted/rotated token, or a CP/proxy briefly 401ing the route -- it says
        // nothing about any specific holder. Must NOT be treated as an
        // authoritative refusal: definitively_not_a_member must return false (not
        // "proven revoked"), and resolve must fall back to the fail-static cache
        // like any other transport-class failure, not evict it.
        let always_401 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = always_401.clone();
        async fn maybe_401_authorize(
            axum::extract::State(flag): axum::extract::State<Arc<std::sync::atomic::AtomicBool>>,
            headers: axum::http::HeaderMap,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32])) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            let holder = body.get("holder").and_then(|v| v.as_str()).unwrap_or("");
            if holder == hex(&[0x55u8; 32]) {
                Ok(Json(serde_json::json!({"operator_pubkey": hex(&[0xEEu8; 32])})))
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(maybe_401_authorize))
            .with_state(flag);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let channel = ChannelId([0xC7u8; 32]);
        let auth = ChannelAuthorizer::with_ttls(
            &format!("http://{addr}"),
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(3), // cache_ttl
            Duration::from_millis(50), // negative_cache_ttl
        );

        // The member resolves and gets cached while the token is still valid.
        assert!(auth.resolve(&channel, &[0x55u8; 32]).await.is_some(), "member resolves once (cached)");

        // Now the CP starts 401ing every request -- simulating a drifted admin token.
        always_401.store(true, std::sync::atomic::Ordering::SeqCst);

        // Must NOT read as an authoritative revocation of this already-proven member.
        assert!(
            !auth.definitively_not_a_member(&channel, &[0x55u8; 32]).await,
            "a 401 is a fact about this edge's own token, not proof the holder was revoked"
        );
        // The fail-static cache must survive -- resolve still returns the cached entry.
        assert_eq!(
            auth.resolve(&channel, &[0x55u8; 32]).await.map(|m| m.operator_pubkey),
            Some([0xEEu8; 32]),
            "a 401 must fall back to the fail-static cache like any other transport-class failure, not evict it"
        );
    }

    #[tokio::test]
    async fn a_cached_resolution_expires_after_its_ttl() {
        // #231: the fail-static fallback is time-bounded, not permanent — bounds how
        // long a member revoked mid-outage could still ride a stale cache entry.
        let (handle, base) = spawn_abortable_mock_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_timeout_and_cache_ttl(
            &base,
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_millis(50), // short TTL so the test doesn't need to wait 30s
        );
        assert!(auth.resolve(&channel, &[0x33u8; 32]).await.is_some(), "seeds the cache");
        handle.abort();
        tokio::time::sleep(Duration::from_millis(150)).await; // outlive the 50ms TTL
        assert!(
            auth.resolve(&channel, &[0x33u8; 32]).await.is_none(),
            "an expired cache entry no longer fail-statics a transport failure"
        );
    }

    // A CP that accepts the connection but NEVER responds — the live #207 failure mode (unresponsive,
    // not rejecting): the request hangs until the client's own timeout fires.
    async fn hang_forever(_headers: axum::http::HeaderMap, Json(_body): Json<Value>) -> Json<Value> {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        Json(serde_json::json!({}))
    }

    async fn spawn_hanging_cp() -> String {
        let app = Router::new().route("/internal/channel/authorize", post(hang_forever));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn an_unresponsive_cp_fails_closed_within_the_timeout_not_hangs() {
        // #207 (frozen): a CP that accepts the TCP connection but never replies must resolve to `None`
        // (a fail-closed refusal) bounded by the authorize timeout — NOT hang the admission gate
        // indefinitely (which surfaced as the plane-wide "admission exchange stalled (#140)" flood).
        let base = spawn_hanging_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_timeout(&base, &[0x7au8; 32], Duration::from_millis(200));

        // The whole call must complete well under the mock's 3600s sleep — a generous 5s test bound
        // proves it's the client timeout ending it, not a hang. Result is None (fail-closed).
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            auth.authorize(&channel, &[0x33u8; 32]),
        )
        .await
        .expect("authorize must return within the bound, not hang on an unresponsive CP");
        assert_eq!(result, None, "an unresponsive CP fails closed to a refusal, not a hang");
    }

    /// A mock CP that counts every request it actually receives, always refusing (404)
    /// — models the CP's real behavior against a never-valid `(channel, holder)`.
    async fn spawn_counting_refusal_cp() -> (Arc<std::sync::atomic::AtomicU32>, String) {
        let count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        async fn always_refuse(
            axum::extract::State(count): axum::extract::State<Arc<std::sync::atomic::AtomicU32>>,
            headers: axum::http::HeaderMap,
            Json(_body): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32])) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            Err(axum::http::StatusCode::NOT_FOUND)
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(always_refuse))
            .with_state(count.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (count, format!("http://{addr}"))
    }

    #[tokio::test]
    async fn invented_pairs_cannot_grow_either_cache_past_its_bound_12() {
        let (_count, base) = spawn_counting_refusal_cp().await;
        let auth = ChannelAuthorizer::with_ttls(
            &base,
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_secs(30),
        );
        for n in 0..(MAX_CACHE_ENTRIES as u32 + 300) {
            let mut holder = [0u8; 32];
            holder[..4].copy_from_slice(&n.to_be_bytes());
            assert!(auth.resolve(&ChannelId([0xC6u8; 32]), &holder).await.is_none());
        }
        assert_eq!(auth.negative_cache.lock().unwrap().len(), MAX_CACHE_ENTRIES, "bounded, oldest evicted");
    }

    #[tokio::test]
    async fn control_plane_lookups_in_flight_are_bounded_12() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let current = Arc::new(AtomicU32::new(0));
        let peak = Arc::new(AtomicU32::new(0));
        async fn slow(
            axum::extract::State((cur, peak)): axum::extract::State<(Arc<AtomicU32>, Arc<AtomicU32>)>,
            Json(_b): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(700)).await;
            cur.fetch_sub(1, Ordering::SeqCst);
            Err(axum::http::StatusCode::NOT_FOUND)
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(slow))
            .with_state((current.clone(), peak.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let auth = ChannelAuthorizer::with_ttls(
            &format!("http://{addr}"),
            &[0x7au8; 32],
            Duration::from_secs(5),
            Duration::from_secs(30),
            Duration::from_secs(30),
        );
        let mut set = tokio::task::JoinSet::new();
        for n in 0..200u32 {
            let auth = auth.clone();
            set.spawn(async move {
                let mut holder = [0u8; 32];
                holder[..4].copy_from_slice(&n.to_be_bytes());
                auth.resolve(&ChannelId([0xC7u8; 32]), &holder).await
            });
        }
        while set.join_next().await.is_some() {}
        assert!(peak.load(Ordering::SeqCst) as usize <= MAX_INFLIGHT_LOOKUPS, "peak {}", peak.load(Ordering::SeqCst));
        assert!(peak.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn repeated_identical_refusals_within_the_negative_ttl_never_reach_the_cp_248() {
        // #248-follow (the actual bug): a tight retry loop hammering ONE never-valid
        // (channel, holder) forced a fresh CP round-trip on every single attempt --
        // live-reproduced as CP latency degradation stalling OTHER members' admissions.
        // Prove the fix: N resolves for the same key within the negative TTL hit the CP
        // exactly once.
        let (count, base) = spawn_counting_refusal_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_ttls(
            &base,
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_secs(30), // long negative TTL -- this test controls timing itself
        );

        for _ in 0..10 {
            assert!(auth.resolve(&channel, &[0x99u8; 32]).await.is_none(), "still refused");
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "10 identical refusals collapse to exactly 1 real CP round-trip"
        );

        // A DIFFERENT holder is a different cache key -- must not be shadowed by the
        // first holder's negative-cache entry.
        assert!(auth.resolve(&channel, &[0xaau8; 32]).await.is_none());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2, "a different holder is its own CP round-trip");
    }

    #[tokio::test]
    async fn a_negative_cache_entry_expires_after_its_ttl_248() {
        let (count, base) = spawn_counting_refusal_cp().await;
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_ttls(
            &base,
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_millis(50), // short negative TTL so the test doesn't wait the real 5s
        );

        assert!(auth.resolve(&channel, &[0x99u8; 32]).await.is_none());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(150)).await; // outlive the 50ms negative TTL
        assert!(auth.resolve(&channel, &[0x99u8; 32]).await.is_none());
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "an expired negative-cache entry asks the CP again, so a holder added right after being \
             refused isn't shadowed forever"
        );
    }

    #[tokio::test]
    async fn a_success_after_the_negative_ttl_expires_is_never_shadowed_248() {
        // A negative cache entry legitimately shadows a same-key retry FOR ITS TTL --
        // that's the entire point (it's what stops the flood from reaching the CP at
        // all). What it must NOT do is shadow a real membership *forever*: once
        // `negative_cache_ttl` elapses, a holder added in the meantime must resolve
        // normally. This is a bounded-staleness guarantee (matching the existing
        // positive-cache/#231 contract), not an instant-reflection one -- a holder
        // refused and added again within the same TTL window has to wait out that
        // window, same as `a_negative_cache_entry_expires_after_its_ttl_248` already
        // covers for the generic "still refused" case; this variant proves the SUCCESS
        // path specifically resolves once the cache stops blocking the query.
        let member_now_valid = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = member_now_valid.clone();
        async fn newly_added_member(
            axum::extract::State(flag): axum::extract::State<Arc<std::sync::atomic::AtomicBool>>,
            headers: axum::http::HeaderMap,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, axum::http::StatusCode> {
            if headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) != Some(&hex(&[0x7au8; 32])) {
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
            let holder = body.get("holder").and_then(|v| v.as_str()).unwrap_or("");
            if holder == hex(&[0x33u8; 32]) && flag.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(Json(serde_json::json!({"operator_pubkey": hex(&[0xEEu8; 32])})))
            } else {
                Err(axum::http::StatusCode::NOT_FOUND)
            }
        }
        let app = Router::new()
            .route("/internal/channel/authorize", post(newly_added_member))
            .with_state(flag);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let channel = ChannelId([0xC5u8; 32]);
        let auth = ChannelAuthorizer::with_ttls(
            &format!("http://{addr}"),
            &[0x7au8; 32],
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_millis(50), // short negative TTL so the test doesn't wait the real 5s
        );

        assert!(auth.resolve(&channel, &[0x33u8; 32]).await.is_none(), "not a member yet");
        member_now_valid.store(true, std::sync::atomic::Ordering::SeqCst); // operator adds them
        // Still within the negative TTL: the cached refusal legitimately shadows the retry.
        assert!(
            auth.resolve(&channel, &[0x33u8; 32]).await.is_none(),
            "a same-key retry inside the negative TTL is expected to still be shadowed"
        );
        tokio::time::sleep(Duration::from_millis(150)).await; // outlive the 50ms negative TTL
        assert!(
            auth.resolve(&channel, &[0x33u8; 32]).await.is_some(),
            "once the negative TTL expires, the real membership resolves -- never shadowed forever"
        );
    }
}
