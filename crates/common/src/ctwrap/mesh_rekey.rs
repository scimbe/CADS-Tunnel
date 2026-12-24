//! In-band key renewal of a `mesh-pq` channel session: the decisions, without I/O and without
//! a clock of its own.
//!
//! The move of the record stream to new keys is [`super::rekey`] (switch records); the
//! handshake that makes the new keys is `ct-e2e/1` ([`super::e2e`]) with the prologue of a
//! renewal. What this module adds is everything between them for a session whose plaintext
//! above the keys is **raw bytes** (a pipe, an MCP call), where the forward protocol's frames
//! of ADR-0027 section 7.1 do not exist:
//!
//! * **typed records.** A session that agreed [`crate::delivery::SessionCaps::REKEY_INBAND`] in
//!   its handshake carries `tag ‖ body` in every non-empty record: [`TAG_DATA`] (the tag the
//!   multiplexed relay pump already uses for data), [`TAG_OFFER`], [`TAG_ANSWER`],
//!   [`TAG_REFUSE`]. An empty plaintext stays the switch record of [`super::rekey`]. A session
//!   that did not agree the capability never meets any of this.
//! * **who starts, when, and how often.** Only the initiator of the session offers, at three
//!   quarters of a bound; the responder answers at most one offer per second and refuses the
//!   rest without doing any KEM work.
//! * **what a stall does.** Only a step that cannot be slow because of a consumer has a
//!   deadline of 20 seconds: the question to the control plane, and the confirmation that
//!   follows the initiator's switch record in the same write. An offer has none: the peer
//!   answers or refuses each offer exactly once and in order, a slow consumer only delays its
//!   answer, and the one offer outstanding is the one the answer belongs to. Nor does the wait
//!   for the peer's own switch or for the confirmation of an answer: what a peer that stalls
//!   there gains is bounded by the generation bounds, which end the session. A refused offer is
//!   a failure; the initiator offers again after a pause that doubles up to a minute, until the
//!   bound ends the session.
//! * **the bound.** Plaintext bytes of both directions are counted per key generation. A
//!   generation that reaches its bound ends the session, unless a renewal is in flight; then
//!   it has [`grace_bytes`] or [`GRACE_TIME_MS`] more and no more.
//!
//! [`Engine`] takes the time as a number of milliseconds on every call and draws randomness
//! from the caller's generator, so a test drives two ends through any interleaving without
//! sleeping, and the browser build (no `Instant`) can use it. The pump that moves bytes and
//! keeps the timers is the caller's (ct-agent `mesh_pq.rs`).
//!
//! Authorization is the caller's too: [`Engine::wants`] says that an offer or an answer is
//! due, the caller decides ([`Authz`]) and then calls [`Engine::offer`] or [`Engine::answer`].
//! A renewal is never started or answered without that decision.

use std::collections::VecDeque;

use rand::{CryptoRng, RngCore};
use snow::TransportState;
use zeroize::Zeroizing;

use super::e2e::{Initiator, Responder};
use super::mlkem::{MlKemKeypair, MlKemPublicKey};
use super::rekey::{Opened, SessionKeys};
use crate::channel::ChannelId;

/// Record tag: application bytes.
pub const TAG_DATA: u8 = 0;
/// Record tag: message 1 of a renewal.
pub const TAG_OFFER: u8 = 3;
/// Record tag: message 2 of a renewal.
pub const TAG_ANSWER: u8 = 4;
/// Record tag: the responder declines an offer; the body is one reason byte.
pub const TAG_REFUSE: u8 = 5;

/// Why an offer was declined (the body of a [`TAG_REFUSE`] record).
pub mod refusal {
    /// A renewal is in flight or being authorized.
    pub const BUSY: u8 = 1;
    /// Another offer came within [`super::MIN_OFFER_INTERVAL_MS`].
    pub const RATE: u8 = 2;
    /// The offer does not verify for this session, generation or peer.
    pub const BAD_OFFER: u8 = 3;
    /// The receiving end is the initiator of the session.
    pub const NOT_RESPONDER: u8 = 4;
    /// The authorization of the receiving end said no.
    pub const AUTHORIZATION: u8 = 5;
}

/// Each step of a renewal (answer, confirmation, the peer's switch) has this long.
pub const STEP_TIMEOUT_MS: u64 = 20_000;
/// The responder answers at most one offer in this time.
pub const MIN_OFFER_INTERVAL_MS: u64 = 1_000;
/// After a failed offer the initiator waits this long before the next.
pub const RETRY_PAUSE_MS: u64 = 2_000;
/// The pause after a failed offer doubles with every failure in a row, up to this.
pub const MAX_RETRY_PAUSE_MS: u64 = 60_000;
/// Offers that cannot be accepted, in a row without a renewal between, after which the
/// responder ends the session. Refusals for want of an authorization do not count: those are
/// the responder's own condition, not the peer's behaviour.
pub const MAX_REFUSALS_IN_A_ROW: u32 = 16;
/// How long past its time bound a generation may be used while a renewal is in flight.
pub const GRACE_TIME_MS: u64 = 60_000;

/// How many bytes past its bound a generation may carry while a renewal is in flight.
pub fn grace_bytes(max_bytes: u64) -> u64 {
    (max_bytes / 8).max(4096)
}

/// Which end of the session this is. The initiator is the end that sent handshake message 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// When a key generation must be replaced. `None`: that bound is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: Option<u64>,
    pub max_age_ms: Option<u64>,
}

/// What the end that owns the decision says about starting or answering a renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authz {
    /// The peer is still authorized: go on.
    Proceed,
    /// No answer that could be read (or the check is not available): not now. A failure,
    /// not the end of the session.
    Refuse,
    /// The peer is not authorized any more: the session ends.
    End(String),
}

/// What a renewal needs from the caller next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// An offer is due: authorize, then [`Engine::offer`].
    Offer,
    /// An offer arrived: [`Engine::verify`] it before anyone is asked anything.
    Verify,
    /// A verified offer waits: authorize, then [`Engine::answer`].
    Answer,
}

/// Why the session has to end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// A generation reached its bound and no renewal moved the session on.
    Limit,
    /// The peer broke the protocol, or a renewal could not be completed.
    Protocol(String),
    /// [`Authz::End`].
    Denied(String),
}

impl std::fmt::Display for EndReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EndReason::Limit => {
                f.write_str("a key generation reached its bound and was not renewed")
            }
            EndReason::Protocol(why) => write!(f, "ct-e2e/1 key renewal: {why}"),
            EndReason::Denied(why) => write!(f, "key renewal refused by the authorization: {why}"),
        }
    }
}

impl std::error::Error for EndReason {}

/// What [`Engine::open`] found in a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound {
    /// Application bytes: `out[1..len]` of the buffer given to `open`.
    Data(usize),
    /// A renewal message, handled inside. Look at [`Engine::wants`] and
    /// [`Engine::poll_control`] afterwards.
    Control,
    /// A direction moved to other keys. [`Engine::take_switch`] may have bytes now.
    Moved,
}

/// What an [`Engine`] is made of; everything the renewal handshake needs.
pub struct Config<'a> {
    pub role: Role,
    /// The handshake context of the session ([`super::mesh::session_context`]).
    pub context: ChannelId,
    pub own_noise_private: [u8; 32],
    pub peer_noise_public: [u8; 32],
    pub own_mlkem: &'a MlKemKeypair,
    pub peer_mlkem: &'a MlKemPublicKey,
    /// The capability payload both ends agreed. Every renewal message carries it, and a
    /// renewal that carries anything else is not accepted: a renewal cannot change what the
    /// handshake agreed.
    pub caps_payload: Vec<u8>,
    pub limits: Limits,
    /// The handshake hash of the keys the session starts with.
    pub handshake_hash: [u8; 32],
}

struct Offering<'a> {
    initiator: Initiator<'a>,
}

/// One end of a session whose keys are renewed in-band.
pub struct Engine<'a> {
    role: Role,
    context: ChannelId,
    own_noise_private: Zeroizing<[u8; 32]>,
    peer_noise_public: [u8; 32],
    own_mlkem: &'a MlKemKeypair,
    peer_mlkem: &'a MlKemPublicKey,
    caps_payload: Vec<u8>,
    limits: Limits,
    keys: SessionKeys,
    /// The handshake hash of the newest generation: what the next renewal's prologue names.
    cur_hash: [u8; 32],
    /// The hash of the generation a renewal in flight is bringing.
    next_hash: Option<[u8; 32]>,
    /// Responder: the hash of the keys it answered with and holds unconfirmed.
    pending_hash: Option<[u8; 32]>,
    gen_seen: u64,
    completed_seen: u64,
    /// When the newest generation, and the one before it, began (ms).
    born_cur: u64,
    born_old: u64,
    offering: Option<Offering<'a>>,
    failures: u32,
    retry_at: u64,
    /// Responder: message 1 waiting to be verified.
    inbox: Option<Vec<u8>>,
    /// Responder: message 1 that verified, waiting for its authorization.
    verified: Option<Responder>,
    inbox_deadline: u64,
    /// An end of the session is closed: no renewal can be made or completed any more.
    finished: bool,
    last_offer_at: Option<u64>,
    refusals_in_a_row: u32,
    /// Initiator: the responder must have moved by then.
    moving_deadline: Option<u64>,
    out: VecDeque<Vec<u8>>,
}

fn protocol(why: &str) -> EndReason {
    EndReason::Protocol(why.to_string())
}

fn typed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(tag);
    v.extend_from_slice(body);
    v
}

impl<'a> Engine<'a> {
    /// The engine of a session that was just established. `now` is the clock's reading at
    /// that moment, in milliseconds on any scale the caller keeps using.
    pub fn new(cfg: Config<'a>, transport: TransportState, now: u64) -> Self {
        Self {
            role: cfg.role,
            context: cfg.context,
            own_noise_private: Zeroizing::new(cfg.own_noise_private),
            peer_noise_public: cfg.peer_noise_public,
            own_mlkem: cfg.own_mlkem,
            peer_mlkem: cfg.peer_mlkem,
            caps_payload: cfg.caps_payload,
            limits: cfg.limits,
            keys: SessionKeys::new(transport),
            cur_hash: cfg.handshake_hash,
            next_hash: None,
            pending_hash: None,
            gen_seen: 0,
            completed_seen: 0,
            born_cur: now,
            born_old: now,
            offering: None,
            failures: 0,
            retry_at: 0,
            inbox: None,
            verified: None,
            inbox_deadline: 0,
            finished: false,
            last_offer_at: None,
            refusals_in_a_row: 0,
            moving_deadline: None,
            out: VecDeque::new(),
        }
    }

    /// How many renewals this session has completed.
    pub fn completed(&self) -> u64 {
        self.keys.completed()
    }

    /// The handshake hash of the newest generation.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.cur_hash
    }

    /// Plaintext bytes carried under the newest generation (both directions).
    pub fn used_newest(&self) -> u64 {
        self.keys.used_newest()
    }

    /// Whether a renewal is anywhere between its offer and its completion.
    pub fn in_flight(&self) -> bool {
        self.offering.is_some()
            || self.inbox.is_some()
            || self.verified.is_some()
            || self.pending_hash.is_some()
            || self.keys.moving()
    }

    /// Seal `typed` (tag ‖ body, not empty) into `out`, framed (`len(u16) ‖ record`); `out`
    /// holds `2 + typed.len() + 16` bytes at least. Data records are `[TAG_DATA] ‖ bytes`.
    pub fn seal(&mut self, typed: &[u8], out: &mut [u8]) -> std::io::Result<usize> {
        self.keys.seal(typed, out)
    }

    /// Bytes to write before any further record, when a direction has to move now.
    pub fn take_switch(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let bytes = self.keys.take_switch()?;
        self.sync_completion();
        Ok(bytes)
    }

    /// The next renewal message to send, as plaintext for [`Engine::seal`].
    pub fn poll_control(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    /// Decrypt one received record (without its length prefix) into `out` (65535 bytes).
    pub fn open(&mut self, record: &[u8], out: &mut [u8], now: u64) -> Result<Inbound, EndReason> {
        let opened = self
            .keys
            .open(record, out)
            .map_err(|e| EndReason::Protocol(e.to_string()))?;
        let inbound = match opened {
            Opened::Data(n) => match out[0] {
                TAG_DATA => Inbound::Data(n),
                TAG_OFFER => {
                    self.on_offer(&out[1..n], now)?;
                    Inbound::Control
                }
                TAG_ANSWER => {
                    self.on_answer(&out[1..n])?;
                    Inbound::Control
                }
                TAG_REFUSE => {
                    self.on_refuse(now);
                    Inbound::Control
                }
                _ => return Err(protocol("a record with a tag this session does not use")),
            },
            Opened::Switch => {
                // The other half of the move has this long: a responder that took the
                // initiator's switch waits for its confirmation, an initiator for the
                // responder's switch.
                if self.role == Role::Responder
                    && self.keys.moving()
                    && self.moving_deadline.is_none()
                {
                    self.moving_deadline = Some(now.saturating_add(STEP_TIMEOUT_MS));
                }
                Inbound::Moved
            }
            Opened::Confirmed => {
                // The new keys are the responder's newest generation from here on.
                self.next_hash = self.pending_hash.take();
                Inbound::Moved
            }
        };
        self.note_generation(now);
        self.sync_completion();
        Ok(inbound)
    }

    fn note_generation(&mut self, now: u64) {
        if self.keys.generation() != self.gen_seen {
            self.gen_seen = self.keys.generation();
            self.born_old = self.born_cur;
            self.born_cur = now;
        }
    }

    fn sync_completion(&mut self) {
        if self.keys.completed() != self.completed_seen {
            self.completed_seen = self.keys.completed();
            if let Some(hash) = self.next_hash.take() {
                self.cur_hash = hash;
            }
            self.failures = 0;
            self.refusals_in_a_row = 0;
            self.moving_deadline = None;
        }
    }

    fn refuse(&mut self, reason: u8) {
        self.out.push_back(typed(TAG_REFUSE, &[reason]));
    }

    /// Responder: an offer arrived.
    fn on_offer(&mut self, message1: &[u8], now: u64) -> Result<(), EndReason> {
        if self.finished {
            // Our sending direction is closed: there is no way to answer.
            return Ok(());
        }
        if self.role == Role::Initiator {
            return self.decline(refusal::NOT_RESPONDER);
        }
        if self.inbox.is_some() || self.verified.is_some() || self.keys.moving() {
            return self.decline(refusal::BUSY);
        }
        if self
            .last_offer_at
            .is_some_and(|at| now < at.saturating_add(MIN_OFFER_INTERVAL_MS))
        {
            return self.decline(refusal::RATE);
        }
        self.last_offer_at = Some(now);
        self.inbox = Some(message1.to_vec());
        self.inbox_deadline = now.saturating_add(STEP_TIMEOUT_MS);
        Ok(())
    }

    fn decline(&mut self, reason: u8) -> Result<(), EndReason> {
        self.refusals_in_a_row += 1;
        if self.refusals_in_a_row >= MAX_REFUSALS_IN_A_ROW {
            return Err(protocol(
                "the peer keeps sending renewal offers that cannot be accepted",
            ));
        }
        self.refuse(reason);
        Ok(())
    }

    /// Initiator: message 2 arrived.
    fn on_answer(&mut self, message2: &[u8]) -> Result<(), EndReason> {
        // No offer outstanding (an answer nobody asked for): nothing to complete. An offer has
        // no deadline and the peer answers each offer once and in order, so the answer that
        // arrives while an offer is outstanding is that offer's.
        let Some(offering) = self.offering.take() else {
            return Ok(());
        };
        let (established, confirmation) = offering
            .initiator
            .finish(message2)
            .map_err(|_| protocol("the answer to a renewal offer does not verify"))?;
        // The answer is from the peer's static key by construction: an IK initiator encrypts to
        // the pinned key and message 2 depends on a DH with it, so no other key can answer.
        if established.payload != self.caps_payload {
            return Err(protocol(
                "the answer to a renewal offer changes what the handshake agreed",
            ));
        }
        self.next_hash = Some(established.handshake_hash);
        self.keys
            .install_initiator(established, &confirmation)
            .map_err(|e| EndReason::Protocol(e.to_string()))?;
        Ok(())
    }

    /// Initiator: the offer was declined.
    fn on_refuse(&mut self, now: u64) {
        if self.offering.take().is_some() {
            self.fail(now);
        }
    }

    fn fail(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        let pause = RETRY_PAUSE_MS
            .saturating_mul(1u64 << (self.failures - 1).min(10))
            .min(MAX_RETRY_PAUSE_MS);
        self.retry_at = now.saturating_add(pause);
    }

    /// Whether an offer or an answer is due.
    pub fn wants(&self, now: u64) -> Option<Want> {
        match self.role {
            Role::Responder if self.finished => None,
            Role::Responder if self.inbox.is_some() => Some(Want::Verify),
            Role::Responder => self.verified.is_some().then_some(Want::Answer),
            Role::Initiator => {
                let idle = !self.finished && !self.in_flight() && now >= self.retry_at;
                (idle && self.trigger_reached(now)).then_some(Want::Offer)
            }
        }
    }

    fn trigger_reached(&self, now: u64) -> bool {
        let by_bytes = self
            .limits
            .max_bytes
            .is_some_and(|b| self.keys.used_newest() >= b - b / 4);
        let by_age = self
            .limits
            .max_age_ms
            .is_some_and(|a| now >= self.born_cur.saturating_add(a - a / 4));
        by_bytes || by_age
    }

    /// Initiator: make the offer [`Want::Offer`] asked for, after the authorization said
    /// `authz`.
    pub fn offer<R: RngCore + CryptoRng>(
        &mut self,
        now: u64,
        authz: Authz,
        rng: &mut R,
    ) -> Result<(), EndReason> {
        if self.wants(now) != Some(Want::Offer) {
            return Ok(());
        }
        match authz {
            Authz::Proceed => {}
            Authz::Refuse => {
                self.fail(now);
                return Ok(());
            }
            Authz::End(why) => return Err(EndReason::Denied(why)),
        }
        let (initiator, message1) = Initiator::start_renewal(
            &self.context,
            &self.own_noise_private,
            self.own_mlkem,
            &self.peer_noise_public,
            self.peer_mlkem,
            &self.caps_payload,
            &self.cur_hash,
            rng,
        )
        .map_err(|_| protocol("the renewal offer could not be made"))?;
        self.out.push_back(typed(TAG_OFFER, &message1));
        self.offering = Some(Offering { initiator });
        Ok(())
    }

    /// Responder: check the offer [`Want::Verify`] asked for. What can be verified without
    /// the control plane is verified first, so an offer that cannot be right costs no
    /// question to it; one that fails is declined (and counted).
    pub fn verify<R: RngCore + CryptoRng>(&mut self, rng: &mut R) -> Result<(), EndReason> {
        let Some(message1) = self.inbox.take() else {
            return Ok(());
        };
        let verified = Responder::read_message1_renewal(
            &self.context,
            &self.own_noise_private,
            self.own_mlkem,
            &message1,
            &self.cur_hash,
            rng,
        );
        let Ok((responder, payload)) = verified else {
            return self.decline(refusal::BAD_OFFER);
        };
        // The offer must be the peer's, and must not change what the handshake agreed.
        if *responder.peer_static() != self.peer_noise_public || payload != self.caps_payload {
            return self.decline(refusal::BAD_OFFER);
        }
        self.verified = Some(responder);
        Ok(())
    }

    /// Responder: answer the verified offer [`Want::Answer`] asked for, after the
    /// authorization said `authz`.
    pub fn answer<R: RngCore + CryptoRng>(
        &mut self,
        _now: u64,
        authz: Authz,
        rng: &mut R,
    ) -> Result<(), EndReason> {
        let Some(responder) = self.verified.take() else {
            return Ok(());
        };
        match authz {
            Authz::Proceed => {}
            // Not counted as the peer's doing: the answer of the control plane could not be read.
            Authz::Refuse => {
                self.refuse(refusal::AUTHORIZATION);
                return Ok(());
            }
            Authz::End(why) => return Err(EndReason::Denied(why)),
        }
        let Ok((message2, pending)) =
            responder.write_message2(self.peer_mlkem, &self.caps_payload, rng)
        else {
            return self.decline(refusal::BAD_OFFER);
        };
        let hash = *pending.handshake_hash();
        // Before message 2 leaves: the initiator's switch record can follow it at once.
        if self.keys.install_responder(pending).is_err() {
            return self.decline(refusal::BUSY);
        }
        self.pending_hash = Some(hash);
        self.out.push_back(typed(TAG_ANSWER, &message2));
        Ok(())
    }

    /// The peer's sending direction is closed (end of stream): no answer, no switch and no
    /// confirmation will come. A renewal in flight is dropped or, where a direction already
    /// moved, completed on the direction that is left; the session goes on to its bound.
    pub fn peer_finished(&mut self) {
        self.finished = true;
        self.offering = None;
        self.inbox = None;
        self.verified = None;
        self.keys.recv_closed();
        self.after_close();
    }

    /// This end's sending direction is closed: nothing can be offered, answered or confirmed
    /// from here on. (The caller sends what was due -- a switch record -- before it closes.)
    pub fn local_finished(&mut self) {
        self.finished = true;
        self.offering = None;
        self.inbox = None;
        self.verified = None;
        self.out.clear();
        self.keys.send_closed();
        self.after_close();
    }

    fn after_close(&mut self) {
        if self.keys.abandon_pending() {
            self.pending_hash = None;
        }
        self.sync_completion();
        if !self.keys.moving() {
            self.moving_deadline = None;
        }
    }

    /// Timers and bounds. An error ends the session.
    pub fn tick(&mut self, now: u64) -> Result<(), EndReason> {
        let in_flight = self.in_flight();
        let over_bytes = |used: u64| {
            self.limits.max_bytes.is_some_and(|b| {
                used >= b.saturating_add(if in_flight { grace_bytes(b) } else { 0 })
            })
        };
        let over_age = |born: u64| {
            self.limits.max_age_ms.is_some_and(|a| {
                now >= born.saturating_add(a).saturating_add(if in_flight {
                    GRACE_TIME_MS
                } else {
                    0
                })
            })
        };
        if over_bytes(self.keys.used_newest()) || over_age(self.born_cur) {
            return Err(EndReason::Limit);
        }
        if self.keys.used_previous().is_some_and(over_bytes)
            || (self.keys.used_previous().is_some() && over_age(self.born_old))
        {
            return Err(EndReason::Limit);
        }
        // An authorization that takes longer than the initiator waits is not waited for; the
        // offer is still answered, with a refusal, so that the initiator hears of it.
        if (self.inbox.is_some() || self.verified.is_some()) && now >= self.inbox_deadline {
            self.inbox = None;
            self.verified = None;
            self.refuse(refusal::AUTHORIZATION);
        }
        if self.moving_deadline.is_some_and(|d| now >= d) && self.keys.moving() {
            return Err(protocol("the peer did not move to the new keys in time"));
        }
        Ok(())
    }

    /// The next moment [`Engine::tick`] or [`Engine::wants`] could change their answer, if
    /// nothing else happens before. The caller sleeps until then or until something happens.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let in_flight = self.in_flight();
        let mut at: Vec<u64> = Vec::new();
        if self.inbox.is_some() || self.verified.is_some() {
            at.push(self.inbox_deadline);
        }
        at.extend(self.moving_deadline);
        if let Some(a) = self.limits.max_age_ms {
            let grace = if in_flight { GRACE_TIME_MS } else { 0 };
            at.push(self.born_cur.saturating_add(a).saturating_add(grace));
            if self.keys.used_previous().is_some() {
                at.push(self.born_old.saturating_add(a).saturating_add(grace));
            }
            if self.role == Role::Initiator && !in_flight && !self.finished {
                at.push(self.born_cur.saturating_add(a - a / 4).max(self.retry_at));
            }
        }
        if self.role == Role::Initiator && !in_flight && !self.finished && self.retry_at > now
        {
            at.push(self.retry_at);
        }
        at.into_iter().min()
    }
}

#[cfg(test)]
#[path = "mesh_rekey_tests.rs"]
mod tests;
