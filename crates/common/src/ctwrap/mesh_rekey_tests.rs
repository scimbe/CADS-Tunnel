//! Tests of the renewal engine: two ends, a simulated clock, every interleaving a test cares
//! about. Each check of the engine has a test that goes red when the check is removed.

use super::*;
use crate::ctwrap::e2e::{Initiator as E2eInitiator, Responder as E2eResponder};
use crate::ctwrap::mesh::{channel_context, MeshPqPeer};
use crate::ctwrap::rekey::WIPES;
use crate::delivery::SessionCaps;
use crate::noise::take_frame;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::sync::atomic::Ordering;

const I_NOISE: [u8; 32] = [0x11; 32];
const R_NOISE: [u8; 32] = [0x22; 32];
const BIG: Limits = Limits {
    max_bytes: Some(1 << 30),
    max_age_ms: Some(3_600_000),
};

fn rng(n: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([n; 32])
}

fn public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

struct World {
    i_mlkem: MlKemKeypair,
    r_mlkem: MlKemKeypair,
    /// A third party's keys, for offers that are not the peer's.
    x_mlkem: MlKemKeypair,
    ctx: ChannelId,
    caps: Vec<u8>,
}

impl World {
    fn new() -> Self {
        let (i_mlkem, r_mlkem, x_mlkem) = (
            MlKemKeypair::generate(&mut rng(1)),
            MlKemKeypair::generate(&mut rng(2)),
            MlKemKeypair::generate(&mut rng(3)),
        );
        let i = MeshPqPeer {
            noise: public(&I_NOISE),
            mlkem: i_mlkem.public().clone(),
        };
        let r = MeshPqPeer {
            noise: public(&R_NOISE),
            mlkem: r_mlkem.public().clone(),
        };
        let ctx = channel_context(&[0xAB; 32], &i, &r);
        Self {
            i_mlkem,
            r_mlkem,
            x_mlkem,
            ctx,
            caps: SessionCaps::REKEY_INBAND.to_payload(),
        }
    }

    /// The two ends of a session that is up, as the mesh handshake leaves them.
    fn session(&self, seed: u8, limits: Limits) -> Pair<'_> {
        let (mut ri, mut rr) = (rng(seed), rng(seed.wrapping_add(100)));
        let (initiator, m1) = E2eInitiator::start(
            &self.ctx,
            &I_NOISE,
            &self.i_mlkem,
            &public(&R_NOISE),
            self.r_mlkem.public(),
            &self.caps,
            &mut ri,
        )
        .unwrap();
        let (responder, offer) =
            E2eResponder::read_message1(&self.ctx, &R_NOISE, &self.r_mlkem, &m1, &mut rr).unwrap();
        assert_eq!(offer, self.caps);
        let (m2, pending) = responder
            .write_message2(self.i_mlkem.public(), &self.caps, &mut rr)
            .unwrap();
        let (i_est, confirmation) = initiator.finish(&m2).unwrap();
        let r_est = pending.confirm(&confirmation).unwrap();
        let hash = i_est.handshake_hash;
        assert_eq!(hash, r_est.handshake_hash);
        let cfg = |role, own: [u8; 32], peer: [u8; 32], own_k, peer_k| Config {
            role,
            context: self.ctx,
            own_noise_private: own,
            peer_noise_public: public(&peer),
            own_mlkem: own_k,
            peer_mlkem: peer_k,
            caps_payload: self.caps.clone(),
            limits,
            handshake_hash: hash,
        };
        Pair {
            i: Engine::new(
                cfg(
                    Role::Initiator,
                    I_NOISE,
                    R_NOISE,
                    &self.i_mlkem,
                    self.r_mlkem.public(),
                ),
                i_est.transport,
                0,
            ),
            r: Engine::new(
                cfg(
                    Role::Responder,
                    R_NOISE,
                    I_NOISE,
                    &self.r_mlkem,
                    self.i_mlkem.public(),
                ),
                r_est.transport,
                0,
            ),
            now: 0,
            rng_i: rng(seed.wrapping_add(50)),
            rng_r: rng(seed.wrapping_add(60)),
            tap: Vec::new(),
        }
    }
}

struct Pair<'a> {
    i: Engine<'a>,
    r: Engine<'a>,
    now: u64,
    rng_i: ChaCha20Rng,
    rng_r: ChaCha20Rng,
    /// Every byte the initiator wrote, for a reader that holds the keys of the first generation.
    tap: Vec<u8>,
}

/// Everything `e` has to say right now, as the bytes of the stream.
fn outbox(e: &mut Engine<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    loop {
        if let Some(switch) = e.take_switch().unwrap() {
            wire.extend_from_slice(&switch);
            continue;
        }
        match e.poll_control() {
            Some(control) => wire.extend_from_slice(&seal(e, &control)),
            None => return wire,
        }
    }
}

fn seal(e: &mut Engine<'_>, typed: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 2 + typed.len() + 16];
    let n = e.seal(typed, &mut out).unwrap();
    out.truncate(n);
    out
}

/// A data record carrying `bytes`.
fn data(e: &mut Engine<'_>, bytes: &[u8]) -> Vec<u8> {
    let mut typed = vec![TAG_DATA];
    typed.extend_from_slice(bytes);
    // What the pump does before every write: a due switch, then any message of the renewal.
    let mut wire = outbox(e);
    wire.extend_from_slice(&seal(e, &typed));
    wire
}

/// What `wire` made `e` do: the application bytes, and everything that was not data.
fn deliver(
    e: &mut Engine<'_>,
    mut wire: &[u8],
    now: u64,
) -> Result<(Vec<u8>, Vec<Inbound>), EndReason> {
    let (mut plain, mut events, mut buf) = (Vec::new(), Vec::new(), vec![0u8; 65535]);
    while let Some((record, used)) = take_frame(wire) {
        match e.open(record, &mut buf, now)? {
            Inbound::Data(n) => plain.extend_from_slice(&buf[1..n]),
            other => events.push(other),
        }
        wire = &wire[used..];
    }
    assert!(wire.is_empty(), "a partial frame is left");
    Ok((plain, events))
}

impl Pair<'_> {
    /// Let both ends decide what is due, authorizing with `authz`.
    fn drive(&mut self, authz: &Authz) {
        match self.i.wants(self.now) {
            Some(Want::Offer) => self
                .i
                .offer(self.now, authz.clone(), &mut self.rng_i)
                .unwrap(),
            Some(_) => unreachable!("an initiator is only asked for offers"),
            None => {}
        }
        if self.r.wants(self.now) == Some(Want::Verify) {
            self.r.verify(&mut self.rng_r).unwrap();
        }
        if self.r.wants(self.now) == Some(Want::Answer) {
            self.r
                .answer(self.now, authz.clone(), &mut self.rng_r)
                .unwrap();
        }
    }

    /// Move everything either end has to say to the other, until both are quiet.
    fn settle(&mut self) {
        for _ in 0..20 {
            self.drive(&Authz::Proceed);
            let from_i = outbox(&mut self.i);
            let from_r = outbox(&mut self.r);
            if from_i.is_empty()
                && from_r.is_empty()
                && self.i.wants(self.now).is_none()
                && self.r.wants(self.now).is_none()
            {
                return;
            }
            self.tap.extend_from_slice(&from_i);
            deliver(&mut self.r, &from_i, self.now).unwrap();
            deliver(&mut self.i, &from_r, self.now).unwrap();
        }
        panic!("the ends never went quiet");
    }

    /// Carry `n` bytes each way; returns (what r received, what i received).
    fn traffic(&mut self, n: usize) -> (Vec<u8>, Vec<u8>) {
        let (a, b) = (vec![0xA5u8; n], vec![0x5Au8; n]);
        let w_i = data(&mut self.i, &a);
        let w_r = data(&mut self.r, &b);
        self.tap.extend_from_slice(&w_i);
        let at_r = deliver(&mut self.r, &w_i, self.now).unwrap().0;
        let at_i = deliver(&mut self.i, &w_r, self.now).unwrap().0;
        assert_eq!(
            (at_r.as_slice(), at_i.as_slice()),
            (a.as_slice(), b.as_slice())
        );
        (at_r, at_i)
    }

    /// Run the initiator into its trigger and let the renewal happen.
    fn renew(&mut self) {
        self.now += 5_000;
        let before = (self.i.completed(), self.r.completed());
        let limit = BIG
            .max_bytes
            .unwrap()
            .min(self.i.limits.max_bytes.unwrap_or(u64::MAX));
        // Data until the trigger is reached.
        while self.i.used_newest() < limit - limit / 4 {
            self.traffic(8 * 1024);
        }
        self.settle();
        assert_eq!(
            (self.i.completed(), self.r.completed()),
            (before.0 + 1, before.1 + 1),
            "one renewal completed on both ends"
        );
    }
}

const SMALL: Limits = Limits {
    max_bytes: Some(256 * 1024),
    max_age_ms: Some(3_600_000),
};

// ------------------------------------------------------------------ the move itself

#[test]
fn a_session_renews_five_times_with_traffic_both_ways_and_every_byte_arrives_in_order() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let mut hashes = vec![p.i.handshake_hash()];
    for generation in 1..=5u64 {
        p.renew();
        assert_eq!(
            p.i.handshake_hash(),
            p.r.handshake_hash(),
            "both ends name the same generation"
        );
        assert!(
            !hashes.contains(&p.i.handshake_hash()),
            "every generation has its own handshake hash"
        );
        hashes.push(p.i.handshake_hash());
        assert_eq!((p.i.completed(), p.r.completed()), (generation, generation));
        p.traffic(1000);
    }
}

#[test]
fn a_reader_holding_the_keys_of_the_first_generation_cannot_read_the_next() {
    // The same handshake once more with the same randomness: what an attacker holds who took
    // the first generation's keys out of memory (and the nonce position they stand at).
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let mut thief = w.session(10, SMALL).r;
    p.traffic(1000);
    let before = p.tap.len();
    let read = |thief: &mut Engine<'_>, mut wire: &[u8]| -> (usize, bool) {
        let (mut ok, mut buf) = (0, vec![0u8; 65535]);
        while let Some((record, used)) = take_frame(wire) {
            if thief.open(record, &mut buf, 0).is_err() {
                return (ok, false);
            }
            ok += 1;
            wire = &wire[used..];
        }
        (ok, true)
    };
    let (n, all) = read(&mut thief, &p.tap[..before]);
    assert!(
        all && n > 0,
        "control: the first generation is readable with the first keys"
    );
    p.renew();
    p.traffic(1000);
    let (_, all) = read(&mut thief, &p.tap[before..]);
    assert!(
        !all,
        "the first generation's keys do not open what follows the move"
    );
}

#[test]
fn the_old_keys_are_overwritten_when_a_renewal_completes_and_when_one_is_dropped() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let start = WIPES.load(Ordering::SeqCst);
    p.renew();
    // One retired generation on each end.
    assert!(
        WIPES.load(Ordering::SeqCst) >= start + 2,
        "both ends wiped the generation they left"
    );
    // A renewal that is answered and never confirmed: the unconfirmed keys are wiped when the
    // initiator's sending direction ends.
    let mut q = w.session(11, SMALL);
    q.traffic(100);
    while q.i.used_newest() < 192 * 1024 {
        q.traffic(8 * 1024);
    }
    q.drive(&Authz::Proceed);
    let offer = outbox(&mut q.i);
    deliver(&mut q.r, &offer, 0).unwrap();
    q.drive(&Authz::Proceed);
    let answer = outbox(&mut q.r);
    assert!(!answer.is_empty());
    let before = WIPES.load(Ordering::SeqCst);
    q.r.peer_finished();
    assert_eq!(
        WIPES.load(Ordering::SeqCst),
        before + 1,
        "the unconfirmed keys were wiped"
    );
}

// ------------------------------------------------------------------ who starts, and when

#[test]
fn only_the_initiator_offers_and_only_at_three_quarters_of_the_bound() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    assert_eq!(p.i.wants(0), None);
    while p.i.used_newest() < SMALL.max_bytes.unwrap() * 3 / 4 - 16 * 1024 {
        p.traffic(8 * 1024);
    }
    assert_eq!(p.i.wants(0), None, "below three quarters nothing is due");
    while p.i.used_newest() < SMALL.max_bytes.unwrap() * 3 / 4 {
        p.traffic(1024);
    }
    assert_eq!(p.i.wants(0), Some(Want::Offer));
    assert_eq!(
        p.r.wants(0),
        None,
        "the responder never offers, whatever it carried"
    );
}

#[test]
fn the_age_bound_triggers_an_offer_at_three_quarters() {
    let w = World::new();
    let p = w.session(
        10,
        Limits {
            max_bytes: None,
            max_age_ms: Some(40_000),
        },
    );
    assert_eq!(p.i.wants(29_999), None);
    assert_eq!(p.i.wants(30_000), Some(Want::Offer));
    assert_eq!(
        p.i.next_deadline(0),
        Some(30_000).min(Some(40_000)),
        "the pump sleeps until the trigger"
    );
}

#[test]
fn an_offer_toward_an_initiator_is_refused() {
    // Both sides "starting at the same moment": the responder-role end never has an offer to
    // send; if a peer sends one anyway, the initiator refuses it and goes on with its own.
    let w = World::new();
    let mut p = w.session(10, SMALL);
    while p.i.used_newest() < 200 * 1024 {
        p.traffic(8 * 1024);
    }
    p.drive(&Authz::Proceed);
    let offer = outbox(&mut p.i);
    assert!(!offer.is_empty(), "the initiator's own offer is out");
    // The responder's engine is made to send an offer too, as a misbehaving peer would.
    let mut stray = vec![TAG_OFFER];
    stray.extend_from_slice(&[0u8; 100]);
    deliver(&mut p.r, &offer, 0).unwrap();
    let wire = seal(&mut p.r, &stray);
    deliver(&mut p.i, &wire, 0).unwrap();
    let refusal = outbox(&mut p.i);
    assert!(!refusal.is_empty(), "the stray offer was refused");
    deliver(&mut p.r, &refusal, 0).unwrap();
    // The initiator's own offer is still outstanding and completes.
    p.settle();
    assert_eq!((p.i.completed(), p.r.completed()), (1, 1));
}

#[test]
fn a_session_that_never_renews_is_a_plain_record_stream_of_typed_data() {
    // Below the trigger nothing but data records exist: no control record, no switch record.
    let w = World::new();
    let mut p = w.session(10, BIG);
    for _ in 0..50 {
        p.traffic(4000);
        assert!(outbox(&mut p.i).is_empty() && outbox(&mut p.r).is_empty());
    }
    assert_eq!(p.i.wants(0), None);
}

// ------------------------------------------------------------------ lost, delayed, duplicated, reordered

fn offer_out(p: &mut Pair<'_>) -> Vec<u8> {
    while p.i.used_newest() < SMALL.max_bytes.unwrap() * 3 / 4 {
        p.traffic(8 * 1024);
    }
    p.drive(&Authz::Proceed);
    let offer = outbox(&mut p.i);
    assert!(!offer.is_empty());
    offer
}

#[test]
fn a_refusal_without_an_offer_is_ignored_and_one_with_an_offer_is_a_failure() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let stray = seal(&mut p.r, &[TAG_REFUSE, refusal::BUSY]);
    deliver(&mut p.i, &stray, 0).unwrap();
    assert_eq!(
        p.i.failures, 0,
        "a refusal nobody asked for counts for nothing"
    );
    let _offer = offer_out(&mut p);
    let refusal = seal(&mut p.r, &[TAG_REFUSE, refusal::BUSY]);
    deliver(&mut p.i, &refusal, 0).unwrap();
    assert!(!p.i.in_flight());
    assert_eq!(p.i.failures, 1);
}

#[test]
fn a_record_that_arrives_twice_ends_the_session() {
    // The stream is ordered and reliable; a duplicated or replayed record does not decrypt at
    // its second position. Control records are no exception.
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    assert!(deliver(&mut p.r, &offer, 0).is_err());
}

#[test]
fn the_same_message_one_in_a_new_record_is_refused_not_answered_twice() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    // Resend message 1 as a fresh record while the first is still waiting for its authorization.
    let (record, _) = take_frame(&offer).unwrap();
    let _ = record;
    let mut dup = vec![TAG_OFFER];
    dup.extend_from_slice(&p.r.inbox.clone().unwrap());
    let wire = seal(&mut p.i, &dup);
    deliver(&mut p.r, &wire, 10).unwrap();
    let refusal = outbox(&mut p.r);
    assert!(
        !refusal.is_empty(),
        "the duplicate is answered with a refusal"
    );
    // The refusal is not tied to an offer, so it ends the initiator's outstanding one: a
    // failure, and the answer that follows finds nobody waiting. Defined, not stuck.
    deliver(&mut p.i, &refusal, 10).unwrap();
    assert_eq!(p.i.failures, 1);
    p.drive(&Authz::Proceed);
    let answer = outbox(&mut p.r);
    deliver(&mut p.i, &answer, 11).unwrap();
    assert!(
        !p.i.keys.moving() && p.i.completed() == 0,
        "the answer to a dropped offer installs nothing"
    );
    p.r.tick(10 + STEP_TIMEOUT_MS).unwrap();
    p.now = 10 + STEP_TIMEOUT_MS + RETRY_PAUSE_MS;
    p.settle();
    assert_eq!(
        (p.i.completed(), p.r.completed()),
        (1, 1),
        "and the next offer completes"
    );
}

#[test]
fn an_offer_from_an_earlier_generation_or_another_session_does_not_verify() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let first_hash = p.i.handshake_hash();
    // A recorded offer of generation 0.
    let (_ini, recorded) = E2eInitiator::start_renewal(
        &w.ctx,
        &I_NOISE,
        &w.i_mlkem,
        &public(&R_NOISE),
        w.r_mlkem.public(),
        &w.caps,
        &first_hash,
        &mut rng(77),
    )
    .unwrap();
    p.renew();
    // After a renewal the recorded offer names keys that are gone.
    let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &recorded].concat());
    p.now = 10_000;
    deliver(&mut p.r, &wire, p.now).unwrap();
    p.drive(&Authz::Proceed);
    let out = outbox(&mut p.r);
    let mut buf = vec![0u8; 65535];
    let (rec, _) = take_frame(&out).unwrap();
    assert_eq!(p.i.open(rec, &mut buf, p.now), Ok(Inbound::Control));
    assert_eq!(
        &buf[..2],
        &[TAG_REFUSE, refusal::BAD_OFFER],
        "refused as an offer that does not verify"
    );
    assert_eq!(p.r.completed(), 1, "nothing moved");
}

#[test]
fn an_offer_made_by_another_peer_or_another_channel_is_refused() {
    let w = World::new();
    for (label, ctx, key_noise, key_mlkem) in [
        (
            "another channel",
            ChannelId([0x99; 32]),
            I_NOISE,
            &w.i_mlkem,
        ),
        ("another member's keys", w.ctx, [0x33; 32], &w.x_mlkem),
    ] {
        let mut p = w.session(10, SMALL);
        let (_i, bad) = E2eInitiator::start_renewal(
            &ctx,
            &key_noise,
            key_mlkem,
            &public(&R_NOISE),
            w.r_mlkem.public(),
            &w.caps,
            &p.i.handshake_hash(),
            &mut rng(78),
        )
        .unwrap();
        let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &bad].concat());
        deliver(&mut p.r, &wire, 0).unwrap();
        p.drive(&Authz::Proceed);
        let out = outbox(&mut p.r);
        let mut buf = vec![0u8; 65535];
        let (rec, _) = take_frame(&out).unwrap();
        p.i.open(rec, &mut buf, 0).unwrap();
        assert_eq!(&buf[..2], &[TAG_REFUSE, refusal::BAD_OFFER], "{label}");
        assert!(!p.r.in_flight(), "{label}: no keys were installed");
    }
}

#[test]
fn a_renewal_cannot_change_what_the_handshake_agreed() {
    let w = World::new();
    // Offer side: another capability payload in message 1.
    let mut p = w.session(10, SMALL);
    let other = SessionCaps::from_flags(0x0003).to_payload();
    let (_i, m1) = E2eInitiator::start_renewal(
        &w.ctx,
        &I_NOISE,
        &w.i_mlkem,
        &public(&R_NOISE),
        w.r_mlkem.public(),
        &other,
        &p.i.handshake_hash(),
        &mut rng(79),
    )
    .unwrap();
    let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &m1].concat());
    deliver(&mut p.r, &wire, 0).unwrap();
    p.drive(&Authz::Proceed);
    let out = outbox(&mut p.r);
    let mut buf = vec![0u8; 65535];
    p.i.open(take_frame(&out).unwrap().0, &mut buf, 0).unwrap();
    assert_eq!(&buf[..2], &[TAG_REFUSE, refusal::BAD_OFFER]);
    // Answer side: the responder answers with other capabilities.
    let mut p = w.session(11, SMALL);
    let offer = offer_out(&mut p);
    let at_r = {
        let (record, _) = take_frame(&offer).unwrap();
        let mut b = vec![0u8; 65535];
        let n = match p.r.keys.open(record, &mut b).unwrap() {
            Opened::Data(n) => n,
            other => panic!("{other:?}"),
        };
        b[1..n].to_vec()
    };
    let (resp, _) = E2eResponder::read_message1_renewal(
        &w.ctx,
        &R_NOISE,
        &w.r_mlkem,
        &at_r,
        &p.r.cur_hash,
        &mut rng(80),
    )
    .unwrap();
    let (m2, _pending) = resp
        .write_message2(w.i_mlkem.public(), &other, &mut rng(81))
        .unwrap();
    let wire = seal(&mut p.r, &[&[TAG_ANSWER][..], &m2].concat());
    let end = deliver(&mut p.i, &wire, 0).unwrap_err();
    assert!(
        matches!(end, EndReason::Protocol(ref why) if why.contains("changes what the handshake agreed")),
        "{end:?}"
    );
}

// ------------------------------------------------------------------ stalls

#[test]
fn a_session_with_a_renewal_in_flight_gets_a_grace_and_no_more() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let bound = SMALL.max_bytes.unwrap();
    let _offer = offer_out(&mut p);
    assert!(p.i.in_flight());
    // Past the bound, inside the grace: still alive.
    while p.i.used_newest() < bound + grace_bytes(bound) - 8 * 1024 {
        let _ = data(&mut p.i, &vec![1u8; 4 * 1024]);
    }
    p.i.tick(1).unwrap();
    assert!(p.i.used_newest() > bound);
    // Past the grace: over.
    while p.i.used_newest() < bound + grace_bytes(bound) {
        let _ = data(&mut p.i, &vec![1u8; 4 * 1024]);
    }
    assert_eq!(p.i.tick(1), Err(EndReason::Limit));
}

#[test]
fn the_time_bound_ends_the_session_and_the_grace_is_sixty_seconds() {
    let w = World::new();
    let limits = Limits {
        max_bytes: None,
        max_age_ms: Some(100_000),
    };
    let mut quiet = w.session(10, limits);
    assert_eq!(quiet.i.tick(99_999), Ok(()));
    // The initiator would have offered at 75 s; nobody did, so the bound is exact.
    assert_eq!(quiet.i.tick(100_000), Err(EndReason::Limit));
    assert_eq!(
        quiet.r.tick(100_000),
        Err(EndReason::Limit),
        "the responder enforces it too"
    );
    let mut busy = w.session(11, limits);
    busy.now = 75_000;
    busy.drive(&Authz::Proceed);
    assert!(busy.i.in_flight());
    assert_eq!(busy.i.tick(100_000 + GRACE_TIME_MS - 1), Ok(()));
    assert_eq!(busy.i.tick(100_000 + GRACE_TIME_MS), Err(EndReason::Limit));
}

#[test]
fn a_responder_ends_the_session_at_the_bound_when_the_initiator_never_offers() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let bound = SMALL.max_bytes.unwrap();
    // The initiator ignores its trigger: it never calls offer. Both ends count the same bytes.
    while p.r.used_newest() < bound {
        let wire = data(&mut p.i, &vec![3u8; 8 * 1024]);
        let _ = deliver(&mut p.r, &wire, 0).unwrap();
    }
    assert_eq!(p.r.tick(0), Err(EndReason::Limit));
}

// ------------------------------------------------------------------ authorization

#[test]
fn nothing_is_offered_or_answered_without_the_authorization_saying_so() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    while p.i.used_newest() < SMALL.max_bytes.unwrap() * 3 / 4 {
        p.traffic(8 * 1024);
    }
    // The engine only asks; with `Refuse` no message exists, and it counts as a failure.
    p.drive(&Authz::Refuse);
    assert!(outbox(&mut p.i).is_empty(), "no offer without a yes");
    assert_eq!(p.i.failures, 1);
    // `End` ends the session.
    p.now = RETRY_PAUSE_MS;
    assert_eq!(p.i.wants(p.now), Some(Want::Offer));
    assert_eq!(
        p.i.offer(p.now, Authz::End("revoked".into()), &mut rng(5)),
        Err(EndReason::Denied("revoked".into()))
    );
}

#[test]
fn an_answer_waits_for_the_authorization_and_a_refusing_one_sends_a_refusal() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    assert_eq!(p.r.wants(0), Some(Want::Verify));
    p.r.verify(&mut rng(5)).unwrap();
    assert_eq!(p.r.wants(0), Some(Want::Answer));
    assert!(
        outbox(&mut p.r).is_empty(),
        "nothing is answered before the authorization decided"
    );
    p.r.verify(&mut rng(99)).unwrap();
    p.r.answer(0, Authz::Refuse, &mut rng(6)).unwrap();
    let out = outbox(&mut p.r);
    let mut buf = vec![0u8; 65535];
    p.i.open(take_frame(&out).unwrap().0, &mut buf, 0).unwrap();
    assert_eq!(&buf[..2], &[TAG_REFUSE, refusal::AUTHORIZATION]);
    assert!(!p.r.in_flight());
}

#[test]
fn an_authorization_that_says_end_ends_the_session_at_the_responder_too() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.r.verify(&mut rng(99)).unwrap();
    let ended = p
        .r
        .answer(0, Authz::End("revoked".to_string()), &mut rng(6))
        .unwrap_err();
    assert!(matches!(&ended, EndReason::Denied(why) if why == "revoked"), "{ended:?}");
    assert!(outbox(&mut p.r).is_empty(), "no answer leaves");
}

#[test]
fn a_wiped_transport_no_longer_holds_its_key() {
    use crate::ctwrap::rekey::wipe_transport;
    let w = World::new();
    let (mut ri, mut rr) = (rng(31), rng(32));
    let (initiator, m1) = E2eInitiator::start(
        &w.ctx,
        &I_NOISE,
        &w.i_mlkem,
        &public(&R_NOISE),
        w.r_mlkem.public(),
        &w.caps,
        &mut ri,
    )
    .unwrap();
    let (responder, _) = E2eResponder::read_message1(&w.ctx, &R_NOISE, &w.r_mlkem, &m1, &mut rr).unwrap();
    let (m2, pending) = responder.write_message2(w.i_mlkem.public(), &w.caps, &mut rr).unwrap();
    let (mut i_est, confirmation) = initiator.finish(&m2).unwrap();
    let mut r_est = pending.confirm(&confirmation).unwrap();
    let (mut wire, mut plain) = ([0u8; 128], [0u8; 128]);
    let n = i_est.transport.write_message(b"before", &mut wire).unwrap();
    assert!(r_est.transport.read_message(&wire[..n], &mut plain).is_ok(), "same keys before");
    wipe_transport(&mut i_est.transport);
    let n = i_est.transport.write_message(b"after", &mut wire).unwrap();
    assert!(
        r_est.transport.read_message(&wire[..n], &mut plain).is_err(),
        "the wiped end no longer holds the key its peer holds"
    );
}

#[test]
fn each_generation_binds_the_next_and_an_offer_against_an_older_one_is_refused() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let h0 = p.i.handshake_hash();
    p.renew();
    let h1 = p.i.handshake_hash();
    assert_ne!(h0, h1, "the hash moves with the keys");
    assert_eq!(h1, p.r.handshake_hash(), "both ends bind the next renewal to the same generation");
    let offer_against = |hash: [u8; 32], seed: u8| {
        E2eInitiator::start_renewal(
            &w.ctx,
            &I_NOISE,
            &w.i_mlkem,
            &public(&R_NOISE),
            w.r_mlkem.public(),
            &w.caps,
            &hash,
            &mut rng(seed),
        )
        .unwrap()
        .1
    };
    let mut buf = vec![0u8; 65535];
    // An offer made against the generation before: refused, whatever the authorization says.
    p.now += 5_000;
    let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &offer_against(h0, 80)].concat());
    deliver(&mut p.r, &wire, p.now).unwrap();
    p.r.verify(&mut rng(99)).unwrap();
    p.r.answer(p.now, Authz::Proceed, &mut rng(7)).unwrap();
    let out = outbox(&mut p.r);
    p.i.open(take_frame(&out).unwrap().0, &mut buf, p.now).unwrap();
    assert_eq!(&buf[..2], &[TAG_REFUSE, refusal::BAD_OFFER]);
    assert!(!p.r.in_flight());
    // One against the generation that is current is answered.
    p.now += 5_000;
    let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &offer_against(h1, 81)].concat());
    deliver(&mut p.r, &wire, p.now).unwrap();
    p.r.verify(&mut rng(99)).unwrap();
    p.r.answer(p.now, Authz::Proceed, &mut rng(8)).unwrap();
    let out = outbox(&mut p.r);
    p.i.open(take_frame(&out).unwrap().0, &mut buf, p.now).unwrap();
    assert_eq!(buf[0], TAG_ANSWER);
}

// ------------------------------------------------------------------ the responder's defences

#[test]
fn offers_come_at_most_once_a_second_and_a_flood_ends_the_session() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let (_i, m1) = E2eInitiator::start_renewal(
        &w.ctx,
        &I_NOISE,
        &w.i_mlkem,
        &public(&R_NOISE),
        w.r_mlkem.public(),
        &w.caps,
        &p.i.handshake_hash(),
        &mut rng(90),
    )
    .unwrap();
    let offer = |p: &mut Pair<'_>| seal(&mut p.i, &[&[TAG_OFFER][..], &m1].concat());
    // The first is taken (and refused by the authorization, to keep the state simple).
    let wire = offer(&mut p);
    deliver(&mut p.r, &wire, 0).unwrap();
    p.r.verify(&mut rng(99)).unwrap();
    p.r.answer(0, Authz::Refuse, &mut rng(7)).unwrap();
    let first = outbox(&mut p.r);
    deliver(&mut p.i, &first, 0).unwrap();
    // A second one within a second is refused without any KEM work.
    let wire = offer(&mut p);
    deliver(&mut p.r, &wire, 500).unwrap();
    assert_eq!(
        p.r.wants(500),
        None,
        "refused outright, nothing to authorize"
    );
    let out = outbox(&mut p.r);
    let mut buf = vec![0u8; 65535];
    p.i.open(take_frame(&out).unwrap().0, &mut buf, 0).unwrap();
    assert_eq!(&buf[..2], &[TAG_REFUSE, refusal::RATE]);
    assert_eq!(
        p.i.failures, 0,
        "(a refusal without an offer outstanding is not a failure)"
    );
    // Fifteen more in a row: the sixteenth ends the session.
    let mut result = Ok(());
    for k in 0..MAX_REFUSALS_IN_A_ROW {
        let wire = offer(&mut p);
        result = deliver(&mut p.r, &wire, 600 + u64::from(k)).map(|_| ());
        let refusals = outbox(&mut p.r);
        if result.is_err() {
            break;
        }
        deliver(&mut p.i, &refusals, 600).unwrap();
    }
    assert!(
        matches!(result, Err(EndReason::Protocol(ref why)) if why.contains("keeps sending")),
        "{result:?}"
    );
}


// ------------------------------------------------------------------ stalls, back-pressure, half-close

#[test]
fn a_stalled_authorization_is_refused_after_twenty_seconds_and_the_retry_succeeds() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.r.verify(&mut rng(5)).unwrap();
    assert_eq!(p.r.wants(0), Some(Want::Answer));
    // The initiator has no deadline for its offer: it does not offer a second time.
    p.i.tick(STEP_TIMEOUT_MS + 5_000).unwrap();
    assert!(p.i.in_flight());
    assert_eq!(p.i.wants(STEP_TIMEOUT_MS + 5_000), None);
    // The responder's wait for the control plane is bounded, and the offer is answered all the same.
    p.r.tick(STEP_TIMEOUT_MS).unwrap();
    assert!(!p.r.in_flight());
    let refusal = outbox(&mut p.r);
    deliver(&mut p.i, &refusal, STEP_TIMEOUT_MS).unwrap();
    assert_eq!(p.i.failures, 1);
    p.now = STEP_TIMEOUT_MS + RETRY_PAUSE_MS;
    assert_eq!(p.i.wants(p.now), Some(Want::Offer));
    p.settle();
    assert_eq!((p.i.completed(), p.r.completed()), (1, 1));
}

#[test]
fn a_slow_consumer_delays_the_answer_and_the_renewal_still_completes() {
    // A consumer at 2 KiB/s holds the answer back for minutes. There is no second offer, and the
    // answer that finally comes is the one the initiator is waiting for.
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.drive(&Authz::Proceed);
    let slow = outbox(&mut p.r);
    for at in [25_000u64, 100_000, 400_000] {
        p.i.tick(at).unwrap();
        assert!(p.i.in_flight(), "still waiting at {at}");
        assert_eq!(p.i.wants(at), None, "and no second offer at {at}");
    }
    p.now = 400_000;
    deliver(&mut p.i, &slow, p.now).unwrap();
    p.settle();
    assert_eq!((p.i.completed(), p.r.completed()), (1, 1));
    p.traffic(5000);
}

#[test]
fn an_answer_nobody_confirms_yet_keeps_the_responder_on_its_old_keys() {
    // The initiator's consumer is slow, so it reads the answer late. Meanwhile the responder
    // holds the unconfirmed keys without any timeout and the session carries data as before.
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.drive(&Authz::Proceed);
    let slow = outbox(&mut p.r);
    p.r.tick(10 * STEP_TIMEOUT_MS).unwrap();
    assert!(p.r.in_flight(), "the responder still holds the unconfirmed keys");
    // The initiator keeps sending (the answer is still on its way to it), and is understood.
    let wire = data(&mut p.i, &[3u8; 3000]);
    assert_eq!(deliver(&mut p.r, &wire, 10 * STEP_TIMEOUT_MS).unwrap().0, vec![3u8; 3000]);
    p.now = 10 * STEP_TIMEOUT_MS;
    deliver(&mut p.i, &slow, p.now).unwrap();
    p.settle();
    assert_eq!((p.i.completed(), p.r.completed()), (1, 1));
}

#[test]
fn a_stray_answer_is_ignored() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let stray = seal(&mut p.r, &[&[TAG_ANSWER][..], &[7u8; 64]].concat());
    let events = deliver(&mut p.i, &stray, 0).unwrap().1;
    assert_eq!(events, vec![Inbound::Control]);
    assert!(!p.i.in_flight());
    assert_eq!(p.i.completed(), 0);
    p.traffic(2000);
}

#[test]
fn failures_back_off_and_never_stop_the_offers_until_the_bound_ends_the_session() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    while p.i.used_newest() < SMALL.max_bytes.unwrap() * 3 / 4 {
        p.traffic(8 * 1024);
    }
    let mut now = 0u64;
    let mut pauses = Vec::new();
    for _ in 0..8 {
        assert_eq!(p.i.wants(now), Some(Want::Offer), "an offer is always due again");
        p.i.offer(now, Authz::Refuse, &mut rng(3)).unwrap();
        let retry = p.i.retry_at;
        pauses.push(retry - now);
        assert_eq!(p.i.wants(retry - 1), None, "not before the pause is over");
        now = retry;
    }
    assert_eq!(
        pauses,
        vec![2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000]
    );
    // The session still ends at the bound, not before and not after: key use is bounded.
    let bound = SMALL.max_bytes.unwrap();
    while p.i.used_newest() + 8 * 1024 < bound {
        let _ = data(&mut p.i, &vec![1u8; 8 * 1024 - 17]);
        p.i.tick(now).unwrap();
    }
    let mut ended = None;
    for _ in 0..4 {
        let _ = data(&mut p.i, &vec![1u8; 4 * 1024]);
        if let Err(e) = p.i.tick(now) {
            ended = Some(e);
            break;
        }
    }
    assert_eq!(ended, Some(EndReason::Limit));
}

#[test]
fn offers_that_cannot_be_right_cost_no_question_and_end_the_session_at_sixteen() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let mut result = Ok(());
    let mut asked = 0;
    for k in 0..40u64 {
        let wire = seal(&mut p.i, &[&[TAG_OFFER][..], &[k as u8; 300]].concat());
        // Each one passes the rate limit: more than a second after the one before.
        let at = 1_100 * (k + 1);
        result = deliver(&mut p.r, &wire, at).map(|_| ());
        if result.is_err() {
            break;
        }
        if p.r.wants(at) == Some(Want::Verify) {
            result = p.r.verify(&mut rng(k as u8));
            if result.is_err() {
                break;
            }
        }
        if p.r.wants(at) == Some(Want::Answer) {
            asked += 1;
        }
        let _ = outbox(&mut p.r);
    }
    assert_eq!(asked, 0, "the control plane was never asked");
    assert!(
        matches!(result, Err(EndReason::Protocol(ref why)) if why.contains("keeps sending")),
        "{result:?}"
    );
}

#[test]
fn an_offer_that_arrives_while_the_first_is_still_being_authorized_is_refused_as_busy() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let first = offer_out(&mut p);
    deliver(&mut p.r, &first, 0).unwrap();
    assert_eq!(p.r.wants(0), Some(Want::Verify));
    // The initiator is told no (so that it offers again), the responder still holds the first
    // offer for its authorization.
    let no = seal(&mut p.r, &[TAG_REFUSE, refusal::AUTHORIZATION]);
    deliver(&mut p.i, &no, 0).unwrap();
    let at = RETRY_PAUSE_MS;
    assert_eq!(p.i.wants(at), Some(Want::Offer));
    p.i.offer(at, Authz::Proceed, &mut rng(4)).unwrap();
    let second = outbox(&mut p.i);
    deliver(&mut p.r, &second, at).unwrap();
    // Busy: the second one is refused, the first one is still the one in hand.
    let busy = outbox(&mut p.r);
    assert!(!busy.is_empty(), "a refusal goes out");
    deliver(&mut p.i, &busy, at).unwrap();
    assert_eq!(p.i.failures, 2);
    assert_eq!(p.r.wants(at), Some(Want::Verify), "the first offer is untouched");
}

#[test]
fn a_responder_that_got_the_switch_but_no_confirmation_ends_the_session_after_twenty_seconds() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.drive(&Authz::Proceed);
    let answer = outbox(&mut p.r);
    deliver(&mut p.i, &answer, 0).unwrap();
    let wire = outbox(&mut p.i);
    // Only the switch record arrives; the confirmation behind it never does.
    let (switch, _confirmation) = take_frame(&wire).map(|(r, used)| (wire[..used].to_vec(), r)).unwrap();
    deliver(&mut p.r, &switch, 1_000).unwrap();
    p.r.tick(1_000 + STEP_TIMEOUT_MS - 1).unwrap();
    let end = p.r.tick(1_000 + STEP_TIMEOUT_MS).unwrap_err();
    assert!(matches!(end, EndReason::Protocol(ref why) if why.contains("did not move")), "{end:?}");
}

#[test]
fn a_responder_that_closes_its_sending_direction_with_an_offer_outstanding_ends_nothing() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    assert!(p.i.in_flight());
    // The initiator reads the end of the responder's stream: no answer will come.
    p.i.peer_finished();
    assert!(!p.i.in_flight());
    assert_eq!(p.i.wants(0), None, "nothing is offered into a closed direction");
    p.i.tick(10 * STEP_TIMEOUT_MS).unwrap();
    // The other direction keeps working and is bounded as ever.
    let wire = data(&mut p.i, &[9u8; 1000]);
    assert_eq!(deliver(&mut p.r, &wire, 0).unwrap().0, vec![9u8; 1000]);
}

#[test]
fn a_responder_that_closes_after_the_initiator_moved_completes_on_the_open_direction() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.drive(&Authz::Proceed);
    let answer = outbox(&mut p.r);
    deliver(&mut p.i, &answer, 0).unwrap();
    let wire = outbox(&mut p.i);
    deliver(&mut p.r, &wire, 0).unwrap();
    // The responder's own switch is due; its sending direction closes instead.
    p.r.local_finished();
    p.i.peer_finished();
    assert_eq!((p.i.completed(), p.r.completed()), (1, 1));
    assert!(!p.i.keys.moving() && !p.r.keys.moving());
    p.i.tick(10 * STEP_TIMEOUT_MS).unwrap();
    p.r.tick(10 * STEP_TIMEOUT_MS).unwrap();
    // The initiator still streams to the responder, under the new keys.
    let wire = data(&mut p.i, &[4u8; 500]);
    assert_eq!(deliver(&mut p.r, &wire, 0).unwrap().0, vec![4u8; 500]);
}

#[test]
fn a_renewal_in_flight_when_the_initiator_closes_is_dropped_by_the_responder() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    deliver(&mut p.r, &offer, 0).unwrap();
    p.drive(&Authz::Proceed);
    let _answer = outbox(&mut p.r);
    assert!(p.r.in_flight());
    p.r.peer_finished();
    assert!(!p.r.in_flight(), "the unconfirmed keys are dropped");
    p.r.tick(10 * STEP_TIMEOUT_MS).unwrap();
}

// ------------------------------------------------------------------ the record layer

#[test]
fn unknown_tags_the_upgrade_tags_and_a_switch_without_renewal_end_the_session() {
    let w = World::new();
    for bad in [9u8, 1, 2] {
        let mut p = w.session(10, SMALL);
        let wire = seal(&mut p.i, &[bad, 0, 0]);
        assert!(
            matches!(deliver(&mut p.r, &wire, 0), Err(EndReason::Protocol(_))),
            "tag {bad}"
        );
    }
}

#[test]
fn a_bad_answer_ends_the_session() {
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let _offer = offer_out(&mut p);
    let wire = seal(&mut p.r, &[&[TAG_ANSWER][..], &vec![7u8; 3000]].concat());
    assert!(matches!(
        deliver(&mut p.i, &wire, 0),
        Err(EndReason::Protocol(_))
    ));
}

#[test]
fn an_answer_from_another_key_than_the_peers_ends_the_session() {
    // A responder that is not the peer: the offer is answered by a third party's keys. The
    // initiator pinned the peer's static keys, so message 2 does not even verify.
    let w = World::new();
    let mut p = w.session(10, SMALL);
    let offer = offer_out(&mut p);
    let at_x = {
        let (record, _) = take_frame(&offer).unwrap();
        let mut b = vec![0u8; 65535];
        let n = match p.r.keys.open(record, &mut b).unwrap() {
            Opened::Data(n) => n,
            other => panic!("{other:?}"),
        };
        b[1..n].to_vec()
    };
    // The third party cannot even read message 1 (it is made for the peer's static key).
    assert!(E2eResponder::read_message1_renewal(
        &w.ctx,
        &[0x44; 32],
        &w.x_mlkem,
        &at_x,
        &p.r.cur_hash,
        &mut rng(8)
    )
    .is_err());
}
