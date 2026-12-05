//! Suite `ct-e2e/1`: positive, interoperability and negative tests of the hybrid handshake.
//!
//! - **Reference peers.** The wire format documented in `ctwrap::e2e` is re-implemented here
//!   from raw `snow`, the ML-KEM API and the documented formulas, and run against the
//!   production code in both directions. A deviation between documentation and code fails.
//! - **Interoperability vectors.** With fixed randomness the whole transcript is fixed. It is
//!   pinned in `tests/fixtures/ct_e2e1_vectors.txt` and by a SHA-256 constant in this file.
//! - **Negative tests.** Wrong prologue (channel id), wrong suite, wrong KEM key or
//!   ciphertext, wrong static key, any flipped bit, truncation: none of them yields a session.
//! - **Dependency probes.** An observer who holds every X25519 secret of a session but no
//!   ML-KEM secret cannot open message 1 or derive the transport keys. These are probes of the
//!   key schedule, not a proof; the proof obligations are in `formal/ct-wrap/`.
//! - **Initiator authentication and key confirmation** (review round 2). The transport keys
//!   depend on a secret encapsulated against the member's static ML-KEM key from its grant, and
//!   the responder has a session only after the initiator's confirmation record. The attacks
//!   that found it: a peer with the member's X25519 secret alone, and a replayed message 1.
//! - **Admission.** The responder's read deadline, the keyed KEM gate and the point at which
//!   it is asked (review findings of round 1, each with the attack that found it).
//! - **Grant binding.** The whole chain invitation -> redemption -> grant v2 -> handshake: the
//!   responder authorizes exactly the Noise key the hybrid-signed grant names.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ct_common::a2a::{a2a_initiate, a2a_recv, a2a_respond_with_peer_key, a2a_send};
use ct_common::channel::{ChannelId, Direction, Rights};
use ct_common::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags, WrapChannelDescriptor};
use ct_common::ctwrap::e2e::{
    e2e_initiate, e2e_respond, Admission, Authorized, E2eError, Established, GateKey, Initiator, KemGate, PqRefusal,
    Responder, UnlimitedKemGate, WindowKemGate, CONFIRMATION_LEN, CONFIRMATION_PLAINTEXT,
    DEFAULT_HANDSHAKE_READ_TIMEOUT, MAX_HANDSHAKE_READ_TIMEOUT, MESSAGE1_MAX_PAYLOAD, MESSAGE1_MIN_LEN,
    MESSAGE2_MIN_LEN, NOISE_PARAMS_E2E1, PREAMBLE, SUITE_ID_E2E1,
};
use ct_common::ctwrap::grant::{authorize_handshake_peer, verify_grant_for_wrap_channel};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::invite::{create_invitation, issue_grant, MemoryJournal, RedeemRequest, RedemptionJournal};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use ct_common::delivery::SessionCaps;
use ct_common::noise::{frame, origin_handshake, NOISE_PARAMS};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

const I_NOISE: [u8; 32] = [0x11; 32];
const R_NOISE: [u8; 32] = [0x22; 32];
const CHANNEL: ChannelId = ChannelId([0x77; 32]);

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// The source every test handshake is attributed to unless the test is about sources.
fn source() -> GateKey {
    GateKey::holder(&[0xA0; 32])
}

fn rng(n: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([n; 32])
}

fn responder_kem() -> MlKemKeypair {
    MlKemKeypair::from_seed(&[0x55; 64])
}

/// The member's static ML-KEM key, the one its grant v2 names.
const I_MLKEM_SEED: [u8; 64] = [0x66; 64];

fn initiator_kem() -> &'static MlKemKeypair {
    static KEY: std::sync::OnceLock<MlKemKeypair> = std::sync::OnceLock::new();
    KEY.get_or_init(|| MlKemKeypair::from_seed(&I_MLKEM_SEED))
}

/// What an `authorize` callback returns for the member of these tests.
fn admit(answer: &[u8]) -> Authorized {
    Authorized { peer_mlkem: initiator_kem().public().clone(), answer: answer.to_vec() }
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

/// One full production handshake with fixed randomness.
struct Run {
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    /// The initiator's first transport record, which makes the responder's session exist.
    confirmation: Vec<u8>,
    initiator: Established,
    responder: Established,
    offer_seen: Vec<u8>,
}

fn run(payload1: &[u8], payload2: &[u8], i_seed: u8, r_seed: u8) -> Run {
    let kem = responder_kem();
    let (i, msg1) =
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), payload1, &mut rng(i_seed)).unwrap();
    let mut r_rng = rng(r_seed);
    let (r, offer_seen) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    let (msg2, pending) = r.write_message2(initiator_kem().public(), payload2, &mut r_rng).unwrap();
    let (initiator, confirmation) = i.finish(&msg2).unwrap();
    let responder = pending.confirm(&confirmation).unwrap();
    Run { msg1, msg2, confirmation, initiator, responder, offer_seen }
}

fn transport_round_trip(a: &mut snow::TransportState, b: &mut snow::TransportState) {
    let mut ct = vec![0u8; 256];
    let mut pt = vec![0u8; 256];
    for msg in [&b"first"[..], &b"second, a little longer"[..]] {
        let n = a.write_message(msg, &mut ct).unwrap();
        let m = b.read_message(&ct[..n], &mut pt).unwrap();
        assert_eq!(&pt[..m], msg);
        let n = b.write_message(msg, &mut ct).unwrap();
        let m = a.read_message(&ct[..n], &mut pt).unwrap();
        assert_eq!(&pt[..m], msg);
    }
}

#[test]
fn the_handshake_establishes_one_session_with_the_documented_sizes() {
    let offer = SessionCaps::DELIVERY_ACK.to_payload();
    let mut s = run(&offer, b"answer", 1, 2);
    assert_eq!(s.msg1.len(), MESSAGE1_MIN_LEN + offer.len());
    assert_eq!(s.msg1.len(), 2368 + 6);
    assert_eq!(s.msg2.len(), MESSAGE2_MIN_LEN + 6);
    assert_eq!(s.msg2.len(), 2 * 1088 + 48 + 6);
    assert_eq!(s.confirmation.len(), CONFIRMATION_LEN);
    assert_eq!(CONFIRMATION_LEN, 32);
    assert_eq!(s.offer_seen, offer);
    assert_eq!(s.initiator.payload, b"answer");
    assert_eq!(s.initiator.handshake_hash, s.responder.handshake_hash);
    assert_eq!(s.initiator.peer_static, x25519_public(&R_NOISE));
    assert_eq!(s.responder.peer_static, x25519_public(&I_NOISE));
    transport_round_trip(&mut s.initiator.transport, &mut s.responder.transport);
}

#[test]
fn two_sessions_never_share_a_handshake_hash() {
    let a = run(b"", b"", 1, 2);
    let b = run(b"", b"", 3, 4);
    assert_ne!(a.initiator.handshake_hash, b.initiator.handshake_hash);
    assert_ne!(a.msg1, b.msg1);
}

// ---------------------------------------------------------------------------------------
// Reference peers: the documented format, written out independently of ctwrap::e2e.
// ---------------------------------------------------------------------------------------

fn ref_psk(label: &[u8], ss: &[u8; 32], ct: &[u8], ek: &[u8], channel: &ChannelId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
    h.update(ss);
    h.update(ct);
    h.update(ek);
    h.update(channel.0);
    h.finalize().into()
}

/// `psk2 = SHA-256(len ‖ "ct-e2e/1 psk2" ‖ ss_eph ‖ ss_init ‖ ct_eph ‖ ct_init ‖ ek_eph ‖
/// ek_init ‖ channel_id)`: the ephemeral encapsulation and the one against the initiator's
/// static key.
fn ref_psk2(eph: (&[u8; 32], &[u8], &[u8]), init: (&[u8; 32], &[u8], &[u8]), channel: &ChannelId) -> [u8; 32] {
    let label = b"ct-e2e/1 psk2";
    let mut h = Sha256::new();
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
    h.update(eph.0);
    h.update(init.0);
    h.update(eph.1);
    h.update(init.1);
    h.update(eph.2);
    h.update(init.2);
    h.update(channel.0);
    h.finalize().into()
}

/// Which of the two message-2 secrets a reference responder derives correctly.
#[derive(Clone, Copy)]
struct Knows {
    eph: bool,
    init: bool,
}

const BOTH: Knows = Knows { eph: true, init: true };

fn ref_prologue(channel: &ChannelId, ct_static: &[u8]) -> Vec<u8> {
    let mut p = b"CTH\x01\x01".to_vec();
    p.extend_from_slice(&channel.0);
    p.extend_from_slice(ct_static);
    p
}

/// What a reference responder knows about the secrets. `None` models an observer who lacks it.
struct RefSecrets<'a> {
    noise_private: &'a [u8; 32],
    mlkem: Option<&'a MlKemKeypair>,
    /// The responder's public ML-KEM key (always public).
    mlkem_public: &'a [u8; MLKEM768_EK_LEN],
}

fn ref_responder_read1(
    pattern: &str,
    channel: &ChannelId,
    secrets: &RefSecrets<'_>,
    msg1: &[u8],
) -> Result<(snow::HandshakeState, Vec<u8>, Vec<u8>), snow::Error> {
    let ct_static: [u8; MLKEM768_CT_LEN] = msg1[..MLKEM768_CT_LEN].try_into().unwrap();
    let ss = match secrets.mlkem {
        Some(k) => *k.decapsulate(&ct_static).as_bytes(),
        None => [0u8; 32], // the observer's best guess
    };
    let psk0 = ref_psk(b"ct-e2e/1 psk0", &ss, &ct_static, secrets.mlkem_public, channel);
    let prologue = ref_prologue(channel, &ct_static);
    let mut hs = snow::Builder::new(pattern.parse().unwrap())
        .local_private_key(secrets.noise_private)
        .prologue(&prologue)
        .psk(0, &psk0)
        .build_responder()?;
    let mut inner = vec![0u8; msg1.len()];
    let n = hs.read_message(&msg1[MLKEM768_CT_LEN..], &mut inner)?;
    inner.truncate(n);
    let ek_eph = inner[..MLKEM768_EK_LEN].to_vec();
    let payload = inner[MLKEM768_EK_LEN..].to_vec();
    Ok((hs, ek_eph, payload))
}

fn ref_responder_write2(
    mut hs: snow::HandshakeState,
    channel: &ChannelId,
    ek_eph: &[u8],
    ek_init: &MlKemPublicKey,
    payload: &[u8],
    knows: Knows,
    rng: &mut ChaCha20Rng,
) -> (Vec<u8>, snow::TransportState) {
    let ek = MlKemPublicKey::from_bytes(ek_eph).unwrap();
    let (ct_eph, ss_eph) = ek.encapsulate(rng);
    let (ct_init, ss_init) = ek_init.encapsulate(rng);
    let ss_eph = if knows.eph { *ss_eph.as_bytes() } else { [0u8; 32] };
    let ss_init = if knows.init { *ss_init.as_bytes() } else { [0u8; 32] };
    let psk2 = ref_psk2((&ss_eph, &ct_eph, ek_eph), (&ss_init, &ct_init, ek_init.as_bytes()), channel);
    hs.set_psk(2, &psk2).unwrap();
    let kem_len = 2 * MLKEM768_CT_LEN;
    let mut msg = vec![0u8; kem_len + 48 + payload.len()];
    msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_eph);
    msg[MLKEM768_CT_LEN..kem_len].copy_from_slice(&ct_init);
    let n = hs.write_message(payload, &mut msg[kem_len..]).unwrap();
    msg.truncate(kem_len + n);
    (msg, hs.into_transport_mode().unwrap())
}

struct RefInitiator {
    hs: snow::HandshakeState,
    eph: MlKemKeypair,
}

fn ref_initiator_start(
    pattern: &str,
    channel: &ChannelId,
    noise_private: &[u8; 32],
    peer_noise: &[u8; 32],
    peer_mlkem: &MlKemPublicKey,
    payload: &[u8],
    rng: &mut ChaCha20Rng,
) -> (RefInitiator, Vec<u8>) {
    let (ct_static, ss) = peer_mlkem.encapsulate(rng);
    let eph = MlKemKeypair::generate(rng);
    let psk0 = ref_psk(b"ct-e2e/1 psk0", ss.as_bytes(), &ct_static, peer_mlkem.as_bytes(), channel);
    let prologue = ref_prologue(channel, &ct_static);
    let mut hs = snow::Builder::new(pattern.parse().unwrap())
        .local_private_key(noise_private)
        .remote_public_key(peer_noise)
        .prologue(&prologue)
        .psk(0, &psk0)
        .build_initiator()
        .unwrap();
    let mut inner = eph.public().as_bytes().to_vec();
    inner.extend_from_slice(payload);
    let mut msg = vec![0u8; MLKEM768_CT_LEN + 96 + inner.len()];
    msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_static);
    let n = hs.write_message(&inner, &mut msg[MLKEM768_CT_LEN..]).unwrap();
    msg.truncate(MLKEM768_CT_LEN + n);
    (RefInitiator { hs, eph }, msg)
}

/// Finish as the documented initiator. `own_mlkem` is the static ML-KEM key the peer holds;
/// `claimed_ek` is the public key the grant names (they differ for an impersonator). Returns
/// the transport, the answer and the confirmation record.
fn ref_initiator_finish(
    mut i: RefInitiator,
    channel: &ChannelId,
    own_mlkem: &MlKemKeypair,
    claimed_ek: &MlKemPublicKey,
    msg2: &[u8],
) -> Result<(snow::TransportState, Vec<u8>, Vec<u8>), snow::Error> {
    let kem_len = 2 * MLKEM768_CT_LEN;
    let ct_eph: [u8; MLKEM768_CT_LEN] = msg2[..MLKEM768_CT_LEN].try_into().unwrap();
    let ct_init: [u8; MLKEM768_CT_LEN] = msg2[MLKEM768_CT_LEN..kem_len].try_into().unwrap();
    let ss_eph = i.eph.decapsulate(&ct_eph);
    let ss_init = own_mlkem.decapsulate(&ct_init);
    let psk2 = ref_psk2(
        (ss_eph.as_bytes(), &ct_eph, i.eph.public().as_bytes()),
        (ss_init.as_bytes(), &ct_init, claimed_ek.as_bytes()),
        channel,
    );
    i.hs.set_psk(2, &psk2)?;
    let mut payload = vec![0u8; msg2.len()];
    let n = i.hs.read_message(&msg2[kem_len..], &mut payload)?;
    payload.truncate(n);
    let mut transport = i.hs.into_transport_mode()?;
    let mut confirmation = vec![0u8; 64];
    let n = transport.write_message(b"ct-e2e/1 confirm", &mut confirmation)?;
    confirmation.truncate(n);
    Ok((transport, payload, confirmation))
}

#[test]
fn the_production_initiator_interoperates_with_the_reference_responder() {
    let kem = responder_kem();
    let (i, msg1) =
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), b"offer", &mut rng(1)).unwrap();
    let secrets = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    let (hs, ek_eph, payload) = ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &msg1).unwrap();
    assert_eq!(payload, b"offer");
    assert_eq!(hs.get_remote_static().unwrap(), &x25519_public(&I_NOISE)[..]);
    let (msg2, mut r_transport) =
        ref_responder_write2(hs, &CHANNEL, &ek_eph, initiator_kem().public(), b"answer", BOTH, &mut rng(2));
    let (mut est, confirmation) = i.finish(&msg2).unwrap();
    assert_eq!(est.payload, b"answer");
    // The confirmation is the initiator's first transport record with the documented plaintext.
    let mut plain = [0u8; 64];
    let n = r_transport.read_message(&confirmation, &mut plain).unwrap();
    assert_eq!(&plain[..n], b"ct-e2e/1 confirm");
    assert_eq!(&plain[..n], CONFIRMATION_PLAINTEXT);
    transport_round_trip(&mut est.transport, &mut r_transport);
}

#[test]
fn the_reference_initiator_interoperates_with_the_production_responder() {
    let kem = responder_kem();
    let (i, msg1) = ref_initiator_start(
        NOISE_PARAMS_E2E1,
        &CHANNEL,
        &I_NOISE,
        &x25519_public(&R_NOISE),
        kem.public(),
        b"offer",
        &mut rng(1),
    );
    let mut r_rng = rng(2);
    let (r, payload) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    assert_eq!(payload, b"offer");
    assert_eq!(r.peer_static(), &x25519_public(&I_NOISE));
    let (msg2, pending) = r.write_message2(initiator_kem().public(), b"answer", &mut r_rng).unwrap();
    let (mut i_transport, answer, confirmation) =
        ref_initiator_finish(i, &CHANNEL, initiator_kem(), initiator_kem().public(), &msg2).unwrap();
    assert_eq!(answer, b"answer");
    let mut est = pending.confirm(&confirmation).unwrap();
    transport_round_trip(&mut i_transport, &mut est.transport);
}

// ---------------------------------------------------------------------------------------
// Interoperability vectors
// ---------------------------------------------------------------------------------------

/// SHA-256 over `msg1 ‖ msg2 ‖ confirmation ‖ handshake_hash` of the first vector. Pinned here as well as in
/// the fixture, so re-blessing the fixture alone cannot change the wire unnoticed.
const VECTOR_1_TRANSCRIPT_SHA256: &str = "87c0ece66651c090991e8f758e125347a9977d501b3bb9deece4b3b49326eaab";

fn vectors() -> BTreeMap<String, String> {
    let mut v = BTreeMap::new();
    v.insert("suite".into(), hex(b"ct-e2e/1"));
    v.insert("noise".into(), hex(NOISE_PARAMS_E2E1.as_bytes()));
    v.insert("preamble".into(), hex(&PREAMBLE));
    v.insert("in.channel".into(), hex(&CHANNEL.0));
    v.insert("in.initiator_noise_private".into(), hex(&I_NOISE));
    v.insert("in.responder_noise_private".into(), hex(&R_NOISE));
    v.insert("in.responder_mlkem_seed".into(), hex(&[0x55; 64]));
    v.insert("in.initiator_mlkem_seed".into(), hex(&I_MLKEM_SEED));
    v.insert("pub.initiator_mlkem_ek_sha256".into(), hex(&Sha256::digest(initiator_kem().public().as_bytes())));
    v.insert("pub.responder_mlkem_ek_sha256".into(), hex(&Sha256::digest(responder_kem().public().as_bytes())));
    for (name, p1, p2, i_seed, r_seed) in [
        ("v1", &b""[..], &b""[..], 0xA1u8, 0xB1u8),
        ("v2", &b"CTC\x01\x00\x01"[..], &b"CTC\x01\x00\x01"[..], 0xA2, 0xB2),
        ("v3", &b"a longer message-1 payload for the third vector"[..], &b"x"[..], 0xA3, 0xB3),
    ] {
        let mut s = run(p1, p2, i_seed, r_seed);
        let mut ct = vec![0u8; 64];
        let n = s.initiator.transport.write_message(b"vector i2r", &mut ct).unwrap();
        let i2r = ct[..n].to_vec();
        let n = s.responder.transport.write_message(b"vector r2i", &mut ct).unwrap();
        let r2i = ct[..n].to_vec();
        let mut t = Sha256::new();
        t.update(&s.msg1);
        t.update(&s.msg2);
        t.update(&s.confirmation);
        t.update(s.initiator.handshake_hash);
        v.insert(format!("{name}.in.initiator_rng_chacha20_seed"), hex(&[i_seed; 32]));
        v.insert(format!("{name}.in.responder_rng_chacha20_seed"), hex(&[r_seed; 32]));
        v.insert(format!("{name}.in.payload1"), hex(p1));
        v.insert(format!("{name}.in.payload2"), hex(p2));
        v.insert(format!("{name}.out.msg1"), hex(&s.msg1));
        v.insert(format!("{name}.out.msg2"), hex(&s.msg2));
        v.insert(format!("{name}.out.confirmation"), hex(&s.confirmation));
        v.insert(format!("{name}.out.handshake_hash"), hex(&s.initiator.handshake_hash));
        v.insert(format!("{name}.out.transport_i2r"), hex(&i2r));
        v.insert(format!("{name}.out.transport_r2i"), hex(&r2i));
        v.insert(format!("{name}.out.transcript_sha256"), hex(&t.finalize()));
    }
    v
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ct_e2e1_vectors.txt")
}

#[test]
fn fixed_randomness_reproduces_the_pinned_transcripts() {
    let computed = vectors();
    if std::env::var_os("CT_VECTORS_BLESS").is_some() {
        let mut out = String::from(
            "# Interoperability vectors of suite ct-e2e/1 (key=hex). Written by\n\
             # tests/ctwrap_handshake.rs with CT_VECTORS_BLESS=1. Randomness: a ChaCha20 stream\n\
             # (rand_chacha 0.3, ChaCha20Rng::from_seed) per side, drawn in the order documented in\n\
             # ctwrap::e2e. A change of any `out.` line is a change of the wire format.\n",
        );
        for (k, val) in &computed {
            out.push_str(&format!("{k}={val}\n"));
        }
        std::fs::write(vectors_path(), out).unwrap();
        eprintln!("v1 transcript sha256: {}", computed["v1.out.transcript_sha256"]);
        return;
    }
    let text = std::fs::read_to_string(vectors_path()).expect("tests/fixtures/ct_e2e1_vectors.txt is committed");
    let fixture: BTreeMap<String, String> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).expect("key=hex"))
        .collect();
    assert_eq!(fixture.len(), computed.len());
    for (k, val) in &computed {
        assert_eq!(fixture.get(k), Some(val), "vector `{k}` differs from the fixture");
    }
    assert_eq!(computed["v1.out.transcript_sha256"], VECTOR_1_TRANSCRIPT_SHA256);
}

/// The same vector replayed through the reference responder: the pinned message 1 is read by
/// an independent implementation of the documented format.
#[test]
fn the_pinned_message_1_is_readable_by_the_reference_responder() {
    let s = run(b"", b"", 0xA1, 0xB1);
    let kem = responder_kem();
    let secrets = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    let (hs, ek_eph, payload) = ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &s.msg1).unwrap();
    assert!(payload.is_empty());
    assert_eq!(ek_eph.len(), MLKEM768_EK_LEN);
    assert_eq!(hs.get_remote_static().unwrap(), &x25519_public(&I_NOISE)[..]);
}

// ---------------------------------------------------------------------------------------
// Negative tests: no session
// ---------------------------------------------------------------------------------------

fn responder_reads(channel: &ChannelId, noise: &[u8; 32], kem: &MlKemKeypair, msg1: &[u8]) -> Result<Vec<u8>, E2eError> {
    Responder::read_message1(channel, noise, kem, msg1, &mut rng(9)).map(|(_, p)| p)
}

fn genuine_msg1() -> (Initiator<'static>, Vec<u8>) {
    Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), responder_kem().public(), b"offer", &mut rng(1))
        .unwrap()
}

#[test]
fn a_different_channel_id_in_the_prologue_yields_no_session() {
    let (_, msg1) = genuine_msg1();
    let kem = responder_kem();
    assert!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg1).is_ok(), "control: the genuine message is read");
    let mut other = CHANNEL;
    other.0[31] ^= 1;
    assert!(matches!(responder_reads(&other, &R_NOISE, &kem, &msg1), Err(E2eError::Noise(_))));

    // And the other way round: a responder on the right channel, an initiator on another.
    let (_, foreign) =
        Initiator::start(&other, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), b"", &mut rng(1)).unwrap();
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &foreign), Err(E2eError::Noise(_))));
}

/// The prologue also binds the preamble: a peer that computes with another suite byte in the
/// prologue derives other keys even if everything else matches.
#[test]
fn a_different_preamble_in_the_prologue_yields_no_session() {
    let kem = responder_kem();
    let (ct_static, ss) = kem.public().encapsulate(&mut rng(1));
    let eph = MlKemKeypair::generate(&mut rng(2));
    let psk0 = ref_psk(b"ct-e2e/1 psk0", ss.as_bytes(), &ct_static, kem.public().as_bytes(), &CHANNEL);
    for preamble in [&b"CTH\x01\x02"[..], &b"CTH\x02\x01"[..], &b"XTH\x01\x01"[..], &b""[..]] {
        let mut prologue = preamble.to_vec();
        prologue.extend_from_slice(&CHANNEL.0);
        prologue.extend_from_slice(&ct_static);
        let mut hs = snow::Builder::new(NOISE_PARAMS_E2E1.parse().unwrap())
            .local_private_key(&I_NOISE)
            .remote_public_key(&x25519_public(&R_NOISE))
            .prologue(&prologue)
            .psk(0, &psk0)
            .build_initiator()
            .unwrap();
        let mut msg = vec![0u8; 4096];
        msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_static);
        let n = hs.write_message(eph.public().as_bytes(), &mut msg[MLKEM768_CT_LEN..]).unwrap();
        msg.truncate(MLKEM768_CT_LEN + n);
        assert!(
            matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg), Err(E2eError::Noise(_))),
            "prologue preamble {preamble:?}"
        );
    }
}

#[test]
fn another_suite_yields_no_session() {
    let kem = responder_kem();
    // Same message shapes, another hash or cipher or PSK placement: the protocol name differs,
    // so the transcript differs from the first byte.
    for pattern in [
        "Noise_IKpsk0+psk2_25519_ChaChaPoly_SHA256",
        "Noise_IKpsk0+psk2_25519_AESGCM_BLAKE2s",
        "Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2b",
    ] {
        let (_, msg1) = ref_initiator_start(
            pattern,
            &CHANNEL,
            &I_NOISE,
            &x25519_public(&R_NOISE),
            kem.public(),
            b"",
            &mut rng(1),
        );
        assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg1), Err(E2eError::Noise(_))), "{pattern}");
    }

    // A hybrid responder of another suite cannot read the production message 1 either.
    let (_, msg1) = genuine_msg1();
    let secrets = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    assert!(ref_responder_read1("Noise_IKpsk0+psk2_25519_ChaChaPoly_SHA256", &CHANNEL, &secrets, &msg1).is_err());
    assert!(ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &msg1).is_ok(), "control");
}

#[test]
fn the_classical_suite_and_the_hybrid_suite_never_meet() {
    let kem = responder_kem();
    // A classical message 1 (Noise_IK, as every existing channel sends it) at the hybrid
    // responder: far too short, refused before any KEM operation.
    let mut classic = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&I_NOISE)
        .remote_public_key(&x25519_public(&R_NOISE))
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = classic.write_message(b"", &mut buf).unwrap();
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &buf[..n]), Err(E2eError::Format(_))));
    // Padded to the hybrid length it fails in the handshake.
    let mut padded = vec![0u8; MESSAGE1_MIN_LEN];
    padded[..n].copy_from_slice(&buf[..n]);
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &padded), Err(E2eError::Noise(_))));

    // A hybrid message 1 at the classical responder: with and without the KEM prefix.
    let (_, msg1) = genuine_msg1();
    let mut scratch = vec![0u8; 65535];
    assert!(origin_handshake(&R_NOISE).unwrap().read_message(&msg1, &mut scratch).is_err());
    assert!(origin_handshake(&R_NOISE).unwrap().read_message(&msg1[MLKEM768_CT_LEN..], &mut scratch).is_err());
}

#[test]
fn a_wrong_kem_key_or_ciphertext_yields_no_session() {
    let kem = responder_kem();
    let (i, msg1) = genuine_msg1();

    // The responder holds another static ML-KEM key.
    let other = MlKemKeypair::from_seed(&[0x56; 64]);
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &other, &msg1), Err(E2eError::Noise(_))));

    // The initiator encapsulated against another key than the responder's.
    let (_, wrong) =
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), other.public(), b"", &mut rng(1)).unwrap();
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &wrong), Err(E2eError::Noise(_))));

    // A modified static ciphertext, at several positions.
    for pos in [0, 1, 500, MLKEM768_CT_LEN - 1] {
        let mut t = msg1.clone();
        t[pos] ^= 0x01;
        assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &t), Err(E2eError::Noise(_))), "ct_static[{pos}]");
    }

    // A modified ephemeral ciphertext in message 2.
    let mut r_rng = rng(2);
    let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    let (msg2, _) = r.write_message2(initiator_kem().public(), b"", &mut r_rng).unwrap();
    // Both ciphertexts of message 2: the ephemeral one and the one against the static key.
    for pos in [0, 700, MLKEM768_CT_LEN - 1, MLKEM768_CT_LEN, MLKEM768_CT_LEN + 700, 2 * MLKEM768_CT_LEN - 1] {
        let (i, _) = genuine_msg1();
        let mut t = msg2.clone();
        t[pos] ^= 0x80;
        assert!(matches!(i.finish(&t), Err(E2eError::Noise(_))), "message 2 KEM byte {pos}");
    }
    // Control: unmodified, the same message 2 completes.
    assert!(i.finish(&msg2).is_ok());
}

#[test]
fn a_responder_that_does_not_know_the_ephemeral_kem_secret_cannot_complete() {
    let kem = responder_kem();
    let (i, msg1) = genuine_msg1();
    let secrets = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    let (hs, ek_eph, _) = ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &msg1).unwrap();
    // It encapsulates, sends the real ciphertexts, but derives psk2 from a wrong secret.
    let lacks_eph = Knows { eph: false, init: true };
    let (msg2, _) = ref_responder_write2(hs, &CHANNEL, &ek_eph, initiator_kem().public(), b"", lacks_eph, &mut rng(2));
    assert!(matches!(i.finish(&msg2), Err(E2eError::Noise(_))));
    // The same for the secret encapsulated against the initiator's static key.
    let (i, msg1) = genuine_msg1();
    let (hs, ek_eph, _) = ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &msg1).unwrap();
    let lacks_init = Knows { eph: true, init: false };
    let (msg2, _) = ref_responder_write2(hs, &CHANNEL, &ek_eph, initiator_kem().public(), b"", lacks_init, &mut rng(2));
    assert!(matches!(i.finish(&msg2), Err(E2eError::Noise(_))));
}

#[test]
fn a_wrong_static_key_on_either_side_yields_no_session() {
    let kem = responder_kem();
    // The initiator pins another responder key.
    let (_, msg1) =
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&[0x23; 32]), kem.public(), b"", &mut rng(1)).unwrap();
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg1), Err(E2eError::Noise(_))));
    // The responder runs with another private key than the one the initiator pinned.
    let (_, msg1) = genuine_msg1();
    assert!(matches!(responder_reads(&CHANNEL, &[0x23; 32], &kem, &msg1), Err(E2eError::Noise(_))));
}

/// Every single-bit change of message 1 or message 2 is fatal. Sampled over the whole length
/// (every 13th byte, plus the boundaries of each field).
#[test]
fn any_flipped_bit_in_either_message_yields_no_session() {
    let kem = responder_kem();
    let s = run(b"offer", b"answer", 1, 2);
    let mut positions: Vec<usize> = (0..s.msg1.len()).step_by(13).collect();
    positions.extend([MLKEM768_CT_LEN - 1, MLKEM768_CT_LEN, MLKEM768_CT_LEN + 31, MLKEM768_CT_LEN + 32, s.msg1.len() - 1]);
    for pos in positions {
        let mut t = s.msg1.clone();
        t[pos] ^= 0x04;
        assert!(responder_reads(&CHANNEL, &R_NOISE, &kem, &t).is_err(), "message 1 byte {pos}");
    }
    let mut positions: Vec<usize> = (0..s.msg2.len()).step_by(13).collect();
    positions.extend([MLKEM768_CT_LEN, 2 * MLKEM768_CT_LEN, 2 * MLKEM768_CT_LEN + 31, 2 * MLKEM768_CT_LEN + 32, s.msg2.len() - 1]);
    for pos in positions {
        let (i, _) = Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), b"offer", &mut rng(1))
            .unwrap();
        let mut t = s.msg2.clone();
        t[pos] ^= 0x04;
        assert!(i.finish(&t).is_err(), "message 2 byte {pos}");
    }
    // And of the confirmation record: every byte.
    for pos in 0..s.confirmation.len() {
        let mut r_rng = rng(2);
        let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &s.msg1, &mut r_rng).unwrap();
        let (_, pending) = r.write_message2(initiator_kem().public(), b"answer", &mut r_rng).unwrap();
        let mut t = s.confirmation.clone();
        t[pos] ^= 0x04;
        assert!(matches!(pending.confirm(&t), Err(E2eError::NotConfirmed)), "confirmation byte {pos}");
    }
}

#[test]
fn truncated_and_oversized_messages_are_format_errors() {
    let kem = responder_kem();
    let (i, msg1) = genuine_msg1();
    for len in [0, 1, MLKEM768_CT_LEN, MESSAGE1_MIN_LEN - 1] {
        assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg1[..len]), Err(E2eError::Format(_))), "{len}");
    }
    assert!(matches!(i.finish(&[0u8; MESSAGE2_MIN_LEN - 1]), Err(E2eError::Format(_))));
    let too_big = vec![0u8; MESSAGE1_MAX_PAYLOAD + 1];
    assert!(matches!(
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), &too_big, &mut rng(1)),
        Err(E2eError::Format(_))
    ));
    // The largest payload still fits into one frame.
    let max = vec![0x5a; MESSAGE1_MAX_PAYLOAD];
    let (_, big) =
        Initiator::start(&CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), kem.public(), &max, &mut rng(1)).unwrap();
    assert_eq!(big.len(), u16::MAX as usize);
    assert_eq!(responder_reads(&CHANNEL, &R_NOISE, &kem, &big).unwrap(), max);
}

/// An initiator that sends an ephemeral ML-KEM key failing the FIPS 203 check is refused
/// before the responder encapsulates against it.
#[test]
fn an_invalid_ephemeral_kem_key_is_refused() {
    let kem = responder_kem();
    let (ct_static, ss) = kem.public().encapsulate(&mut rng(1));
    let psk0 = ref_psk(b"ct-e2e/1 psk0", ss.as_bytes(), &ct_static, kem.public().as_bytes(), &CHANNEL);
    let mut hs = snow::Builder::new(NOISE_PARAMS_E2E1.parse().unwrap())
        .local_private_key(&I_NOISE)
        .remote_public_key(&x25519_public(&R_NOISE))
        .prologue(&ref_prologue(&CHANNEL, &ct_static))
        .psk(0, &psk0)
        .build_initiator()
        .unwrap();
    let bad_ek = [0xffu8; MLKEM768_EK_LEN];
    let mut msg = vec![0u8; 4096];
    msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_static);
    let n = hs.write_message(&bad_ek, &mut msg[MLKEM768_CT_LEN..]).unwrap();
    msg.truncate(MLKEM768_CT_LEN + n);
    assert!(matches!(responder_reads(&CHANNEL, &R_NOISE, &kem, &msg), Err(E2eError::Kem)));
}

// ---------------------------------------------------------------------------------------
// Dependency probes for the hybrid property
// ---------------------------------------------------------------------------------------

/// An observer holding the responder's X25519 static key (so it can compute `es` and `ss`)
/// but not its ML-KEM key cannot open message 1: not the initiator's identity, not the
/// payload.
#[test]
fn message_1_stays_closed_without_the_static_kem_secret_even_with_the_x25519_key() {
    let kem = responder_kem();
    let (_, msg1) = genuine_msg1();
    let observer = RefSecrets { noise_private: &R_NOISE, mlkem: None, mlkem_public: kem.public().as_bytes() };
    assert!(ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &observer, &msg1).is_err());
    let owner = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    assert!(ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &owner, &msg1).is_ok(), "control");
}

/// And the mirror image: the ML-KEM secret alone, without the X25519 key, is not enough
/// either. Both are needed, which is what hybrid means here.
#[test]
fn message_1_stays_closed_without_the_x25519_key_even_with_the_kem_secret() {
    let kem = responder_kem();
    let (_, msg1) = genuine_msg1();
    let observer = RefSecrets { noise_private: &[0x99; 32], mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    assert!(ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &observer, &msg1).is_err());
}

/// Forward secrecy against the post-quantum part: an observer who later obtains BOTH static
/// secrets of the responder (X25519 and ML-KEM) and who can compute every X25519 value of the
/// session, but does not know the ephemeral ML-KEM secret, does not arrive at the transport
/// keys. Modelled by a responder that follows the protocol with all static secrets and a
/// wrong psk2: the genuine initiator's transport records do not open under its keys.
#[test]
fn transport_keys_depend_on_the_ephemeral_kem_secret() {
    let kem = responder_kem();
    let mut r_rng = rng(2);
    let (i, msg1) = genuine_msg1();
    let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    let (msg2, genuine) = r.write_message2(initiator_kem().public(), b"", &mut r_rng).unwrap();
    let (_est, confirmation) = i.finish(&msg2).unwrap();

    // The observer replays message 1 with full knowledge of the static secrets. It gets as far
    // as the genuine responder did, then lacks ss_eph.
    let secrets = RefSecrets { noise_private: &R_NOISE, mlkem: Some(&kem), mlkem_public: kem.public().as_bytes() };
    let (hs, ek_eph, _) = ref_responder_read1(NOISE_PARAMS_E2E1, &CHANNEL, &secrets, &msg1).unwrap();
    let lacks_eph = Knows { eph: false, init: true };
    let (_, mut observer_transport) =
        ref_responder_write2(hs, &CHANNEL, &ek_eph, initiator_kem().public(), b"", lacks_eph, &mut rng(3));
    // The initiator's first record (same nonce for both readers) does not open under its keys.
    let mut pt = vec![0u8; 128];
    assert!(observer_transport.read_message(&confirmation, &mut pt).is_err());
    // Control: under the genuine responder's keys it does.
    assert!(genuine.confirm(&confirmation).is_ok());
}

// ---------------------------------------------------------------------------------------
// The stream drivers
// ---------------------------------------------------------------------------------------

/// Counts the bytes a responder pulls off the stream.
struct Counting<R> {
    inner: R,
    read: Arc<AtomicUsize>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Counting<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        self.read.fetch_add(buf.filled().len() - before, Ordering::SeqCst);
        r
    }
}

type Outcome = (Result<Established, E2eError>, Result<Established, E2eError>, usize);

/// Run both drivers against each other. Returns (initiator result, responder result, bytes
/// the responder read).
async fn drive(
    i_channel: ChannelId,
    r_channel: ChannelId,
    gate_admits: bool,
    authorized: Option<[u8; 32]>,
) -> Outcome {
    let kem = responder_kem();
    let (a, b) = tokio::io::duplex(1 << 17);
    let (i_recv, mut i_send) = tokio::io::split(a);
    let (r_recv, mut r_send) = tokio::io::split(b);
    let read = Arc::new(AtomicUsize::new(0));
    let mut r_recv = Counting { inner: r_recv, read: read.clone() };
    let mut i_recv = i_recv;
    let ek = kem.public().clone();

    let initiator = async {
        let mut g = rng(1);
        let offer = SessionCaps::DELIVERY_ACK.to_payload();
        let r = e2e_initiate(&mut i_send, &mut i_recv, &i_channel, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), &ek, &offer, &mut g)
            .await;
        if r.is_err() {
            let _ = i_send.shutdown().await;
        }
        r
    };
    let responder = async {
        let mut g = rng(2);
        let gate = move |_: &GateKey| gate_admits;
        let r = e2e_respond(
            &mut r_send,
            &mut r_recv,
            &r_channel,
            &R_NOISE,
            &kem,
            Admission::new(&gate, source()),
            |peer, offer| match authorized {
                Some(expected) if &expected != peer => None,
                _ => Some(admit(offer)),
            },
            &mut g,
        )
        .await;
        if r.is_err() {
            // What a real caller does on failure: drop the stream.
            let _ = r_send.shutdown().await;
        }
        r
    };
    let (i, r) = tokio::join!(initiator, responder);
    (i, r, read.load(Ordering::SeqCst))
}

#[tokio::test]
async fn the_drivers_establish_a_session_that_the_a2a_transport_functions_carry() {
    let (i, r, read) = drive(CHANNEL, CHANNEL, true, Some(x25519_public(&I_NOISE))).await;
    let (mut i, mut r) = (i.unwrap(), r.unwrap());
    assert_eq!(read, 2 + 5 + 2 + MESSAGE1_MIN_LEN + 6 + 2 + CONFIRMATION_LEN);
    assert_eq!(i.handshake_hash, r.handshake_hash);
    assert_eq!(r.payload, SessionCaps::DELIVERY_ACK.to_payload(), "the responder sees the offer");
    assert_eq!(i.payload, SessionCaps::DELIVERY_ACK.to_payload(), "the initiator sees the answer");
    assert_eq!(r.peer_static, x25519_public(&I_NOISE));

    // The result is a plain snow::TransportState: the existing a2a framing carries it.
    let (mut a, mut b) = tokio::io::duplex(1 << 16);
    a2a_send(&mut a, &mut i.transport, b"over the hybrid session").await.unwrap();
    assert_eq!(a2a_recv(&mut b, &mut r.transport).await.unwrap(), b"over the hybrid session");
    a2a_send(&mut b, &mut r.transport, b"and back").await.unwrap();
    assert_eq!(a2a_recv(&mut a, &mut i.transport).await.unwrap(), b"and back");
}

/// The gate is asked once message 1 is there in full, and its refusal comes before the KEM:
/// a message 1 that would fail in the decapsulation/Noise step is answered with `busy`, not
/// with a Noise error, when the gate refuses.
#[tokio::test]
async fn the_kem_gate_refuses_after_message_1_is_read_and_before_any_kem_operation() {
    let (i, r, read) = drive(CHANNEL, CHANNEL, false, None).await;
    assert!(matches!(r, Err(E2eError::PqRefused(PqRefusal::Busy))));
    assert!(matches!(i, Err(E2eError::RefusedByPeer(Some(PqRefusal::Busy)))));
    assert_eq!(read, 2 + 5 + 2 + MESSAGE1_MIN_LEN + 6, "preamble and message 1 were read");

    let mut garbage = frame(&PREAMBLE);
    garbage.extend_from_slice(&frame(&[0x5a; MESSAGE1_MIN_LEN]));
    let refusing = |_: &GateKey| false;
    let (r, answer, _) = respond_on_raw_bytes(&garbage, &refusing, source()).await;
    assert!(matches!(r, Err(E2eError::PqRefused(PqRefusal::Busy))), "{r:?}");
    assert_eq!(answer, frame(&[b'C', b'T', b'N', 1, PqRefusal::Busy as u8]));
    // Control: with an admitting gate the same bytes reach the KEM and fail there.
    let (r, answer, _) = respond_on_raw_bytes(&garbage, &UnlimitedKemGate, source()).await;
    assert!(matches!(r, Err(E2eError::Noise(_))), "{r:?}");
    assert!(answer.is_empty());
}

#[tokio::test]
async fn an_unauthorized_static_key_gets_no_message_2() {
    let (i, r, _) = drive(CHANNEL, CHANNEL, true, Some([0xEE; 32])).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)));
    assert!(matches!(i, Err(E2eError::PeerClosed)), "{i:?}");
}

#[tokio::test]
async fn the_drivers_fail_on_both_sides_when_the_channel_ids_differ() {
    let mut other = CHANNEL;
    other.0[0] ^= 0xff;
    let (i, r, _) = drive(other, CHANNEL, true, None).await;
    assert!(matches!(r, Err(E2eError::Noise(_))));
    assert!(matches!(i, Err(E2eError::PeerClosed)));
}

/// A classical initiator (every agent before ct-wrap) at a hybrid responder: refused with
/// `pq_refused`, two bytes read, no session on either side.
#[tokio::test]
async fn a_classical_initiator_is_refused_by_the_hybrid_responder() {
    let kem = responder_kem();
    let (a, b) = tokio::io::duplex(1 << 16);
    let (mut i_recv, mut i_send) = tokio::io::split(a);
    let (r_recv, mut r_send) = tokio::io::split(b);
    let read = Arc::new(AtomicUsize::new(0));
    let mut r_recv = Counting { inner: r_recv, read: read.clone() };
    let peer = x25519_public(&R_NOISE);
    let classical = a2a_initiate(&mut i_send, &mut i_recv, &I_NOISE, &peer);
    let hybrid = async {
        let mut g = rng(2);
        let admission = Admission::new(&UnlimitedKemGate, source());
        let r = e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g)
            .await;
        let _ = r_send.shutdown().await;
        r
    };
    let (i, r) = tokio::join!(classical, hybrid);
    let err = r.unwrap_err();
    assert!(matches!(err, E2eError::PqRefused(PqRefusal::NoPreamble)), "{err:?}");
    assert_eq!(err.event_name(), Some("pq_refused"));
    assert!(i.is_err(), "the classical initiator gets no session");
    assert_eq!(read.load(Ordering::SeqCst), 2, "only the length prefix was read");
}

/// A hybrid initiator at a classical responder (an agent before ct-wrap): the old responder
/// fails on the preamble and closes; the initiator reports that the peer does not speak the
/// suite. No session on either side.
#[tokio::test]
async fn a_hybrid_initiator_gets_no_session_from_a_classical_responder() {
    let kem = responder_kem();
    let (a, b) = tokio::io::duplex(1 << 17);
    let (mut i_recv, mut i_send) = tokio::io::split(a);
    let (mut r_recv, mut r_send) = tokio::io::split(b);
    let ek = kem.public().clone();
    let hybrid = async {
        let mut g = rng(1);
        e2e_initiate(&mut i_send, &mut i_recv, &CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), &ek, b"", &mut g).await
    };
    let classical = async {
        let r = a2a_respond_with_peer_key(&mut r_send, &mut r_recv, &R_NOISE).await;
        let _ = r_send.shutdown().await;
        r
    };
    let (i, r) = tokio::join!(hybrid, classical);
    assert!(r.is_err(), "the classical responder gets no session");
    let err = i.unwrap_err();
    assert!(matches!(err, E2eError::PeerClosed), "{err:?}");
    assert_eq!(err.event_name(), Some("pq_refused_by_peer"));
}

async fn responder_on_raw_bytes(bytes: &[u8]) -> (Result<Established, E2eError>, Vec<u8>, usize) {
    respond_on_raw_bytes(bytes, &UnlimitedKemGate, source()).await
}

/// One responder on `bytes`, after which the peer closes its sending side (what a client that
/// gives up does). Returns the result, what the responder answered, and how much it read.
async fn respond_on_raw_bytes<K: KemGate + ?Sized>(
    bytes: &[u8],
    gate: &K,
    from: GateKey,
) -> (Result<Established, E2eError>, Vec<u8>, usize) {
    let kem = responder_kem();
    let (peer, side) = tokio::io::duplex(1 << 17);
    let (mut peer, mut peer_send) = tokio::io::split(peer);
    let (r_recv, mut r_send) = tokio::io::split(side);
    let read = Arc::new(AtomicUsize::new(0));
    let mut r_recv = Counting { inner: r_recv, read: read.clone() };
    peer_send.write_all(bytes).await.unwrap();
    peer_send.shutdown().await.unwrap();
    let mut g = rng(2);
    let admission = Admission::new(gate, from);
    let r = e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g)
        .await;
    drop(r_send);
    drop(r_recv);
    let mut answer = Vec::new();
    peer.read_to_end(&mut answer).await.unwrap();
    (r, answer, read.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_wrong_preamble_is_refused_with_its_reason_and_a_refusal_frame() {
    let (_, msg1) = genuine_msg1();
    for (preamble, reason) in [
        (&b"CTH\x02\x01"[..], PqRefusal::UnsupportedVersion),
        (&b"CTH\x01\x02"[..], PqRefusal::UnsupportedSuite),
        (&b"CTH\x01\x00"[..], PqRefusal::UnsupportedSuite),
        (&b"CTX\x01\x01"[..], PqRefusal::NoPreamble),
    ] {
        let mut bytes = frame(preamble);
        bytes.extend_from_slice(&frame(&msg1));
        let (r, answer, read) = responder_on_raw_bytes(&bytes).await;
        match r {
            Err(E2eError::PqRefused(got)) => assert_eq!(got, reason),
            other => panic!("{preamble:?}: expected a refusal, got {other:?}"),
        }
        assert_eq!(answer, frame(&[b'C', b'T', b'N', 1, reason as u8]));
        assert_eq!(read, 7, "{preamble:?}: message 1 was not read");
    }
    // Control: the right preamble and the same message 1 are answered with message 2. (Not
    // with a session: these bytes carry no confirmation, see the replay tests.)
    let mut bytes = frame(&PREAMBLE);
    bytes.extend_from_slice(&frame(&msg1));
    let (r, answer, _) = responder_on_raw_bytes(&bytes).await;
    assert!(matches!(r, Err(E2eError::NotConfirmed)), "{r:?}");
    assert_eq!(answer.len(), 2 + MESSAGE2_MIN_LEN + 5);
}

#[tokio::test]
async fn a_short_message_1_is_refused_before_it_is_read_into_the_kem() {
    let mut bytes = frame(&PREAMBLE);
    bytes.extend_from_slice(&frame(&[0u8; 96]));
    let (r, answer, read) = responder_on_raw_bytes(&bytes).await;
    assert!(matches!(r, Err(E2eError::Format(_))));
    assert!(answer.is_empty());
    assert_eq!(read, 2 + 5 + 2);
}

// ---------------------------------------------------------------------------------------
// Admission: read deadline, keyed gate, gate after message 1 (review findings, round 1).
// ---------------------------------------------------------------------------------------

/// A genuine handshake against one responder that uses `gate` for `from`.
async fn genuine_handshake<K: KemGate + ?Sized>(
    gate: &K,
    from: GateKey,
) -> (Result<Established, E2eError>, Result<Established, E2eError>) {
    let kem = responder_kem();
    let ek = kem.public().clone();
    let (a, b) = tokio::io::duplex(1 << 17);
    let (mut i_recv, mut i_send) = tokio::io::split(a);
    let (mut r_recv, mut r_send) = tokio::io::split(b);
    let initiator = async {
        let mut g = rng(1);
        let r =
            e2e_initiate(&mut i_send, &mut i_recv, &CHANNEL, &I_NOISE, initiator_kem(), &x25519_public(&R_NOISE), &ek, b"", &mut g).await;
        if r.is_err() {
            let _ = i_send.shutdown().await;
        }
        r
    };
    let responder = async {
        let mut g = rng(2);
        let admission = Admission::new(gate, from);
        let r = e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g)
            .await;
        if r.is_err() {
            let _ = r_send.shutdown().await;
        }
        r
    };
    tokio::join!(initiator, responder)
}

/// The attack that found it (review break test b3): streams that send only the 7-byte
/// preamble frame and close. Before the fix each of them used up one unit of a listener-wide
/// quota, so after `quota` such streams a legitimate member was answered with `busy`.
#[tokio::test]
async fn preamble_only_streams_do_not_use_up_the_kem_gate() {
    let asked = AtomicUsize::new(0);
    let window = WindowKemGate::new(2, 2, || 1u64);
    let gate = |k: &GateKey| {
        asked.fetch_add(1, Ordering::SeqCst);
        window.admit(k)
    };
    let attacker = GateKey::source(b"198.51.100.66");
    for _ in 0..50 {
        let (r, answer, read) = respond_on_raw_bytes(&frame(&PREAMBLE), &gate, attacker).await;
        assert!(matches!(r, Err(E2eError::Io(_))), "{r:?}");
        assert!(answer.is_empty());
        assert_eq!(read, 7);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a bare preamble never reaches the gate");

    // Even from the attacker's own source the quota is untouched; a member is served.
    let (i, r) = genuine_handshake(&gate, attacker).await;
    assert!(i.is_ok(), "legitimate initiator: {:?}", i.err());
    assert!(r.is_ok(), "responder: {:?}", r.err());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A stream that dies in the middle of message 1 does not reach the gate either.
#[tokio::test]
async fn a_truncated_message_1_does_not_reach_the_kem_gate() {
    let asked = AtomicUsize::new(0);
    let gate = |_: &GateKey| {
        asked.fetch_add(1, Ordering::SeqCst);
        true
    };
    let (_, msg1) = genuine_msg1();
    let mut bytes = frame(&PREAMBLE);
    bytes.extend_from_slice(&frame(&msg1));
    bytes.truncate(bytes.len() - 1);
    let (r, _, _) = respond_on_raw_bytes(&bytes, &gate, source()).await;
    assert!(matches!(r, Err(E2eError::Io(_))), "{r:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// One source that sends complete (and worthless) message-1 frames gets its own budget of
/// decapsulations and is then refused; every other source is still served.
#[tokio::test]
async fn a_flooding_source_does_not_lock_out_other_sources() {
    let gate = WindowKemGate::new(2, 16, || 1u64);
    let attacker = GateKey::source(b"198.51.100.66");
    let mut flood = frame(&PREAMBLE);
    flood.extend_from_slice(&frame(&[0x5a; MESSAGE1_MIN_LEN]));
    let mut reached_kem = 0;
    let mut refused = 0;
    for _ in 0..20 {
        match respond_on_raw_bytes(&flood, &gate, attacker).await.0 {
            Err(E2eError::Noise(_)) => reached_kem += 1,
            Err(E2eError::PqRefused(PqRefusal::Busy)) => refused += 1,
            other => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!((reached_kem, refused), (2, 18), "the attacker costs two decapsulations per window");

    for member in 1..=5u8 {
        let (i, r) = genuine_handshake(&gate, GateKey::holder(&[member; 32])).await;
        assert!(i.is_ok() && r.is_ok(), "member {member}: {:?} / {:?}", i.err(), r.err());
    }
}

/// One responder that is handed `sent` and then nothing, with the stream held open.
async fn respond_to_a_stalled_peer<K: KemGate + ?Sized>(
    sent: &[u8],
    admission: Admission<'_, K>,
) -> (Result<Established, E2eError>, std::time::Duration) {
    let kem = responder_kem();
    let (mut peer, side) = tokio::io::duplex(1 << 17);
    let (mut r_recv, mut r_send) = tokio::io::split(side);
    peer.write_all(sent).await.unwrap();
    let started = tokio::time::Instant::now();
    let mut g = rng(2);
    let respond = e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g);
    // The outer bound only keeps a regression from hanging the test run: a responder without
    // a deadline of its own fails here instead of waiting for ever.
    let r = tokio::time::timeout(std::time::Duration::from_secs(24 * 3600), respond)
        .await
        .expect("the responder has no read deadline: still waiting after a day");
    let elapsed = started.elapsed();
    drop(peer); // held open until here
    (r, elapsed)
}

/// The attack that found it: a preamble and then silence, with the stream held open. Before
/// the fix `e2e_respond` waited for message 1 without any bound.
#[tokio::test(start_paused = true)]
async fn a_peer_that_goes_silent_is_dropped_at_the_read_deadline() {
    let asked = AtomicUsize::new(0);
    let gate = |_: &GateKey| {
        asked.fetch_add(1, Ordering::SeqCst);
        true
    };
    let half_message_1 = [frame(&PREAMBLE), vec![0x09, 0x40], vec![0u8; 100]].concat();
    for sent in [&b""[..], &frame(&PREAMBLE)[..], &half_message_1[..]] {
        let (r, elapsed) = respond_to_a_stalled_peer(sent, Admission::new(&gate, source())).await;
        assert!(matches!(r, Err(E2eError::HandshakeTimeout)), "{} bytes sent: {r:?}", sent.len());
        assert_eq!(elapsed, DEFAULT_HANDSHAKE_READ_TIMEOUT, "{} bytes sent", sent.len());
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a handshake that timed out never reached the gate");
}

/// The deadline is one bound for preamble and message 1 together, not one per read: a peer
/// that drips a byte every few seconds is dropped at the same instant.
#[tokio::test(start_paused = true)]
async fn a_slow_drip_does_not_extend_the_read_deadline() {
    let kem = responder_kem();
    let (_, msg1) = genuine_msg1();
    let mut bytes = frame(&PREAMBLE);
    bytes.extend_from_slice(&frame(&msg1));
    let (mut peer, side) = tokio::io::duplex(1 << 17);
    let (mut r_recv, mut r_send) = tokio::io::split(side);
    let drip = async {
        for b in bytes {
            if peer.write_all(&[b]).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    };
    let started = tokio::time::Instant::now();
    let respond = async {
        let mut g = rng(2);
        let admission = Admission::new(&UnlimitedKemGate, source());
        e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g).await
    };
    tokio::pin!(drip);
    let r = tokio::select! {
        r = respond => r,
        _ = &mut drip => panic!("the drip finished before the deadline"),
    };
    assert!(matches!(r, Err(E2eError::HandshakeTimeout)), "{r:?}");
    assert_eq!(started.elapsed(), DEFAULT_HANDSHAKE_READ_TIMEOUT);
}

/// A caller cannot switch the deadline off: whatever it passes is capped.
#[tokio::test(start_paused = true)]
async fn the_read_deadline_is_capped_and_configurable_below_the_cap() {
    for (asked_for, applied) in [
        (std::time::Duration::MAX, MAX_HANDSHAKE_READ_TIMEOUT),
        (std::time::Duration::from_secs(3600), MAX_HANDSHAKE_READ_TIMEOUT),
        (std::time::Duration::from_secs(2), std::time::Duration::from_secs(2)),
    ] {
        let admission = Admission::new(&UnlimitedKemGate, source()).with_read_timeout(asked_for);
        let (r, elapsed) = respond_to_a_stalled_peer(&frame(&PREAMBLE), admission).await;
        assert!(matches!(r, Err(E2eError::HandshakeTimeout)), "{r:?}");
        assert_eq!(elapsed, applied);
    }
}

/// The deadline does not get in the way of a handshake that is merely not instantaneous.
#[tokio::test(start_paused = true)]
async fn a_handshake_that_arrives_before_the_deadline_is_served() {
    let kem = responder_kem();
    let (i, msg1) = genuine_msg1();
    let (mut peer, side) = tokio::io::duplex(1 << 17);
    let (mut r_recv, mut r_send) = tokio::io::split(side);
    let just_in_time = DEFAULT_HANDSHAKE_READ_TIMEOUT - std::time::Duration::from_millis(1);
    let late = async {
        peer.write_all(&frame(&PREAMBLE)).await.unwrap();
        tokio::time::sleep(just_in_time).await;
        peer.write_all(&frame(&msg1)).await.unwrap();
        let mut msg2 = vec![0u8; 2 + MESSAGE2_MIN_LEN + 5];
        peer.read_exact(&mut msg2).await.unwrap();
        let (_, confirmation) = i.finish(&msg2[2..]).unwrap();
        // The confirmation has a deadline of its own, counted from message 2.
        tokio::time::sleep(just_in_time).await;
        peer.write_all(&frame(&confirmation)).await.unwrap();
    };
    let respond = async {
        let mut g = rng(2);
        let admission = Admission::new(&UnlimitedKemGate, source());
        e2e_respond(&mut r_send, &mut r_recv, &CHANNEL, &R_NOISE, &kem, admission, |_, o| Some(admit(o)), &mut g).await
    };
    let (_, r) = tokio::join!(late, respond);
    assert!(r.is_ok(), "{:?}", r.err());
}

// ---------------------------------------------------------------------------------------
// Grant binding: the handshake key is authorized by the hybrid-signed grant (round 1).
// ---------------------------------------------------------------------------------------

/// Run the handshake with `initiator_noise` presenting `grant` in message 1 against an
/// `expose` side that authorizes with [`authorize_handshake_peer`].
async fn handshake_presenting_grant(
    descriptor: &WrapChannelDescriptor,
    kem: &MlKemKeypair,
    initiator_noise: &[u8; 32],
    initiator_mlkem: &MlKemKeypair,
    grant: &[u8],
    now: u64,
) -> (Result<Established, E2eError>, Result<Established, E2eError>) {
    let channel = descriptor.channel_id();
    let (a, b) = tokio::io::duplex(1 << 17);
    let (mut i_recv, mut i_send) = tokio::io::split(a);
    let (mut r_recv, mut r_send) = tokio::io::split(b);
    let initiator = async {
        let mut g = rng(1);
        let r = e2e_initiate(
            &mut i_send,
            &mut i_recv,
            &channel,
            initiator_noise,
            initiator_mlkem,
            &descriptor.noise,
            &descriptor.mlkem,
            grant,
            &mut g,
        )
        .await;
        if r.is_err() {
            let _ = i_send.shutdown().await;
        }
        r
    };
    let responder = async {
        let mut g = rng(2);
        let authorize = |peer: &[u8; 32], offer: &[u8]| {
            // What expose does: the grant that authorizes the Noise key also names the ML-KEM
            // key message 2 is encapsulated against.
            authorize_handshake_peer(descriptor, offer, peer, now).ok().map(|grant| Authorized {
                peer_mlkem: grant.grant.holder_mlkem.clone(),
                answer: grant.grant.base.holder.to_vec(),
            })
        };
        let admission = Admission::new(&UnlimitedKemGate, source());
        let r = e2e_respond(&mut r_send, &mut r_recv, &channel, &R_NOISE, kem, admission, authorize, &mut g).await;
        if r.is_err() {
            let _ = r_send.shutdown().await;
        }
        r
    };
    tokio::join!(initiator, responder)
}

/// Review finding (Kern, round 1): the formal model has the operator's hybrid signature
/// cover the member's Noise key; the code's grant v2 did not name it. The whole chain, with
/// the attack: a grant issued for Noise key A, presented in a handshake made with key B.
#[tokio::test]
async fn a_redeemed_grant_authorizes_exactly_its_noise_key_in_the_handshake() {
    let operator = HybridSigningKey::from_secret_bytes(&[0x51; 64]);
    let kem = responder_kem();
    let descriptor = WrapChannelDescriptor {
        operator: operator.public().clone(),
        suite: SUITE_ID_E2E1,
        policy: PolicyFlags::legacy_forward(false),
        holder: ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]).verifying_key().to_bytes(),
        noise: x25519_public(&R_NOISE),
        mlkem: kem.public().clone(),
        edge_ca_hash: edge_ca_list_hash(&[b"test edge ca".to_vec()]),
        salt: [0x24; 32],
    };
    let now = 100;

    // expose invites, wrap redeems with its holder key and Noise key A, expose issues.
    let invitation = create_invitation(
        &operator,
        &descriptor,
        Direction::Initiate,
        Rights::ReadWrite,
        1_000,
        5_000,
        "https://cp.example.test",
        &mut rng(3),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    journal.record_issued(&invitation.code.seed_commit(), &invitation.redeem_key).unwrap();
    let holder = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
    let holder_pk = holder.verifying_key().to_bytes();
    let key_a = I_NOISE;
    let kem_a = initiator_kem();
    let request = RedeemRequest::build(
        &invitation.code,
        &invitation.signed,
        &descriptor,
        &holder,
        &x25519_public(&key_a),
        kem_a.public(),
        now,
    )
    .unwrap();
    let issued = issue_grant(&operator, &descriptor, &request, &mut journal, now, &mut rng(4)).unwrap();
    let grant = issued.grant.encode();
    assert_eq!(issued.grant.grant.noise_pubkey, x25519_public(&key_a));
    assert_eq!(issued.grant.grant.holder_mlkem.as_bytes(), kem_a.public().as_bytes());
    verify_grant_for_wrap_channel(&descriptor, &grant, &holder_pk, &x25519_public(&key_a), kem_a.public(), now).unwrap();

    // The member, with the keys the grant names: a session, and expose learns who it is.
    let (i, r) = handshake_presenting_grant(&descriptor, &kem, &key_a, kem_a, &grant, now).await;
    let (i, r) = (i.expect("member"), r.expect("expose"));
    assert_eq!(i.handshake_hash, r.handshake_hash);
    assert_eq!(r.peer_static, x25519_public(&key_a));
    assert_eq!(i.payload, holder_pk, "expose answered with the holder it authorized");

    // Somebody else who got hold of the grant bytes (they pass through the control plane),
    // with a Noise key B of their own: a complete, cryptographically valid message 1, refused.
    let key_b = [0x66; 32];
    let (i, r) = handshake_presenting_grant(&descriptor, &kem, &key_b, kem_a, &grant, now).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)), "{r:?}");
    assert!(matches!(i, Err(E2eError::PeerClosed)), "{i:?}");

    // The same with the Noise key rewritten inside the grant: the hybrid signature breaks.
    let mut rewritten = grant.clone();
    rewritten[4 + 64..4 + 96].copy_from_slice(&x25519_public(&key_b));
    let (i, r) = handshake_presenting_grant(&descriptor, &kem, &key_b, kem_a, &rewritten, now).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)), "{r:?}");
    assert!(i.is_err());

    // Review finding (round 2, the attack): the member's X25519 secret in other hands (a
    // quantum attacker computes it from the public key), with the genuine grant, but without
    // the member's ML-KEM secret. Before the fix this was a session. Now the impersonator
    // cannot read message 2, and expose never has a session.
    let kem_b = MlKemKeypair::from_seed(&[0x67; 64]);
    let (i, r) = handshake_presenting_grant(&descriptor, &kem, &key_a, &kem_b, &grant, now).await;
    assert!(matches!(i, Err(E2eError::Noise(_))), "{i:?}");
    assert!(matches!(r, Err(E2eError::NotConfirmed)), "{r:?}");

    // The ML-KEM key rewritten inside the grant to the impersonator's own: the hybrid
    // signature covers it, so the grant no longer verifies.
    let mut rewritten = grant.clone();
    let at = 4 + 96;
    assert_eq!(&rewritten[at..at + MLKEM768_EK_LEN], kem_a.public().as_bytes(), "the grant's ML-KEM field");
    rewritten[at..at + MLKEM768_EK_LEN].copy_from_slice(kem_b.public().as_bytes());
    let (i, r) = handshake_presenting_grant(&descriptor, &kem, &key_a, &kem_b, &rewritten, now).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)), "{r:?}");
    assert!(i.is_err());

    // Without a grant, or after its expiry: refused as well.
    let (_, r) = handshake_presenting_grant(&descriptor, &kem, &key_a, kem_a, b"", now).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)), "{r:?}");
    let (_, r) = handshake_presenting_grant(&descriptor, &kem, &key_a, kem_a, &grant, 5_000).await;
    assert!(matches!(r, Err(E2eError::PeerNotAuthorized)), "{r:?}");
}

// ---------------------------------------------------------------------------------------
// Initiator authentication and key confirmation (review findings, round 2).
// ---------------------------------------------------------------------------------------

/// A peer that follows the documented initiator with `noise_private` and `own_mlkem` against
/// the production responder, which encapsulates against the member's ML-KEM key (what the
/// member's grant names). Returns what the responder concludes.
fn impersonate(noise_private: &[u8; 32], own_mlkem: &MlKemKeypair) -> (Result<Established, E2eError>, [u8; 32]) {
    let kem = responder_kem();
    let (i, msg1) =
        ref_initiator_start(NOISE_PARAMS_E2E1, &CHANNEL, noise_private, &x25519_public(&R_NOISE), kem.public(), b"", &mut rng(1));
    let mut r_rng = rng(2);
    let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    let claimed = *r.peer_static();
    let (msg2, pending) = r.write_message2(initiator_kem().public(), b"", &mut r_rng).unwrap();
    // The best the peer can do: finish with the secrets it has, send what comes out; if it
    // cannot even read message 2, send a record made with keys it does have.
    let confirmation = match ref_initiator_finish(i, &CHANNEL, own_mlkem, initiator_kem().public(), &msg2) {
        Ok((_, _, confirmation)) => confirmation,
        Err(_) => run(b"", b"", 1, 8).confirmation,
    };
    (pending.confirm(&confirmation), claimed)
}

/// The attack that found it (review break test, round 2): the member's X25519 static secret
/// alone -- what a quantum attacker computes from the public key in the grant -- was enough to
/// be the member, because nothing in the handshake depended on a post-quantum secret of the
/// initiator. Now the transport keys depend on a secret encapsulated against the member's
/// static ML-KEM key.
#[test]
fn the_x25519_secret_alone_does_not_make_a_peer_the_member() {
    let attacker_kem = MlKemKeypair::from_seed(&[0x99; 64]);
    let (r, claimed) = impersonate(&I_NOISE, &attacker_kem);
    assert_eq!(claimed, x25519_public(&I_NOISE), "message 1 carries the member's static key");
    assert!(matches!(r, Err(E2eError::NotConfirmed)), "{r:?}");
    // Control: with both secrets it is the member.
    let (r, _) = impersonate(&I_NOISE, initiator_kem());
    assert!(r.is_ok(), "{:?}", r.err());
}

/// The mirror image: the member's ML-KEM secret alone, with another X25519 key. Message 1
/// then carries another static key (which no grant names), and even if a responder
/// encapsulated against the member's ML-KEM key the session would be one with that other key.
#[test]
fn the_mlkem_secret_alone_does_not_make_a_peer_the_member() {
    let (r, claimed) = impersonate(&[0x98; 32], initiator_kem());
    assert_ne!(claimed, x25519_public(&I_NOISE), "the peer cannot present the member's static key");
    assert_eq!(r.unwrap().peer_static, x25519_public(&[0x98; 32]));
}

/// A responder that encapsulates against another ML-KEM key than the initiator holds (a grant
/// naming a wrong key): no session on either side.
#[test]
fn a_wrong_holder_kem_key_yields_no_session_on_either_side() {
    let kem = responder_kem();
    let other = MlKemKeypair::from_seed(&[0x99; 64]);
    let (i, msg1) = genuine_msg1();
    let mut r_rng = rng(2);
    let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &msg1, &mut r_rng).unwrap();
    let (msg2, pending) = r.write_message2(other.public(), b"", &mut r_rng).unwrap();
    assert!(matches!(i.finish(&msg2), Err(E2eError::Noise(_))));
    assert!(matches!(pending.confirm(&[0u8; CONFIRMATION_LEN]), Err(E2eError::NotConfirmed)));
}

/// The attack that found it (review break test, round 2): a recorded message 1, sent again.
/// IK lets the responder derive transport keys from it without the sender doing anything, and
/// the responder reported `Established` -- three replays, three sessions for the member.
/// Now the responder holds a [`ct_common::ctwrap::e2e::PendingResponder`] and nothing a
/// recording contains turns it into a session.
#[test]
fn a_replayed_message_1_never_confirms_a_session() {
    let kem = responder_kem();
    let recorded = run(b"offer", b"answer", 1, 2);
    for replay in 0u8..3 {
        // Each replay meets fresh responder randomness, as in production.
        let mut r_rng = rng(10 + replay);
        let fresh = |r_rng: &mut ChaCha20Rng| {
            let (r, offer) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &recorded.msg1, r_rng).unwrap();
            assert_eq!(offer, b"offer", "the replay is a valid message 1");
            assert_eq!(r.peer_static(), &x25519_public(&I_NOISE), "claiming the member's key");
            r.write_message2(initiator_kem().public(), b"answer", r_rng).unwrap().1
        };
        // The recorded confirmation of the original session.
        let pending = fresh(&mut r_rng);
        assert!(matches!(pending.confirm(&recorded.confirmation), Err(E2eError::NotConfirmed)), "replay {replay}");
        // Anything else the attacker might send instead.
        for junk in [vec![], vec![0u8; CONFIRMATION_LEN], vec![0u8; CONFIRMATION_LEN + 1], recorded.msg2.clone()] {
            let pending = fresh(&mut r_rng);
            assert!(matches!(pending.confirm(&junk), Err(E2eError::NotConfirmed)), "replay {replay}");
        }
    }
    // Sensitivity control: what protects is the responder's fresh randomness. Against the very
    // same responder state as in the recording the recorded confirmation is, of course, valid.
    let mut r_rng = rng(2);
    let (r, _) = Responder::read_message1(&CHANNEL, &R_NOISE, &kem, &recorded.msg1, &mut r_rng).unwrap();
    let (_, pending) = r.write_message2(initiator_kem().public(), b"answer", &mut r_rng).unwrap();
    assert!(pending.confirm(&recorded.confirmation).is_ok());
}

/// The same through the driver every caller uses, with what `expose` does around it: the
/// service behind the channel is connected only after `e2e_respond` returned a session.
#[tokio::test]
async fn a_replayed_message_1_gets_no_session_from_the_driver_and_no_connection_to_the_service() {
    let recorded = run(b"offer", b"answer", 1, 7);
    let mut msg1 = frame(&PREAMBLE);
    msg1.extend_from_slice(&frame(&recorded.msg1));
    let with = |tail: &[u8]| [&msg1[..], tail].concat();
    let connected = AtomicUsize::new(0);
    for replay in 0..3 {
        for (what, bytes) in [
            ("then closes", with(&[])),
            ("with the recorded confirmation", with(&frame(&recorded.confirmation))),
            ("with a made-up confirmation", with(&frame(&[0x5a; CONFIRMATION_LEN]))),
            ("with a frame of another length", with(&frame(&[0x5a; CONFIRMATION_LEN + 1]))),
            ("with half a confirmation", with(&frame(&recorded.confirmation)[..20])),
            ("with message 1 again", with(&msg1[7..])),
        ] {
            let (r, answer, _) = responder_on_raw_bytes(&bytes).await;
            if r.is_ok() {
                connected.fetch_add(1, Ordering::SeqCst); // what a caller does with a session
            }
            assert!(matches!(r, Err(E2eError::NotConfirmed)), "replay {replay} {what}: {r:?}");
            assert_eq!(answer.len(), 2 + MESSAGE2_MIN_LEN + 5, "message 2 is all the replay gets");
        }
    }
    assert_eq!(connected.load(Ordering::SeqCst), 0, "no replay reached the service");
}

/// A replay that holds the stream open after message 1 is dropped at the deadline; it does
/// not keep a pending responder alive for ever.
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_confirms_is_dropped_at_the_deadline() {
    let recorded = run(b"offer", b"answer", 1, 7);
    let mut bytes = frame(&PREAMBLE);
    bytes.extend_from_slice(&frame(&recorded.msg1));
    let half = [&bytes[..], &frame(&recorded.confirmation)[..10]].concat();
    for sent in [&bytes[..], &half[..]] {
        let (r, elapsed) = respond_to_a_stalled_peer(sent, Admission::new(&UnlimitedKemGate, source())).await;
        assert!(matches!(r, Err(E2eError::ConfirmationTimeout)), "{r:?}");
        assert_eq!(elapsed, DEFAULT_HANDSHAKE_READ_TIMEOUT);
    }
    assert_eq!(E2eError::ConfirmationTimeout.event_name(), Some("e2e_not_confirmed"));
    assert_eq!(E2eError::NotConfirmed.event_name(), Some("e2e_not_confirmed"));
}
