//! Golden transcript of the CLASSIC wire (ct-wrap protection rule "v2 regression").
//!
//! ct-wrap adds a hybrid end-to-end suite (`ct_common::ctwrap`). Every channel that is not a
//! ct-wrap channel -- existing channels, the mesh plane, the Praktikum paths -- must keep
//! producing exactly the bytes it produced before. This file pins that.
//!
//! The fixture `tests/fixtures/classic_wire_v1.txt` was written by THIS test file, run with
//! `CT_GOLDEN_BLESS=1` on an untouched checkout of `main` (10795f8), before any ct-wrap code
//! existed. On every later commit the test recomputes all values and compares them byte for
//! byte.
//!
//! What is pinned, and how:
//!
//! 1. **Reference transcripts.** `Noise_IK` handshakes built with the crate's own
//!    [`ct_common::noise::NOISE_PARAMS`], fixed static and fixed ephemeral keys, and the three
//!    message-1 payloads the classic paths send (empty, capability offer, direct-connect
//!    token). Message 1, message 2, the handshake hash and the first transport record in each
//!    direction are compared with the fixture. This fails if the pattern constant, the `snow`
//!    version in `Cargo.lock`, or a primitive changes.
//!
//! 2. **The real entry points against the fixture.** The production functions
//!    (`a2a_respond*`, `a2a_initiate*`, `noise::origin_handshake`, `origin_handshake_any`,
//!    `client_handshake`) draw their ephemeral key from the operating system, so their output
//!    cannot be compared with a constant directly. Instead:
//!    - the real responder is fed the fixture's message-1 bytes, with no frame before them.
//!      It must accept them, learn the fixture initiator's static key, and answer with exactly
//!      one frame of the fixture's message-2 length, which the reference initiator (same fixed
//!      keys as in the fixture) decrypts to the expected payload;
//!    - the real initiator must write exactly one frame of the fixture's message-1 length
//!      and nothing before it, and the reference responder must decrypt it to the expected
//!      payload and static key.
//!
//!    A Noise message is the sender's ephemeral public key followed by AEAD ciphertexts whose
//!    key, nonce and associated data are fixed by the transcript. For a given key, nonce,
//!    associated data and plaintext there is exactly one ciphertext that verifies. So a
//!    reference peer on the pre-change transcript (no prologue, no PSK, the classic pattern
//!    name) decrypting the real message proves the real message is byte-identical to what
//!    `main` produces for the same ephemeral key. A preamble, a prologue or a different
//!    pattern would fail here.
//!
//! 3. **v1 formats.** Grant v1, invitation v1, the noise attestation v1 preimage, the redeem
//!    and revoke preimages and the link channel id, all with fixed keys (Ed25519 signatures
//!    are deterministic).

use std::collections::BTreeMap;
use std::path::PathBuf;

use ct_common::a2a::{
    a2a_initiate, a2a_initiate_with_caps, a2a_recv, a2a_respond, a2a_respond_verified, a2a_respond_verified_with_caps,
    a2a_respond_with_peer_key, a2a_send,
};
use ct_common::channel::{
    channel_id_for_link, grant_revoke_signing_bytes, invitation_redeem_bytes, invitation_redeem_challenge_bytes,
    member_noise_attest_bytes, verify_invitation, verify_member_noise_attestation, verify_stateless, ChannelGrant,
    ChannelId, ChannelInvitation, Direction, Rights, SignedChannelGrant, SignedChannelInvitation,
};
use ct_common::delivery::SessionCaps;
use ct_common::noise::{
    client_handshake, direct_handshake_payload, frame, origin_handshake, origin_handshake_any, read_frame,
    NOISE_PARAMS,
};
use ct_common::RoutingToken;
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_EPHEMERAL: [u8; 32] = [0x33; 32];
const R_EPHEMERAL: [u8; 32] = [0x44; 32];

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

/// The three message-1 payloads the classic paths send, with the message-2 payload that
/// answers each.
fn scenarios() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    vec![
        ("empty", Vec::new(), Vec::new()),
        ("caps", SessionCaps::DELIVERY_ACK.to_payload(), SessionCaps::DELIVERY_ACK.to_payload()),
        ("direct_token", direct_handshake_payload(&RoutingToken([0x5a; 32])).to_vec(), Vec::new()),
    ]
}

fn reference_initiator() -> snow::HandshakeState {
    snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&I_STATIC)
        .remote_public_key(&x25519_public(&R_STATIC))
        .fixed_ephemeral_key_for_testing_only(&I_EPHEMERAL)
        .build_initiator()
        .unwrap()
}

fn reference_responder() -> snow::HandshakeState {
    snow::Builder::new(NOISE_PARAMS.parse().unwrap())
        .local_private_key(&R_STATIC)
        .fixed_ephemeral_key_for_testing_only(&R_EPHEMERAL)
        .build_responder()
        .unwrap()
}

struct Transcript {
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    hash: Vec<u8>,
    transport_i2r: Vec<u8>,
    transport_r2i: Vec<u8>,
}

/// Run the reference handshake for one scenario with fixed keys.
fn reference_transcript(payload1: &[u8], payload2: &[u8]) -> Transcript {
    let mut i = reference_initiator();
    let mut r = reference_responder();
    let mut buf = vec![0u8; 4096];
    let mut tmp = vec![0u8; 4096];
    let n = i.write_message(payload1, &mut buf).unwrap();
    let msg1 = buf[..n].to_vec();
    let m = r.read_message(&msg1, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], payload1);
    let n = r.write_message(payload2, &mut buf).unwrap();
    let msg2 = buf[..n].to_vec();
    let m = i.read_message(&msg2, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], payload2);
    let hash = i.get_handshake_hash().to_vec();
    assert_eq!(hash, r.get_handshake_hash());
    let mut it = i.into_transport_mode().unwrap();
    let mut rt = r.into_transport_mode().unwrap();
    let n = it.write_message(b"golden i2r", &mut buf).unwrap();
    let transport_i2r = buf[..n].to_vec();
    let n = rt.write_message(b"golden r2i", &mut buf).unwrap();
    let transport_r2i = buf[..n].to_vec();
    Transcript { msg1, msg2, hash, transport_i2r, transport_r2i }
}

/// Everything this file pins, as `key -> hex`.
fn compute_golden() -> BTreeMap<String, String> {
    let mut g = BTreeMap::new();
    g.insert("noise.params".into(), hex(NOISE_PARAMS.as_bytes()));
    g.insert("noise.frame".into(), hex(&frame(b"abc")));
    for (name, p1, p2) in scenarios() {
        let t = reference_transcript(&p1, &p2);
        g.insert(format!("hs.{name}.payload1"), hex(&p1));
        g.insert(format!("hs.{name}.payload2"), hex(&p2));
        g.insert(format!("hs.{name}.msg1"), hex(&t.msg1));
        g.insert(format!("hs.{name}.msg2"), hex(&t.msg2));
        g.insert(format!("hs.{name}.hash"), hex(&t.hash));
        g.insert(format!("hs.{name}.transport_i2r"), hex(&t.transport_i2r));
        g.insert(format!("hs.{name}.transport_r2i"), hex(&t.transport_r2i));
    }

    // v1 formats with fixed keys.
    let operator = SigningKey::from_bytes(&[0x01; 32]);
    let holder = SigningKey::from_bytes(&[0x02; 32]);
    let invitee = SigningKey::from_bytes(&[0x03; 32]);
    let operator_pk = operator.verifying_key().to_bytes();
    let holder_pk = holder.verifying_key().to_bytes();
    let invitee_pk = invitee.verifying_key().to_bytes();
    let channel = ChannelId([0x07; 32]);
    let noise_pk = x25519_public(&R_STATIC);

    let grant = ChannelGrant {
        channel,
        holder: holder_pk,
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 4_102_444_800,
    };
    let signed = SignedChannelGrant { signature: operator.sign(&grant.signing_bytes()).to_bytes(), grant };
    assert_eq!(verify_stateless(&operator_pk, &signed, 1), Ok(()));
    g.insert("grant.v1.signing_bytes".into(), hex(&signed.grant.signing_bytes()));
    g.insert("grant.v1.encode".into(), hex(&signed.encode()));
    g.insert("grant.v1.digest".into(), hex(&signed.digest()));
    for (label, direction, rights, delegable) in [
        ("accept_r_deleg", Direction::Accept, Rights::Read, true),
        ("both_w", Direction::Both, Rights::Write, false),
    ] {
        let grant = ChannelGrant { channel, holder: holder_pk, direction, rights, delegable, expires_at: 1_900_000_000 };
        let signed = SignedChannelGrant { signature: operator.sign(&grant.signing_bytes()).to_bytes(), grant };
        g.insert(format!("grant.v1.{label}.signing_bytes"), hex(&signed.grant.signing_bytes()));
        g.insert(format!("grant.v1.{label}.encode"), hex(&signed.encode()));
    }

    let invitation = ChannelInvitation {
        channel,
        invitee_identity: invitee_pk,
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 4_102_444_800,
    };
    let signed_inv =
        SignedChannelInvitation { signature: operator.sign(&invitation.signing_bytes()).to_bytes(), invitation };
    assert_eq!(verify_invitation(&operator_pk, &signed_inv, 1), Ok(()));
    g.insert("invite.v1.signing_bytes".into(), hex(&signed_inv.invitation.signing_bytes()));
    g.insert("invite.v1.encode".into(), hex(&signed_inv.encode()));
    g.insert("invite.v1.redeem_bytes".into(), hex(&invitation_redeem_bytes(&channel, &invitee_pk, &holder_pk)));
    g.insert(
        "invite.v1.redeem_challenge_bytes".into(),
        hex(&invitation_redeem_challenge_bytes(&channel, &invitee_pk, &holder_pk, &[0x09; 32])),
    );

    let attest = member_noise_attest_bytes(&channel, &holder_pk, &noise_pk);
    let attest_sig = holder.sign(&attest).to_bytes();
    assert!(verify_member_noise_attestation(&channel, &holder_pk, &noise_pk, &attest_sig));
    g.insert("attest.v1.bytes".into(), hex(&attest));
    g.insert("attest.v1.signature".into(), hex(&attest_sig));

    g.insert("revoke.v1.signing_bytes".into(), hex(&grant_revoke_signing_bytes(&channel, &signed.digest(), 4_102_444_800)));
    g.insert("link.v1.channel_id".into(), hex(&channel_id_for_link(&operator_pk, &holder_pk, &invitee_pk).0));
    g
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classic_wire_v1.txt")
}

fn render(g: &BTreeMap<String, String>) -> String {
    let mut out = String::from(
        "# Golden values of the classic wire. Written by tests/golden_classic_wire.rs with\n\
         # CT_GOLDEN_BLESS=1 on an untouched checkout of main. Do not edit by hand: a change here\n\
         # means existing channels no longer speak the bytes they spoke before.\n",
    );
    for (k, v) in g {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn load_fixture() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(fixture_path()).expect("tests/fixtures/classic_wire_v1.txt is committed");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=hex");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn fixture_bytes(fx: &BTreeMap<String, String>, key: &str) -> Vec<u8> {
    ct_common::hex::decode(fx.get(key).unwrap_or_else(|| panic!("fixture has no {key}"))).unwrap()
}

#[test]
fn classic_wire_matches_the_fixture_recorded_on_main() {
    let computed = compute_golden();
    if std::env::var_os("CT_GOLDEN_BLESS").is_some() {
        std::fs::create_dir_all(fixture_path().parent().unwrap()).unwrap();
        std::fs::write(fixture_path(), render(&computed)).unwrap();
        eprintln!("blessed {} values into {}", computed.len(), fixture_path().display());
        return;
    }
    let fixture = load_fixture();
    for (k, v) in &fixture {
        assert_eq!(computed.get(k), Some(v), "golden value `{k}` differs from the fixture recorded on main");
    }
    for k in computed.keys() {
        assert!(fixture.contains_key(k), "value `{k}` is computed but not pinned; bless on main, not here");
    }
    assert!(fixture.len() >= 30, "the fixture holds {} values, expected at least 30", fixture.len());
}

/// The sizes the classic handshake has always had. Independent of the fixture, so a re-blessed
/// fixture cannot hide a framing change.
#[test]
fn classic_message_sizes_are_the_noise_ik_sizes() {
    let fx = load_fixture();
    assert_eq!(fixture_bytes(&fx, "hs.empty.msg1").len(), 96);
    assert_eq!(fixture_bytes(&fx, "hs.empty.msg2").len(), 48);
    assert_eq!(fixture_bytes(&fx, "hs.caps.msg1").len(), 96 + 6);
    assert_eq!(fixture_bytes(&fx, "hs.caps.msg2").len(), 48 + 6);
    assert_eq!(fixture_bytes(&fx, "hs.direct_token.msg1").len(), 96 + 33);
    assert_eq!(String::from_utf8(fixture_bytes(&fx, "noise.params")).unwrap(), "Noise_IK_25519_ChaChaPoly_BLAKE2s");
    assert_eq!(fixture_bytes(&fx, "grant.v1.encode").len(), SignedChannelGrant::WIRE_LEN);
    assert_eq!(fixture_bytes(&fx, "invite.v1.encode").len(), SignedChannelInvitation::WIRE_LEN);
}

/// Which real responder entry point a case drives.
#[derive(Clone, Copy, Debug)]
enum Resp {
    Plain,
    WithPeerKey,
    Verified,
    VerifiedWithCaps,
}

/// Feed the fixture's message 1 to a real responder and check its answer with the reference
/// initiator. Returns nothing; panics on any deviation.
async fn real_responder_accepts_fixture(which: Resp, scenario: &str) {
    let fx = load_fixture();
    let msg1 = fixture_bytes(&fx, &format!("hs.{scenario}.msg1"));
    let payload1 = fixture_bytes(&fx, &format!("hs.{scenario}.payload1"));
    let expected_msg2_len = fixture_bytes(&fx, &format!("hs.{scenario}.msg2")).len();
    let i_pub = x25519_public(&I_STATIC);

    let (mut peer, responder_side) = tokio::io::duplex(1 << 16);
    let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
    // Exactly the classic bytes: one frame carrying message 1, nothing in front of it.
    peer.write_all(&frame(&msg1)).await.unwrap();

    let (mut session, expected_answer) = match which {
        Resp::Plain => (a2a_respond(&mut r_send, &mut r_recv, &R_STATIC).await.unwrap(), Vec::new()),
        Resp::WithPeerKey => {
            let (t, peer_key) = a2a_respond_with_peer_key(&mut r_send, &mut r_recv, &R_STATIC).await.unwrap();
            assert_eq!(peer_key, i_pub, "the responder learns the fixture initiator's static key");
            (t, Vec::new())
        }
        Resp::Verified => {
            (a2a_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &i_pub).await.unwrap(), Vec::new())
        }
        Resp::VerifiedWithCaps => {
            let (t, agreed) =
                a2a_respond_verified_with_caps(&mut r_send, &mut r_recv, &R_STATIC, &i_pub, SessionCaps::DELIVERY_ACK)
                    .await
                    .unwrap();
            let offered = SessionCaps::from_payload(&payload1).unwrap_or(SessionCaps::NONE);
            assert_eq!(agreed, offered.intersect(SessionCaps::DELIVERY_ACK));
            (t, agreed.to_payload())
        }
    };

    // The real responder wrote exactly one frame.
    let mut len = [0u8; 2];
    peer.read_exact(&mut len).await.unwrap();
    let n = u16::from_be_bytes(len) as usize;
    assert_eq!(n, 48 + expected_answer.len(), "{which:?}/{scenario}: message 2 has the classic length");
    if expected_answer == fixture_bytes(&fx, &format!("hs.{scenario}.payload2")) {
        assert_eq!(n, expected_msg2_len);
    }
    let mut msg2 = vec![0u8; n];
    peer.read_exact(&mut msg2).await.unwrap();

    // The reference initiator, rebuilt with the fixture's fixed keys, reproduces message 1 and
    // decrypts the real message 2 on the pre-change transcript.
    let mut i = reference_initiator();
    let mut buf = vec![0u8; 4096];
    let n1 = i.write_message(&payload1, &mut buf).unwrap();
    assert_eq!(&buf[..n1], &msg1[..]);
    let mut tmp = vec![0u8; 4096];
    let m = i.read_message(&msg2, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], &expected_answer[..], "{which:?}/{scenario}: message 2 payload");
    let mut it = i.into_transport_mode().unwrap();

    // Transport records flow both ways with the classic framing.
    a2a_send(&mut r_send, &mut session, b"from the real responder").await.unwrap();
    let rec = read_frame(&mut peer).await.unwrap();
    let m = it.read_message(&rec, &mut tmp).unwrap();
    assert_eq!(&tmp[..m], b"from the real responder");
    let n = it.write_message(b"from the reference initiator", &mut buf).unwrap();
    peer.write_all(&frame(&buf[..n])).await.unwrap();
    assert_eq!(a2a_recv(&mut r_recv, &mut session).await.unwrap(), b"from the reference initiator");
}

#[tokio::test]
async fn real_responders_accept_the_fixture_message_1_and_answer_on_the_classic_transcript() {
    for scenario in ["empty", "caps", "direct_token"] {
        for which in [Resp::Plain, Resp::WithPeerKey, Resp::Verified, Resp::VerifiedWithCaps] {
            real_responder_accepts_fixture(which, scenario).await;
        }
    }
}

/// The real initiator against the reference responder (fixed keys, pre-change transcript).
async fn real_initiator_matches_classic(offer: Option<SessionCaps>) {
    let r_pub = x25519_public(&R_STATIC);
    let i_pub = x25519_public(&I_STATIC);
    let (peer, initiator_side) = tokio::io::duplex(1 << 16);
    let (mut i_recv, mut i_send) = tokio::io::split(initiator_side);
    let (mut p_recv, mut p_send) = tokio::io::split(peer);
    let payload1 = offer.map(|o| o.to_payload()).unwrap_or_default();
    let answer = payload1.clone();

    let reference = async {
        // The very first bytes on the wire are the 2-byte length of message 1: no preamble.
        let mut len = [0u8; 2];
        p_recv.read_exact(&mut len).await.unwrap();
        let n = u16::from_be_bytes(len) as usize;
        assert_eq!(n, 96 + payload1.len(), "message 1 has the classic length, nothing precedes it");
        let mut msg1 = vec![0u8; n];
        p_recv.read_exact(&mut msg1).await.unwrap();
        let mut r = reference_responder();
        let mut tmp = vec![0u8; 4096];
        let m = r.read_message(&msg1, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
        assert_eq!(r.get_remote_static().unwrap(), &i_pub[..]);
        let mut buf = vec![0u8; 4096];
        let n = r.write_message(&answer, &mut buf).unwrap();
        p_send.write_all(&frame(&buf[..n])).await.unwrap();
        let mut rt = r.into_transport_mode().unwrap();
        let rec = read_frame(&mut p_recv).await.unwrap();
        let m = rt.read_message(&rec, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], b"from the real initiator");
    };
    let real = async {
        let mut session = match offer {
            None => a2a_initiate(&mut i_send, &mut i_recv, &I_STATIC, &r_pub).await.unwrap(),
            Some(o) => {
                let (t, agreed) = a2a_initiate_with_caps(&mut i_send, &mut i_recv, &I_STATIC, &r_pub, o).await.unwrap();
                assert_eq!(agreed, o);
                t
            }
        };
        a2a_send(&mut i_send, &mut session, b"from the real initiator").await.unwrap();
    };
    tokio::join!(reference, real);
}

#[tokio::test]
async fn real_initiators_write_exactly_the_classic_message_1() {
    real_initiator_matches_classic(None).await;
    real_initiator_matches_classic(Some(SessionCaps::NONE)).await;
    real_initiator_matches_classic(Some(SessionCaps::DELIVERY_ACK)).await;
}

/// The mesh-plane builders (`client_handshake`, `origin_handshake`, `origin_handshake_any`).
#[test]
fn mesh_builders_stay_on_the_classic_transcript() {
    let fx = load_fixture();
    let r_pub = x25519_public(&R_STATIC);
    let mut tmp = vec![0u8; 4096];
    let mut buf = vec![0u8; 4096];
    for scenario in ["empty", "caps", "direct_token"] {
        let msg1 = fixture_bytes(&fx, &format!("hs.{scenario}.msg1"));
        let payload1 = fixture_bytes(&fx, &format!("hs.{scenario}.payload1"));

        // origin_handshake reads the fixture's message 1.
        let mut origin = origin_handshake(&R_STATIC).unwrap();
        let m = origin.read_message(&msg1, &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
        let n = origin.write_message(&[], &mut buf).unwrap();
        assert_eq!(n, 48);
        let mut i = reference_initiator();
        let mut scratch = vec![0u8; 4096];
        i.write_message(&payload1, &mut scratch).unwrap();
        assert_eq!(i.read_message(&buf[..n], &mut tmp).unwrap(), 0);

        // origin_handshake_any picks the right key among candidates.
        let any = origin_handshake_any(&[[0x77; 32], R_STATIC], &msg1);
        assert!(any.is_some(), "origin_handshake_any accepts the fixture's message 1");
        assert!(origin_handshake_any(&[[0x77; 32]], &msg1).is_none());

        // client_handshake produces a message 1 the reference responder reads.
        let mut client = client_handshake(&I_STATIC, &r_pub).unwrap();
        let n = client.write_message(&payload1, &mut buf).unwrap();
        assert_eq!(n, msg1.len());
        let mut r = reference_responder();
        let m = r.read_message(&buf[..n], &mut tmp).unwrap();
        assert_eq!(&tmp[..m], &payload1[..]);
    }
}
