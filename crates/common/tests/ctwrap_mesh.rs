//! Profile `mesh-pq` (`ct_common::ctwrap::mesh`): negotiation by the first frame, mixed
//! operation of old and new ends, the pinned keys, key confirmation, and the classic bytes of
//! every end that still speaks classically.
//!
//! Every handshake in this file runs under a deadline ([`within`]): a regression that makes
//! two ends wait for each other fails the test instead of hanging it.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use ct_common::a2a::{a2a_initiate, a2a_recv, a2a_respond_verified, a2a_send};
use ct_common::ctwrap::e2e::{
    self, E2eError, GateKey, PqRefusal, UnlimitedKemGate, WindowKemGate, CONFIRMATION_LEN, MESSAGE1_MIN_LEN,
    MESSAGE2_MIN_LEN, PREAMBLE,
};
use ct_common::ctwrap::mesh::{
    channel_context, establish_direct_session, mesh_initiate, mesh_respond_verified, read_first_frame, tunnel_initiate,
    tunnel_refuse_classic, tunnel_respond, FirstFrame, MeshE2eMode, MeshPq, MeshPqPeer, MeshPqPeers, MeshSession,
    MeshSuite, TunnelAdmission, TunnelClients, TunnelSession,
};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::delivery::SessionCaps;
use ct_common::noise::{direct_handshake_payload, frame, read_frame, NOISE_PARAMS};
use ct_common::upgrade::{
    run_upgradable_session_initiator_established, run_upgradable_session_responder_established, Role,
    UpgradeCoordinator,
};
use ct_common::RoutingToken;
use rand::SeedableRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

// The keys of tests/golden_classic_wire.rs, so the fixture's messages can be replayed here.
const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_EPHEMERAL: [u8; 32] = [0x33; 32];
const R_EPHEMERAL: [u8; 32] = [0x44; 32];
const BINDING: [u8; 32] = [0x77; 32];

/// The deadline of every handshake in this file.
const DEADLINE: Duration = Duration::from_secs(30);

async fn within<F: Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(DEADLINE, f).await.unwrap_or_else(|_| panic!("{what}: did not finish within {DEADLINE:?}"))
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn mlkem(n: u8) -> MlKemKeypair {
    MlKemKeypair::generate(&mut rand_chacha::ChaCha20Rng::from_seed([n; 32]))
}

struct Keys {
    i_mlkem: MlKemKeypair,
    r_mlkem: MlKemKeypair,
    other_mlkem: MlKemKeypair,
    i_pub: [u8; 32],
    r_pub: [u8; 32],
}

fn keys() -> Keys {
    Keys {
        i_mlkem: mlkem(1),
        r_mlkem: mlkem(2),
        other_mlkem: mlkem(3),
        i_pub: x25519_public(&I_STATIC),
        r_pub: x25519_public(&R_STATIC),
    }
}

impl Keys {
    fn initiator(&self, mode: MeshE2eMode) -> MeshPq<'_> {
        MeshPq { mode, own_mlkem: &self.i_mlkem, peer_mlkem: self.r_mlkem.public(), binding: BINDING }
    }
    fn responder(&self, mode: MeshE2eMode) -> MeshPq<'_> {
        MeshPq { mode, own_mlkem: &self.r_mlkem, peer_mlkem: self.i_mlkem.public(), binding: BINDING }
    }
}

type Half = (ReadHalf<DuplexStream>, WriteHalf<DuplexStream>);

/// Two ends of an in-memory stream.
fn link() -> (Half, Half) {
    let (a, b) = tokio::io::duplex(1 << 16);
    (tokio::io::split(a), tokio::io::split(b))
}

/// One record in each direction proves that both ends hold the same keys.
async fn sessions_talk(i: &mut MeshSession, r: &mut MeshSession, ia: &mut Half, ra: &mut Half) {
    a2a_send(&mut ia.1, &mut i.transport, b"initiator to responder").await.unwrap();
    assert_eq!(a2a_recv(&mut ra.0, &mut r.transport).await.unwrap(), b"initiator to responder");
    a2a_send(&mut ra.1, &mut r.transport, b"responder to initiator").await.unwrap();
    assert_eq!(a2a_recv(&mut ia.0, &mut i.transport).await.unwrap(), b"responder to initiator");
}

/// Run both halves of a channel handshake with the given configurations.
async fn handshake(
    k: &Keys,
    initiator: Option<&MeshPq<'_>>,
    responder: Option<&MeshPq<'_>>,
) -> (std::io::Result<MeshSession>, std::io::Result<MeshSession>, Half, Half) {
    let (mut ia, mut ra) = link();
    let i = async {
        let res = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, initiator).await;
        if res.is_err() {
            // A failed end closes its stream, as a real session does when it returns.
            let _ = ia.1.shutdown().await;
        }
        res
    };
    let r = async {
        let res = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, responder).await;
        if res.is_err() {
            let _ = ra.1.shutdown().await;
        }
        res
    };
    let (i, r) = within("channel handshake", async { tokio::join!(i, r) }).await;
    (i, r, ia, ra)
}

// ---------------------------------------------------------------------------------------
// Negotiation
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn every_pair_of_modes_ends_as_the_table_says_and_none_hangs() {
    let k = keys();
    for im in MeshE2eMode::ALL {
        for rm in MeshE2eMode::ALL {
            let expected = if im.initiates_pq() {
                rm.accepts_pq().then_some(MeshSuite::CtE2e1)
            } else {
                rm.accepts_classic().then_some(MeshSuite::Classic)
            };
            let (i, r, mut ia, mut ra) = handshake(&k, Some(&k.initiator(im)), Some(&k.responder(rm))).await;
            match expected {
                Some(suite) => {
                    let (mut i, mut r) = (i.unwrap_or_else(|e| panic!("{im}->{rm}: {e}")), r.unwrap());
                    assert_eq!(i.suite, suite, "{im}->{rm}: initiator suite");
                    assert_eq!(r.suite, suite, "{im}->{rm}: responder suite");
                    sessions_talk(&mut i, &mut r, &mut ia, &mut ra).await;
                }
                None => {
                    assert!(i.is_err(), "{im}->{rm}: the initiator must not get a session");
                    assert!(r.is_err(), "{im}->{rm}: the responder must not get a session");
                }
            }
        }
    }
}

#[tokio::test]
async fn absent_configuration_is_the_classic_suite() {
    let k = keys();
    let (i, r, ..) = handshake(&k, None, None).await;
    assert_eq!(i.unwrap().suite, MeshSuite::Classic);
    assert_eq!(r.unwrap().suite, MeshSuite::Classic);
}

/// A build from before this profile, as initiator, against a responder in every mode.
#[tokio::test]
async fn an_old_initiator_is_served_until_the_responder_requires_pq() {
    let k = keys();
    for rm in MeshE2eMode::ALL {
        let (mut ia, mut ra) = link();
        let old = async {
            let res = a2a_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub).await;
            if res.is_err() {
                let _ = ia.1.shutdown().await;
            }
            res
        };
        let pq = k.responder(rm);
        let new = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&pq));
        let (old, new) = within("old initiator", async { tokio::join!(old, new) }).await;
        if rm.accepts_classic() {
            let (mut it, mut r) = (old.unwrap(), new.unwrap());
            assert_eq!(r.suite, MeshSuite::Classic, "{rm}");
            a2a_send(&mut ia.1, &mut it, b"old to new").await.unwrap();
            assert_eq!(a2a_recv(&mut ra.0, &mut r.transport).await.unwrap(), b"old to new");
        } else {
            assert!(old.is_err(), "{rm}: an old initiator gets no session from a pq-required responder");
            let err = new.unwrap_err();
            assert!(err.to_string().contains("pq_refused"), "{rm}: {err}");
        }
    }
}

/// What a `pq-required` responder puts on the wire for a classic message 1: the refusal
/// frame, and nothing else.
#[tokio::test]
async fn a_pq_required_responder_answers_a_classic_message_1_with_the_refusal_frame_only() {
    let k = keys();
    let fx = load_fixture();
    let msg1 = fixture_bytes(&fx, "hs.empty.msg1");
    let (mut peer, responder_side) = tokio::io::duplex(1 << 16);
    let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
    peer.write_all(&frame(&msg1)).await.unwrap();
    let pq = k.responder(MeshE2eMode::PqRequired);
    let res = within(
        "refusal",
        mesh_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&pq)),
    )
    .await;
    assert!(res.is_err());
    drop((r_send, r_recv));
    let mut wire = Vec::new();
    within("read refusal", peer.read_to_end(&mut wire)).await.unwrap();
    assert_eq!(wire, frame(&e2e::refusal_frame(PqRefusal::NoPreamble)));
}

/// Decision 30a, the downgrade test. The attacker of the model has broken X25519: he holds
/// the static X25519 private keys of both members. He sits on the wire between two pinned
/// members, swallows the `ct-e2e/1` opening and speaks a flawless classic `Noise_IK` to each
/// side as the other. Against `pq-required` (configured, by default, or a transition past its
/// end) both ends abort: no session, no classic retry, nothing but the refusal on the wire.
/// The same attack succeeds against a transition that has not ended, which is why a
/// transition has an end.
#[tokio::test]
async fn an_attacker_who_forces_the_classic_suite_gets_an_abort_and_no_session() {
    use ct_common::ctwrap::mesh::ModePolicy;
    const NOW: u64 = 1_800_000_000;
    let k = keys();
    let transition = |mode| ModePolicy::transition(mode, NOW + 86_400).unwrap();
    let policies = [
        ("pq-required", ModePolicy::fixed(MeshE2eMode::PqRequired).unwrap(), NOW, false),
        ("the default of a configured plane", ModePolicy::resolve("M", None, "U", None, true, NOW).unwrap(), NOW, false),
        ("pq-prefer past its end", transition(MeshE2eMode::PqPrefer), NOW + 86_400, false),
        ("pq-accept past its end", transition(MeshE2eMode::PqAccept), NOW + 86_400 + 1, false),
        ("pq-prefer before its end", transition(MeshE2eMode::PqPrefer), NOW, true),
        ("pq-accept before its end", transition(MeshE2eMode::PqAccept), NOW, true),
    ];
    for (what, policy, at, classic_gets_in) in policies {
        let mode = policy.effective(at);

        // ---- towards the responder: the attacker as the initiating member, classically,
        //      with that member's real static key.
        let (mut attacker, mut ra) = link();
        let pq = k.responder(mode);
        let responder = async {
            let res = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&pq)).await;
            if res.is_err() {
                let _ = ra.1.shutdown().await;
            }
            res
        };
        let forged = a2a_initiate(&mut attacker.1, &mut attacker.0, &I_STATIC, &k.r_pub);
        let (forged, answered) = within("forged classic initiator", async { tokio::join!(forged, responder) }).await;
        if classic_gets_in {
            assert!(forged.is_ok(), "{what}: this is the hole a transition leaves open");
            assert_eq!(answered.unwrap().suite, MeshSuite::Classic, "{what}");
        } else {
            assert!(answered.is_err(), "{what}: the responder holds no session");
            assert!(forged.is_err(), "{what}: and the attacker has none");
            drop(ra);
            let mut rest = Vec::new();
            within("refusal", attacker.0.read_to_end(&mut rest)).await.unwrap();
            assert!(rest.is_empty(), "{what}: nothing after the refusal the attacker's handshake already consumed");
        }

        // ---- towards the initiator: the attacker as the responding member. He drops the
        //      ct-e2e/1 opening and answers with a genuine classic message 2 under the
        //      responder's real static key, or with a refusal that asks for the classic suite.
        if !mode.initiates_pq() {
            continue; // pq-accept before its end opens classically by itself
        }
        for answer in ["classic message 2", "refusal frame"] {
            let (mut ia, mut attacker) = link();
            let pq = k.initiator(mode);
            let initiator = async {
                let res = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&pq)).await;
                let _ = ia.1.shutdown().await;
                res
            };
            let attack = async {
                // The opening: the preamble frame, then message 1.
                assert_eq!(read_frame(&mut attacker.0).await.unwrap(), PREAMBLE.to_vec(), "{what}");
                let message1 = read_frame(&mut attacker.0).await.unwrap();
                assert!(message1.len() >= MESSAGE1_MIN_LEN);
                let reply = match answer {
                    "classic message 2" => {
                        let (mut i, mut r) = (reference_initiator(), reference_responder());
                        let (mut m1, mut m2, mut scratch) = (vec![0u8; 1024], vec![0u8; 1024], vec![0u8; 1024]);
                        let n = i.write_message(&[], &mut m1).unwrap();
                        r.read_message(&m1[..n], &mut scratch).unwrap();
                        let n = r.write_message(&[], &mut m2).unwrap();
                        m2[..n].to_vec()
                    }
                    _ => e2e::refusal_frame(PqRefusal::NoPreamble).to_vec(),
                };
                attacker.1.write_all(&frame(&reply)).await.unwrap();
                // Whatever the initiator still sends: it must not be a classic message 1.
                let mut rest = Vec::new();
                attacker.0.read_to_end(&mut rest).await.unwrap();
                rest
            };
            let (res, rest) = within("forged classic responder", async { tokio::join!(initiator, attack) }).await;
            assert!(res.is_err(), "{what}, {answer}: the initiator holds no session");
            assert!(rest.is_empty(), "{what}, {answer}: and sends nothing more, in particular no classic opening: {} bytes", rest.len());
        }
    }
}

/// A new initiator against a build from before this profile, as responder.
#[tokio::test]
async fn a_new_initiator_reaches_an_old_responder_only_while_it_initiates_classically() {
    let k = keys();
    for im in MeshE2eMode::ALL {
        let (mut ia, mut ra) = link();
        let pq = k.initiator(im);
        let new = async {
            let res = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&pq)).await;
            if res.is_err() {
                let _ = ia.1.shutdown().await;
            }
            res
        };
        let old = async {
            let res = a2a_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub).await;
            if res.is_err() {
                // The old responder returns with an error and its caller drops the stream.
                let _ = ra.1.shutdown().await;
            }
            res
        };
        let (new, old) = within("new initiator, old responder", async { tokio::join!(new, old) }).await;
        if im.initiates_pq() {
            assert!(old.is_err(), "{im}: the old responder cannot parse the preamble");
            let err = new.unwrap_err();
            assert!(err.to_string().contains("does not speak ct-e2e/1"), "{im}: {err}");
        } else {
            let (mut i, mut rt) = (new.unwrap(), old.unwrap());
            assert_eq!(i.suite, MeshSuite::Classic, "{im}");
            a2a_send(&mut ia.1, &mut i.transport, b"new to old").await.unwrap();
            assert_eq!(a2a_recv(&mut ra.0, &mut rt).await.unwrap(), b"new to old");
        }
    }
}

#[tokio::test]
async fn capabilities_are_negotiated_inside_both_suites() {
    let k = keys();
    for mode in [MeshE2eMode::PqAccept, MeshE2eMode::PqRequired] {
        let (mut ia, mut ra) = link();
        let (ipq, rpq) = (k.initiator(mode), k.responder(mode));
        let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::DELIVERY_ACK, Some(&ipq));
        let r =
            mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::DELIVERY_ACK, Some(&rpq));
        let (i, r) = within("caps", async { tokio::join!(i, r) }).await;
        let (i, r) = (i.unwrap(), r.unwrap());
        assert_eq!(i.caps, SessionCaps::DELIVERY_ACK, "{mode}");
        assert_eq!(r.caps, SessionCaps::DELIVERY_ACK, "{mode}");
        // A responder that does not run the capability agrees on nothing.
        let (mut ia, mut ra) = link();
        let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::DELIVERY_ACK, Some(&ipq));
        let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq));
        let (i, r) = within("caps none", async { tokio::join!(i, r) }).await;
        assert_eq!(i.unwrap().caps, SessionCaps::NONE, "{mode}");
        assert_eq!(r.unwrap().caps, SessionCaps::NONE, "{mode}");
    }
}

/// AP-17: the in-band renewal bit is agreed under `ct-e2e/1` only when both ends offer it, and
/// never in the classic suite, whose bytes stay as they were.
#[tokio::test]
async fn in_band_renewal_is_agreed_only_by_a_pq_session_both_ends_offer() {
    let k = keys();
    let both = SessionCaps::REKEY_INBAND;
    let (ipq, rpq) = (k.initiator(MeshE2eMode::PqRequired), k.responder(MeshE2eMode::PqRequired));
    for (i_offer, r_offer, agreed) in [
        (both, both, both),
        (both, SessionCaps::NONE, SessionCaps::NONE),
        (SessionCaps::NONE, both, SessionCaps::NONE),
    ] {
        let (mut ia, mut ra) = link();
        let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, i_offer, Some(&ipq));
        let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, r_offer, Some(&rpq));
        let (i, r) = within("renewal caps", async { tokio::join!(i, r) }).await;
        let (i, r) = (i.unwrap(), r.unwrap());
        assert_eq!((i.caps, r.caps), (agreed, agreed));
        // Both ends hold the same hash of the handshake, the one a renewal is bound to.
        assert_eq!(i.handshake_hash, r.handshake_hash);
        assert_ne!(i.handshake_hash, [0u8; 32]);
    }
    // The classic suite does not carry the bit, even where both ends ask for it.
    let (mut ia, mut ra) = link();
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, both, None);
    let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, both, None);
    let (i, r) = within("classic caps", async { tokio::join!(i, r) }).await;
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!((i.caps, r.caps), (SessionCaps::NONE, SessionCaps::NONE));
    assert_eq!(i.handshake_hash, [0u8; 32]);
}

/// AP-17: the classic handshake never carries the in-band renewal bit, in either direction
/// and on each of the three classic paths, so the bytes of every classic session are what they
/// were. Each end is paired with a raw a2a end that does not strip anything.
#[tokio::test]
async fn the_classic_handshake_strips_the_in_band_renewal_bit_on_every_path() {
    use ct_common::a2a::{a2a_initiate_with_caps, a2a_respond_verified_with_caps};
    let k = keys();
    let both = SessionCaps::REKEY_INBAND;
    // A classic mesh initiator against a raw responder that would agree to anything.
    let (mut ia, mut ra) = link();
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, both, None);
    let r = a2a_respond_verified_with_caps(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, both);
    let (i, r) = within("classic initiator", async { tokio::join!(i, r) }).await;
    assert_eq!((i.unwrap().caps, r.unwrap().1), (SessionCaps::NONE, SessionCaps::NONE));
    // A classic mesh responder (no profile) against a raw initiator that offers it.
    let (mut ia, mut ra) = link();
    let i = a2a_initiate_with_caps(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, both);
    let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, both, None);
    let (i, r) = within("classic responder", async { tokio::join!(i, r) }).await;
    assert_eq!((i.unwrap().1, r.unwrap().caps), (SessionCaps::NONE, SessionCaps::NONE));
    // A responder that accepts both suites, given a classic message 1.
    let rpq = k.responder(MeshE2eMode::PqAccept);
    let (mut ia, mut ra) = link();
    let i = a2a_initiate_with_caps(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, both);
    let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, both, Some(&rpq));
    let (i, r) = within("accepting responder", async { tokio::join!(i, r) }).await;
    assert_eq!((i.unwrap().1, r.unwrap().caps), (SessionCaps::NONE, SessionCaps::NONE));
}

/// AP-17: a responder cannot switch on a capability the initiator did not offer. The answer of
/// a responder that adds the bit anyway is cut down to the offer.
#[tokio::test]
async fn a_responder_that_answers_with_a_capability_nobody_offered_does_not_get_it() {
    let k = keys();
    let ipq = k.initiator(MeshE2eMode::PqRequired);
    let ctx = channel_context(
        &BINDING,
        &MeshPqPeer::of(&I_STATIC, &k.i_mlkem),
        &MeshPqPeer::of(&R_STATIC, &k.r_mlkem),
    );
    let (mut ia, mut ra) = link();
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::DELIVERY_ACK, Some(&ipq));
    let gate = UnlimitedKemGate;
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([9; 32]);
    let r = e2e::e2e_respond(
        &mut ra.1,
        &mut ra.0,
        &ctx,
        &R_STATIC,
        &k.r_mlkem,
        e2e::Admission::new(&gate, GateKey::source(b"raw")),
        |_peer, _offer| {
            Some(e2e::Authorized {
                peer_mlkem: k.i_mlkem.public().clone(),
                answer: SessionCaps::from_flags(0x0003).to_payload(),
            })
        },
        &mut rng,
    );
    let (i, r) = within("raw responder", async { tokio::join!(i, r) }).await;
    r.unwrap();
    assert_eq!(i.unwrap().caps, SessionCaps::DELIVERY_ACK, "only what was offered");
}

// ---------------------------------------------------------------------------------------
// The classic bytes of an end that is configured for the profile
// ---------------------------------------------------------------------------------------

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classic_wire_v1.txt")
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

/// A responder that accepts both suites, fed the message 1 recorded on `main`: it must answer
/// on the classic transcript, with one frame of the classic length and nothing else.
#[tokio::test]
async fn a_responder_that_accepts_both_answers_the_fixture_message_1_on_the_classic_transcript() {
    let k = keys();
    let fx = load_fixture();
    for mode in [MeshE2eMode::Classic, MeshE2eMode::PqAccept, MeshE2eMode::PqPrefer] {
        for (scenario, own) in [("empty", SessionCaps::NONE), ("caps", SessionCaps::DELIVERY_ACK)] {
            let msg1 = fixture_bytes(&fx, &format!("hs.{scenario}.msg1"));
            let payload1 = fixture_bytes(&fx, &format!("hs.{scenario}.payload1"));
            let payload2 = fixture_bytes(&fx, &format!("hs.{scenario}.payload2"));
            let msg2_len = fixture_bytes(&fx, &format!("hs.{scenario}.msg2")).len();

            let (mut peer, responder_side) = tokio::io::duplex(1 << 16);
            let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
            peer.write_all(&frame(&msg1)).await.unwrap();
            let pq = k.responder(mode);
            let mut session = within(
                "fixture message 1",
                mesh_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &k.i_pub, own, Some(&pq)),
            )
            .await
            .unwrap_or_else(|e| panic!("{mode}/{scenario}: {e}"));
            assert_eq!(session.suite, MeshSuite::Classic);

            let mut len = [0u8; 2];
            peer.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            assert_eq!(n, msg2_len, "{mode}/{scenario}: message 2 has the classic length");
            let mut msg2 = vec![0u8; n];
            peer.read_exact(&mut msg2).await.unwrap();

            let mut i = reference_initiator();
            let mut buf = vec![0u8; 4096];
            let n1 = i.write_message(&payload1, &mut buf).unwrap();
            assert_eq!(&buf[..n1], &msg1[..]);
            let mut tmp = vec![0u8; 4096];
            let m = i.read_message(&msg2, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], &payload2[..], "{mode}/{scenario}: message 2 payload");
            let mut it = i.into_transport_mode().unwrap();
            a2a_send(&mut r_send, &mut session.transport, b"after the handshake").await.unwrap();
            let rec = within("record", read_frame(&mut peer)).await.unwrap();
            let m = it.read_message(&rec, &mut tmp).unwrap();
            assert_eq!(&tmp[..m], b"after the handshake");
        }
    }
}

/// An initiator in a mode that initiates classically writes exactly the classic message 1,
/// which a reference responder on the pre-change transcript decrypts.
#[tokio::test]
async fn an_initiator_that_initiates_classically_writes_exactly_the_classic_message_1() {
    let k = keys();
    for mode in [None, Some(MeshE2eMode::Classic), Some(MeshE2eMode::PqAccept)] {
        for offer in [SessionCaps::NONE, SessionCaps::DELIVERY_ACK] {
            let (peer, initiator_side) = tokio::io::duplex(1 << 16);
            let (mut i_recv, mut i_send) = tokio::io::split(initiator_side);
            let (mut p_recv, mut p_send) = tokio::io::split(peer);
            let payload1 = offer.to_payload();
            let answer = payload1.clone();
            let reference = async {
                let mut len = [0u8; 2];
                p_recv.read_exact(&mut len).await.unwrap();
                let n = u16::from_be_bytes(len) as usize;
                assert_eq!(n, 96 + payload1.len(), "{mode:?}: classic length, nothing precedes message 1");
                let mut msg1 = vec![0u8; n];
                p_recv.read_exact(&mut msg1).await.unwrap();
                let mut r = reference_responder();
                let mut tmp = vec![0u8; 4096];
                let m = r.read_message(&msg1, &mut tmp).unwrap();
                assert_eq!(&tmp[..m], &payload1[..]);
                assert_eq!(r.get_remote_static().unwrap(), &k.i_pub[..]);
                let mut buf = vec![0u8; 4096];
                let n = r.write_message(&answer, &mut buf).unwrap();
                p_send.write_all(&frame(&buf[..n])).await.unwrap();
            };
            let pq = mode.map(|m| k.initiator(m));
            let real = async {
                let s = mesh_initiate(&mut i_send, &mut i_recv, &I_STATIC, &k.r_pub, offer, pq.as_ref()).await.unwrap();
                assert_eq!(s.suite, MeshSuite::Classic);
                assert_eq!(s.caps, offer);
            };
            within("classic initiator", async { tokio::join!(reference, real) }).await;
        }
    }
}

/// The two openings differ in their first two bytes, which is all the responder reads to
/// tell them apart.
#[tokio::test]
async fn the_first_bytes_of_each_opening_are_what_the_negotiation_relies_on() {
    let k = keys();
    // Classic: a frame of at least 96 bytes.
    let (mut ia, mut ra) = link();
    let pq = k.initiator(MeshE2eMode::PqAccept);
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&pq));
    let peek = async {
        let mut len = [0u8; 2];
        ra.0.read_exact(&mut len).await.unwrap();
        u16::from_be_bytes(len) as usize
    };
    tokio::select! {
        n = peek => assert_eq!(n, 96),
        _ = i => panic!("the initiator cannot finish without an answer"),
    }
    // ct-e2e/1: the preamble frame, then message 1.
    let (mut ia, mut ra) = link();
    let pq = k.initiator(MeshE2eMode::PqRequired);
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&pq));
    let peek = async {
        let mut head = [0u8; 2 + 5 + 2];
        ra.0.read_exact(&mut head).await.unwrap();
        head
    };
    tokio::select! {
        head = peek => {
            assert_eq!(&head[..2], &[0, 5]);
            assert_eq!(&head[2..7], &PREAMBLE);
            assert_eq!(u16::from_be_bytes([head[7], head[8]]) as usize, MESSAGE1_MIN_LEN, "empty offer");
        }
        _ = i => panic!("the initiator cannot finish without an answer"),
    }
}

// ---------------------------------------------------------------------------------------
// Pinned keys, key confirmation, deadlines
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_wrong_pin_on_either_end_gives_no_session() {
    let k = keys();
    let required = MeshE2eMode::PqRequired;

    // The responder pins another ML-KEM key for the initiator: the initiator cannot read
    // message 2, and the responder never sees a confirmation.
    let mut r = k.responder(required);
    r.peer_mlkem = k.other_mlkem.public();
    let (i, r, ..) = handshake(&k, Some(&k.initiator(required)), Some(&r)).await;
    assert!(i.is_err() && r.is_err(), "responder pins a wrong initiator ML-KEM key");

    // The initiator pins another ML-KEM key for the responder: message 1 does not decrypt.
    let mut i = k.initiator(required);
    i.peer_mlkem = k.other_mlkem.public();
    let (i, r, ..) = handshake(&k, Some(&i), Some(&k.responder(required))).await;
    assert!(i.is_err() && r.is_err(), "initiator pins a wrong responder ML-KEM key");

    // The initiator holds another ML-KEM key than the one the responder pinned.
    let mut i = k.initiator(required);
    i.own_mlkem = &k.other_mlkem;
    let (i, r, ..) = handshake(&k, Some(&i), Some(&k.responder(required))).await;
    assert!(i.is_err() && r.is_err(), "initiator holds a key the responder did not pin");

    // The two ends disagree on the binding.
    let mut i = k.initiator(required);
    i.binding = [0x78; 32];
    let (i, r, ..) = handshake(&k, Some(&i), Some(&k.responder(required))).await;
    assert!(i.is_err() && r.is_err(), "different binding");
}

/// The responder expects another member than the one that calls: it sends nothing at all --
/// no message 2, no encapsulation an attacker could use. (The expected member's keys are part
/// of the context id, so message 1 does not even decrypt.)
#[tokio::test]
async fn an_unexpected_member_gets_no_byte_back_under_ct_e2e1() {
    let k = keys();
    let ipq = k.initiator(MeshE2eMode::PqRequired);
    let rpq = k.responder(MeshE2eMode::PqRequired);
    let stranger = [0x99u8; 32];
    let (mut i_out_r, mut i_out_w) = tokio::io::simplex(1 << 16);
    let (mut i_in_r, mut i_in_w) = tokio::io::simplex(1 << 16);
    let (mut r_out_r, mut r_out_w) = tokio::io::simplex(1 << 16);
    let i = async {
        let res = mesh_initiate(&mut i_out_w, &mut i_in_r, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&ipq)).await;
        res.is_ok()
    };
    let r = async {
        let res =
            mesh_respond_verified(&mut r_out_w, &mut i_out_r, &R_STATIC, &stranger, SessionCaps::NONE, Some(&rpq))
                .await;
        // The responder's caller drops the stream; the initiator sees it end.
        let _ = r_out_w.shutdown().await;
        let _ = i_in_w.shutdown().await;
        res
    };
    let (i_ok, r) = within("unexpected member", async { tokio::join!(i, r) }).await;
    assert!(!i_ok, "the initiator gets no session");
    assert!(r.is_err(), "the responder gets no session");
    let mut wire = Vec::new();
    within("read answer", r_out_r.read_to_end(&mut wire)).await.unwrap();
    assert!(wire.is_empty(), "the responder wrote {} bytes to a member it did not expect", wire.len());
}

/// A recorded opening (preamble, message 1 and the confirmation of that earlier session)
/// replayed to the responder gives no session: the confirmation does not verify under the new
/// session's keys.
#[tokio::test]
async fn a_replayed_opening_gives_no_session() {
    let k = keys();
    let ipq = k.initiator(MeshE2eMode::PqRequired);
    let rpq = k.responder(MeshE2eMode::PqRequired);

    // Record what an honest initiator sends: a relay between the two ends copies every byte
    // and keeps the initiator's.
    let opening_len = 2 + 5 + 2 + MESSAGE1_MIN_LEN + 2 + CONFIRMATION_LEN;
    let (mut i_out_r, mut i_out_w) = tokio::io::simplex(1 << 16);
    let (mut i_in_r, mut i_in_w) = tokio::io::simplex(1 << 16);
    let (mut r_out_r, mut r_out_w) = tokio::io::simplex(1 << 16);
    let (mut r_in_r, mut r_in_w) = tokio::io::simplex(1 << 16);
    let initiator = mesh_initiate(&mut i_out_w, &mut i_in_r, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&ipq));
    let responder =
        mesh_respond_verified(&mut r_out_w, &mut r_in_r, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq));
    let forward = async {
        let mut recorded = vec![0u8; opening_len];
        let mut got = 0;
        while got < opening_len {
            let n = i_out_r.read(&mut recorded[got..]).await.unwrap();
            assert_ne!(n, 0, "the initiator closed early");
            r_in_w.write_all(&recorded[got..got + n]).await.unwrap();
            got += n;
        }
        recorded
    };
    let backward = async {
        let mut message2 = vec![0u8; 2 + MESSAGE2_MIN_LEN];
        r_out_r.read_exact(&mut message2).await.unwrap();
        i_in_w.write_all(&message2).await.unwrap();
    };
    let (i, r, recorded, ()) =
        within("recorded run", async { tokio::join!(initiator, responder, forward, backward) }).await;
    assert_eq!(i.unwrap().suite, MeshSuite::CtE2e1);
    assert_eq!(r.unwrap().suite, MeshSuite::CtE2e1);
    assert_eq!(recorded.len(), opening_len);

    // Replay it, complete, to a fresh responder.
    let (mut attacker, responder_side) = tokio::io::duplex(1 << 16);
    let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
    attacker.write_all(&recorded).await.unwrap();
    let res = within(
        "replay",
        mesh_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq)),
    )
    .await;
    let err = res.unwrap_err();
    assert!(err.to_string().contains("did not confirm"), "{err}");
    // The responder did answer message 1 (it cannot know yet), but with nothing after it.
    drop((r_send, r_recv));
    let mut wire = Vec::new();
    within("read answer", attacker.read_to_end(&mut wire)).await.unwrap();
    assert_eq!(wire.len(), 2 + MESSAGE2_MIN_LEN, "message 2 and no transport record");
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_does_not_hold_a_responder() {
    let k = keys();
    let rpq = k.responder(MeshE2eMode::PqRequired);

    // A preamble length and then nothing.
    let (mut peer, responder_side) = tokio::io::duplex(1 << 16);
    let (mut r_recv, mut r_send) = tokio::io::split(responder_side);
    peer.write_all(&[0, 5]).await.unwrap();
    let err = mesh_respond_verified(&mut r_send, &mut r_recv, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");

    // A complete opening and then no confirmation.
    let ipq = k.initiator(MeshE2eMode::PqRequired);
    let (mut ia, mut ra) = link();
    // The initiator's bytes reach the responder, but the responder's answer never reaches the
    // initiator, so it never confirms.
    let (mut never_fed, _keep_open) = tokio::io::simplex(64);
    let stalled = async {
        let _ = mesh_initiate(&mut ia.1, &mut never_fed, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&ipq)).await;
    };
    let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq));
    tokio::select! {
        res = r => {
            let err = res.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
        }
        _ = stalled => panic!("the initiator cannot finish without message 2"),
    }
}

#[tokio::test]
async fn the_direct_session_runs_the_same_suite_as_the_relay_session() {
    let k = keys();
    for (mode, suite) in [(MeshE2eMode::PqRequired, MeshSuite::CtE2e1), (MeshE2eMode::PqAccept, MeshSuite::Classic)] {
        let (ia, ra) = link();
        let (ipq, rpq) = (k.initiator(mode), k.responder(mode));
        let i = establish_direct_session(ia.1, ia.0, true, &I_STATIC, &k.r_pub, Some(&ipq));
        let r = establish_direct_session(ra.1, ra.0, false, &R_STATIC, &k.i_pub, Some(&rpq));
        let (i, r) = within("direct session", async { tokio::join!(i, r) }).await;
        let (mut it, _ir, mut iw, isuite) = i.unwrap();
        let (mut rt, mut rr, _rw, rsuite) = r.unwrap();
        assert_eq!((isuite, rsuite), (suite, suite), "{mode}");
        a2a_send(&mut iw, &mut it, b"direct").await.unwrap();
        assert_eq!(a2a_recv(&mut rr, &mut rt).await.unwrap(), b"direct");
    }
}

/// The production composition of a channel session: a `ct-e2e/1` relay session on the
/// multiplexed pump, upgraded to a `ct-e2e/1` direct session, one byte-exact application
/// stream across the cutover.
#[tokio::test]
async fn an_upgradable_session_carries_the_stream_across_the_cutover_under_ct_e2e1() {
    let k = keys();
    let mode = MeshE2eMode::PqRequired;
    let (ipq, rpq) = (k.initiator(mode), k.responder(mode));

    // Relay leg.
    let (mut ia, mut ra) = link();
    let i = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&ipq));
    let r = mesh_respond_verified(&mut ra.1, &mut ra.0, &R_STATIC, &k.i_pub, SessionCaps::NONE, Some(&rpq));
    let (i, r) = within("relay handshake", async { tokio::join!(i, r) }).await;
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!((i.suite, r.suite), (MeshSuite::CtE2e1, MeshSuite::CtE2e1));

    // Direct leg, established up front and handed to the pumps on demand.
    let (da, db) = link();
    let di = establish_direct_session(da.1, da.0, true, &I_STATIC, &k.r_pub, Some(&ipq));
    let dr = establish_direct_session(db.1, db.0, false, &R_STATIC, &k.i_pub, Some(&rpq));
    let (di, dr) = within("direct handshake", async { tokio::join!(di, dr) }).await;
    let (ini_ts, ini_dr, ini_dw, _) = di.unwrap();
    let (resp_ts, resp_dr, resp_dw, _) = dr.unwrap();

    let (ini_app, ini_test) = tokio::io::duplex(1 << 16);
    let (_ini_test_r, mut ini_feed) = tokio::io::split(ini_test);
    let (resp_app, resp_test) = tokio::io::duplex(1 << 16);
    let (mut resp_out, resp_test_w) = tokio::io::split(resp_test);
    let coord_i = UpgradeCoordinator::with_backoff(Role::Initiator, 0, 1, 100);
    let coord_r = UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100);
    const EP: &str = "203.0.113.9:7000";
    let r_pub = k.r_pub;

    let (i_ts, r_ts) = (i.transport, r.transport);
    let (ia_r, ia_w) = ia;
    let (ra_r, ra_w) = ra;
    let init_task = tokio::spawn(async move {
        run_upgradable_session_initiator_established(
            i_ts,
            ia_w,
            ia_r,
            ini_app,
            r_pub,
            coord_i,
            5,
            || async { Some(EP.to_string()) },
            move |peer: [u8; 32]| async move {
                assert_eq!(peer, r_pub, "the callback is told which peer to pin");
                Some((ini_ts, ini_dr, ini_dw))
            },
        )
        .await
    });
    let resp_task = tokio::spawn(async move {
        run_upgradable_session_responder_established(
            r_ts,
            ra_w,
            ra_r,
            resp_app,
            coord_r,
            5,
            |ep| async move { ep == EP },
            move |_ep| async move { Some((resp_ts, resp_dr, resp_dw)) },
        )
        .await
    });

    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    ini_feed.write_all(&payload).await.unwrap();
    ini_feed.flush().await.unwrap();
    ini_feed.shutdown().await.unwrap();
    let mut got = vec![0u8; payload.len()];
    within("stream across the cutover", resp_out.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, payload);
    drop(resp_test_w);
    init_task.abort();
    resp_task.abort();
}

// ---------------------------------------------------------------------------------------
// Tunnel plane
// ---------------------------------------------------------------------------------------

struct Tunnel {
    origin_mlkem: MlKemKeypair,
    client_mlkem: MlKemKeypair,
    origin: MeshPqPeer,
}

fn tunnel() -> Tunnel {
    let origin_mlkem = mlkem(10);
    let origin = MeshPqPeer::of(&R_STATIC, &origin_mlkem);
    Tunnel { origin_mlkem, client_mlkem: mlkem(11), origin }
}

fn admission(gate: &UnlimitedKemGate) -> TunnelAdmission<'_, UnlimitedKemGate> {
    TunnelAdmission { gate, source: GateKey::source(b"test"), read_timeout: Duration::from_secs(10) }
}

/// Run a tunnel handshake; the Origin holds `origin_keys` and admits `clients`.
async fn tunnel_handshake(
    t: &Tunnel,
    client_noise: &[u8; 32],
    client_mlkem: &MlKemKeypair,
    origin_keys: &[[u8; 32]],
    clients: TunnelClients<'_>,
    classic_payload: &[u8],
    accept_payload: bool,
) -> (Result<e2e::Established, E2eError>, Result<TunnelSession, E2eError>, Half, Half) {
    let (mut ca, mut oa) = link();
    let c = async {
        let res = tunnel_initiate(&mut ca.1, &mut ca.0, client_noise, client_mlkem, &t.origin, classic_payload).await;
        if res.is_err() {
            let _ = ca.1.shutdown().await;
        }
        res
    };
    let gate = UnlimitedKemGate;
    let o = async {
        let first = read_first_frame(&mut oa.0).await.unwrap();
        assert_eq!(first, FirstFrame::PqPreamble);
        let res = tunnel_respond(
            &mut oa.1,
            &mut oa.0,
            origin_keys,
            &t.origin_mlkem,
            clients,
            admission(&gate),
            |_classic| accept_payload,
        )
        .await;
        if res.is_err() {
            let _ = oa.1.shutdown().await;
        }
        res
    };
    let (c, o) = within("tunnel handshake", async { tokio::join!(c, o) }).await;
    (c, o, ca, oa)
}

#[tokio::test]
async fn a_bearer_client_gets_a_tunnel_and_its_classic_payload_arrives() {
    let t = tunnel();
    let token = direct_handshake_payload(&RoutingToken([0x5a; 32]));
    for payload in [&[][..], &token[..]] {
        let (c, o, mut ca, mut oa) =
            tunnel_handshake(&t, &I_STATIC, &t.client_mlkem, &[R_STATIC], TunnelClients::Bearer, payload, true).await;
        let (mut c, mut o) = (c.unwrap(), o.unwrap());
        assert_eq!(o.classic_payload, payload);
        assert_eq!(o.client_noise, x25519_public(&I_STATIC));
        assert_eq!(o.origin_key_index, 0);
        a2a_send(&mut ca.1, &mut c.transport, b"client to origin").await.unwrap();
        assert_eq!(a2a_recv(&mut oa.0, &mut o.transport).await.unwrap(), b"client to origin");
        a2a_send(&mut oa.1, &mut o.transport, b"origin to client").await.unwrap();
        assert_eq!(a2a_recv(&mut ca.0, &mut c.transport).await.unwrap(), b"origin to client");
    }
}

#[tokio::test]
async fn the_origin_key_the_client_pinned_is_found_among_several() {
    let t = tunnel();
    let retired = [0x55u8; 32];
    let (c, o, ..) =
        tunnel_handshake(&t, &I_STATIC, &t.client_mlkem, &[retired, R_STATIC], TunnelClients::Bearer, &[], true).await;
    assert!(c.is_ok());
    assert_eq!(o.unwrap().origin_key_index, 1);

    // None of the keys is the pinned one: no session, nothing but an error.
    let (c, o, ..) =
        tunnel_handshake(&t, &I_STATIC, &t.client_mlkem, &[retired], TunnelClients::Bearer, &[], true).await;
    assert!(c.is_err());
    assert!(matches!(o.unwrap_err(), E2eError::Noise(_)));
}

#[tokio::test]
async fn a_rejected_classic_payload_ends_the_handshake_before_message_2() {
    let t = tunnel();
    let (c, o, ..) =
        tunnel_handshake(&t, &I_STATIC, &t.client_mlkem, &[R_STATIC], TunnelClients::Bearer, &[1, 2, 3], false).await;
    assert!(matches!(o.unwrap_err(), E2eError::PeerNotAuthorized));
    // The client saw the stream end where message 2 was due.
    assert!(matches!(c.unwrap_err(), E2eError::PeerClosed));
}

#[tokio::test]
async fn pinned_clients_only_are_admitted_when_the_origin_pins() {
    let t = tunnel();
    let mut pinned = MeshPqPeers::new();
    pinned.insert(MeshPqPeer::of(&I_STATIC, &t.client_mlkem)).unwrap();

    let (c, o, ..) =
        tunnel_handshake(&t, &I_STATIC, &t.client_mlkem, &[R_STATIC], TunnelClients::Pinned(&pinned), &[], true).await;
    assert!(c.is_ok() && o.is_ok(), "the pinned client");

    // An unknown Noise key.
    let stranger = [0x66u8; 32];
    let (c, o, ..) =
        tunnel_handshake(&t, &stranger, &t.client_mlkem, &[R_STATIC], TunnelClients::Pinned(&pinned), &[], true).await;
    assert!(c.is_err());
    assert!(matches!(o.unwrap_err(), E2eError::PeerNotAuthorized), "unknown Noise key");

    // The pinned Noise key with another ML-KEM key: what an attacker who broke X25519 has.
    let forged = mlkem(12);
    let (c, o, ..) =
        tunnel_handshake(&t, &I_STATIC, &forged, &[R_STATIC], TunnelClients::Pinned(&pinned), &[], true).await;
    assert!(c.is_err());
    assert!(matches!(o.unwrap_err(), E2eError::PeerNotAuthorized), "pinned Noise key, other ML-KEM key");
}

#[tokio::test]
async fn the_gate_refuses_before_any_kem_operation_and_names_the_reason() {
    let t = tunnel();
    let gate = WindowKemGate::new(1, 1, || 0);
    for attempt in 0..2 {
        let (mut ca, mut oa) = link();
        let c = async {
            let res = tunnel_initiate(&mut ca.1, &mut ca.0, &I_STATIC, &t.client_mlkem, &t.origin, &[]).await;
            if res.is_err() {
                let _ = ca.1.shutdown().await;
            }
            res
        };
        let o = async {
            assert_eq!(read_first_frame(&mut oa.0).await.unwrap(), FirstFrame::PqPreamble);
            let admission =
                TunnelAdmission { gate: &gate, source: GateKey::source(b"one"), read_timeout: Duration::from_secs(10) };
            let res = tunnel_respond(
                &mut oa.1,
                &mut oa.0,
                &[R_STATIC],
                &t.origin_mlkem,
                TunnelClients::Bearer,
                admission,
                |_| true,
            )
            .await;
            if res.is_err() {
                let _ = oa.1.shutdown().await;
            }
            res
        };
        let (c, o) = within("gate", async { tokio::join!(c, o) }).await;
        if attempt == 0 {
            assert!(c.is_ok() && o.is_ok());
        } else {
            assert!(matches!(o.unwrap_err(), E2eError::PqRefused(PqRefusal::Busy)));
            assert!(matches!(c.unwrap_err(), E2eError::RefusedByPeer(Some(PqRefusal::Busy))));
        }
    }
}

#[tokio::test]
async fn the_first_frame_of_a_classic_tunnel_is_returned_as_read_frame_returns_it() {
    let fx = load_fixture();
    let msg1 = fixture_bytes(&fx, "hs.direct_token.msg1");
    let (mut peer, mut origin) = tokio::io::duplex(1 << 16);
    peer.write_all(&frame(&msg1)).await.unwrap();
    peer.write_all(&frame(&msg1)).await.unwrap();
    let first = within("first frame", read_first_frame(&mut origin)).await.unwrap();
    let again = within("read_frame", read_frame(&mut origin)).await.unwrap();
    assert_eq!(first, FirstFrame::Classic(again));

    // And the classic refusal of a pq-required Origin is the refusal frame.
    let (mut peer, mut origin) = tokio::io::duplex(1 << 16);
    let err = tunnel_refuse_classic(&mut origin).await;
    assert!(matches!(err, E2eError::PqRefused(PqRefusal::NoPreamble)));
    drop(origin);
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, frame(&e2e::refusal_frame(PqRefusal::NoPreamble)));
}

#[tokio::test]
async fn a_tunnel_and_a_channel_never_share_a_handshake() {
    // A channel initiator against a tunnel responder with the very same keys: the context ids
    // differ, so message 1 does not decrypt.
    let k = keys();
    let (mut ia, mut oa) = link();
    let ipq = k.initiator(MeshE2eMode::PqRequired);
    let i = async {
        let res = mesh_initiate(&mut ia.1, &mut ia.0, &I_STATIC, &k.r_pub, SessionCaps::NONE, Some(&ipq)).await;
        let _ = ia.1.shutdown().await;
        res
    };
    let gate = UnlimitedKemGate;
    let o = async {
        assert_eq!(read_first_frame(&mut oa.0).await.unwrap(), FirstFrame::PqPreamble);
        let res = tunnel_respond(
            &mut oa.1,
            &mut oa.0,
            &[R_STATIC],
            &k.r_mlkem,
            TunnelClients::Bearer,
            admission(&gate),
            |_| true,
        )
        .await;
        let _ = oa.1.shutdown().await;
        res
    };
    let (i, o) = within("cross plane", async { tokio::join!(i, o) }).await;
    assert!(i.is_err());
    assert!(matches!(o.unwrap_err(), E2eError::Noise(_)));
}
