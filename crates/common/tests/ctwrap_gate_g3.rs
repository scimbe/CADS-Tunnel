//! Gate G3, the key-schedule half: a relay in the path records a `ct-e2e/1` session, and an
//! oracle is handed key material afterwards.
//!
//! The production drivers (`e2e_initiate`, `e2e_respond`) run over real TCP sockets through
//! a relay that copies and records every byte in both directions. The oracle below works on
//! that recording alone. It re-implements the documented handshake from raw `snow` and the
//! ML-KEM API and is given three different sets of long-term and ephemeral secrets:
//!
//! - (a) every X25519 secret of both sides, static and ephemeral, and no ML-KEM secret:
//!       it must not open message 1, and with the responder's static ML-KEM key added (the
//!       one long-term KEM secret) it must still fail at the first transport record;
//! - (b) every ML-KEM decapsulation key (both static ones and the ephemeral one) and no
//!       X25519 secret: it must fail as well;
//! - (c) both: it must return the exact plaintext of both directions.
//!
//! (c) is what makes (a) and (b) mean something: the oracle is able to decrypt, and loses
//! that ability when either family of secrets is taken away. The canary the application
//! sends must not occur anywhere in the recording.
//!
//! This is a probe of the implementation against the recording, not a proof; the proof
//! obligations are in `formal/ct-wrap/`. The product-level half of the gate (the real
//! `ct-agent` binaries through a recording relay) is `scripts/ct-wrap-e2e/gates/g03.sh`.

use std::sync::{Arc, Mutex};

use ct_common::a2a::{a2a_recv, a2a_send};
use ct_common::channel::ChannelId;
use ct_common::ctwrap::e2e::{e2e_initiate, e2e_respond, Admission, Authorized, GateKey, UnlimitedKemGate, NOISE_PARAMS_E2E1};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CHANNEL: ChannelId = ChannelId([0x3C; 32]);
const I_NOISE: [u8; 32] = [0x31; 32];
const R_NOISE: [u8; 32] = [0x32; 32];
const I_KEM_SEED: [u8; 64] = [0x33; 64];
const R_KEM_SEED: [u8; 64] = [0x34; 64];
const I_RNG: [u8; 32] = [0x35; 32];
const R_RNG: [u8; 32] = [0x36; 32];
const CANARY_UP: &[u8] = b"CANARY-G3-UP-7f1c2a9e55d04b6f-legacy-password";
const CANARY_DOWN: &[u8] = b"CANARY-G3-DOWN-0b8e6d4c3a2f1e90-legacy-result";

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// The X25519 ephemeral secret `snow` draws from the 32-byte seed the production code hands
/// it: the first 32 bytes of the ChaCha20 stream keyed with that seed (`ctwrap::e2e`,
/// `SeededResolver`).
fn noise_ephemeral(seed: [u8; 32]) -> [u8; 32] {
    let mut e = [0u8; 32];
    ChaCha20Rng::from_seed(seed).fill_bytes(&mut e);
    e
}

/// Everything secret in the session of this test, recomputed from the two fixed generators
/// in the documented draw order.
struct Secrets {
    i_eph_x25519: [u8; 32],
    r_eph_x25519: [u8; 32],
    i_eph_kem: MlKemKeypair,
}

fn secrets() -> Secrets {
    // Initiator: 32 bytes (static encapsulation), 64 bytes (ephemeral ML-KEM seed), 32 (Noise).
    let mut g = ChaCha20Rng::from_seed(I_RNG);
    let mut skip = [0u8; 32];
    g.fill_bytes(&mut skip);
    let mut kem_seed = [0u8; 64];
    g.fill_bytes(&mut kem_seed);
    let mut noise_seed = [0u8; 32];
    g.fill_bytes(&mut noise_seed);
    // Responder: 32 bytes (Noise), drawn when it reads message 1.
    let mut g = ChaCha20Rng::from_seed(R_RNG);
    let mut r_noise_seed = [0u8; 32];
    g.fill_bytes(&mut r_noise_seed);
    Secrets {
        i_eph_x25519: noise_ephemeral(noise_seed),
        r_eph_x25519: noise_ephemeral(r_noise_seed),
        i_eph_kem: MlKemKeypair::from_seed(&kem_seed),
    }
}

// ---- the relay ------------------------------------------------------------------------

#[derive(Default)]
struct Recording {
    up: Vec<u8>,
    down: Vec<u8>,
}

async fn copy_recording(mut from: tokio::net::tcp::OwnedReadHalf, mut to: tokio::net::tcp::OwnedWriteHalf, rec: Arc<Mutex<Recording>>, up: bool) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        {
            let mut r = rec.lock().unwrap();
            if up { r.up.extend_from_slice(&buf[..n]) } else { r.down.extend_from_slice(&buf[..n]) }
        }
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// Run one session initiator -> relay -> responder and return what the relay saw.
async fn recorded_session() -> Recording {
    let responder_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let responder_addr = responder_listener.local_addr().unwrap();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let rec = Arc::new(Mutex::new(Recording::default()));

    let relay_rec = rec.clone();
    let relay = tokio::spawn(async move {
        let (client, _) = relay_listener.accept().await.unwrap();
        let server = TcpStream::connect(responder_addr).await.unwrap();
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        tokio::join!(copy_recording(cr, sw, relay_rec.clone(), true), copy_recording(sr, cw, relay_rec, false));
    });

    let responder = tokio::spawn(async move {
        let (stream, _) = responder_listener.accept().await.unwrap();
        let (mut recv, mut send) = stream.into_split();
        let kem = MlKemKeypair::from_seed(&R_KEM_SEED);
        let member_kem = MlKemKeypair::from_seed(&I_KEM_SEED).public().clone();
        let gate = UnlimitedKemGate;
        let mut g = ChaCha20Rng::from_seed(R_RNG);
        let mut session = e2e_respond(
            &mut send,
            &mut recv,
            &CHANNEL,
            &R_NOISE,
            &kem,
            Admission::new(&gate, GateKey::source(b"g3")),
            |peer, _offer| (peer == &x25519_public(&I_NOISE)).then(|| Authorized { peer_mlkem: member_kem, answer: b"answer of the provider".to_vec() }),
            &mut g,
        )
        .await
        .expect("the responder has a session");
        let got = a2a_recv(&mut recv, &mut session.transport).await.unwrap();
        assert_eq!(got, CANARY_UP);
        a2a_send(&mut send, &mut session.transport, CANARY_DOWN).await.unwrap();
        let _ = send.shutdown().await;
    });

    let stream = TcpStream::connect(relay_addr).await.unwrap();
    let (mut recv, mut send) = stream.into_split();
    let own_kem = MlKemKeypair::from_seed(&I_KEM_SEED);
    let peer_kem = MlKemKeypair::from_seed(&R_KEM_SEED).public().clone();
    let mut g = ChaCha20Rng::from_seed(I_RNG);
    let mut session = e2e_initiate(&mut send, &mut recv, &CHANNEL, &I_NOISE, &own_kem, &x25519_public(&R_NOISE), &peer_kem, b"offer of the member", &mut g)
        .await
        .expect("the initiator has a session");
    a2a_send(&mut send, &mut session.transport, CANARY_UP).await.unwrap();
    let got = a2a_recv(&mut recv, &mut session.transport).await.unwrap();
    assert_eq!(got, CANARY_DOWN);
    let _ = send.shutdown().await;
    responder.await.unwrap();
    relay.await.unwrap();
    Arc::try_unwrap(rec).ok().unwrap().into_inner().unwrap()
}

// ---- the oracle -----------------------------------------------------------------------

/// The X25519 secrets of a session. `None` is an observer who lacks them.
struct ClassicalKeys {
    i_static: [u8; 32],
    r_static: [u8; 32],
    i_eph: [u8; 32],
    r_eph: [u8; 32],
}

/// The ML-KEM decapsulation keys of a session.
struct KemKeys<'a> {
    r_static: Option<&'a MlKemKeypair>,
    i_static: Option<&'a MlKemKeypair>,
    i_eph: Option<&'a MlKemKeypair>,
}

fn frames(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while bytes.len() >= 2 {
        let n = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        assert!(bytes.len() >= 2 + n, "the recording ends inside a frame");
        out.push(bytes[2..2 + n].to_vec());
        bytes = &bytes[2 + n..];
    }
    assert!(bytes.is_empty(), "the recording ends inside a length prefix");
    out
}

fn psk(label: &[u8], inputs: &[(&[u8; 32], &[u8], &[u8])], channel: &ChannelId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
    for (ss, _, _) in inputs {
        h.update(ss);
    }
    for (_, ct, _) in inputs {
        h.update(ct);
    }
    for (_, _, ek) in inputs {
        h.update(ek);
    }
    h.update(channel.0);
    h.finalize().into()
}

/// What the oracle recovered: the plaintext records of both directions after the handshake.
#[derive(Debug, PartialEq)]
struct Plain {
    payload1: Vec<u8>,
    payload2: Vec<u8>,
    up: Vec<Vec<u8>>,
    down: Vec<Vec<u8>>,
}

/// Where the oracle gave up.
#[derive(Debug, PartialEq)]
enum Stuck {
    Message1,
    Message2,
    Transport,
}

/// Decrypt a recorded session with the given secrets. Public values (the channel id, both
/// static public keys of the responder, the member's public ML-KEM key from its grant) are
/// known to every observer.
fn oracle(rec: &Recording, classical: Option<&ClassicalKeys>, kem: &KemKeys<'_>) -> Result<Plain, Stuck> {
    let zero = [0u8; 32];
    let none = ClassicalKeys { i_static: [1; 32], r_static: [2; 32], i_eph: [3; 32], r_eph: [4; 32] };
    let x = classical.unwrap_or(&none);
    let r_kem_public = *MlKemKeypair::from_seed(&R_KEM_SEED).public().as_bytes();
    let i_kem_public = *MlKemKeypair::from_seed(&I_KEM_SEED).public().as_bytes();
    let r_noise_public = x25519_public(&R_NOISE);

    let up = frames(&rec.up);
    let down = frames(&rec.down);
    assert_eq!(up[0], b"CTH\x01\x01", "the first frame is the preamble");
    let (msg1, msg2) = (&up[1], &down[0]);
    let params = || NOISE_PARAMS_E2E1.parse::<snow::params::NoiseParams>().unwrap();

    // Message 1, read as the responder.
    let ct_static: [u8; MLKEM768_CT_LEN] = msg1[..MLKEM768_CT_LEN].try_into().unwrap();
    let ss_static = kem.r_static.map(|k| *k.decapsulate(&ct_static).as_bytes()).unwrap_or(zero);
    let psk0 = psk(b"ct-e2e/1 psk0", &[(&ss_static, &ct_static, &r_kem_public)], &CHANNEL);
    let mut prologue = b"CTH\x01\x01".to_vec();
    prologue.extend_from_slice(&CHANNEL.0);
    prologue.extend_from_slice(&ct_static);
    let mut as_responder = snow::Builder::new(params())
        .local_private_key(&x.r_static)
        .fixed_ephemeral_key_for_testing_only(&x.r_eph)
        .prologue(&prologue)
        .psk(0, &psk0)
        .build_responder()
        .unwrap();
    let mut inner = vec![0u8; msg1.len()];
    let n = as_responder.read_message(&msg1[MLKEM768_CT_LEN..], &mut inner).map_err(|_| Stuck::Message1)?;
    inner.truncate(n);
    let ek_eph = inner[..MLKEM768_EK_LEN].to_vec();
    let payload1 = inner[MLKEM768_EK_LEN..].to_vec();

    // Message 2, read as the initiator (whose state is rebuilt by writing message 1 again).
    let mut as_initiator = snow::Builder::new(params())
        .local_private_key(&x.i_static)
        .remote_public_key(&r_noise_public)
        .fixed_ephemeral_key_for_testing_only(&x.i_eph)
        .prologue(&prologue)
        .psk(0, &psk0)
        .build_initiator()
        .unwrap();
    let mut again = vec![0u8; msg1.len()];
    let n = as_initiator.write_message(&inner, &mut again).map_err(|_| Stuck::Message1)?;
    if again[..n] != msg1[MLKEM768_CT_LEN..] {
        return Err(Stuck::Message1);
    }
    let kem_len = 2 * MLKEM768_CT_LEN;
    let ct_eph: [u8; MLKEM768_CT_LEN] = msg2[..MLKEM768_CT_LEN].try_into().unwrap();
    let ct_init: [u8; MLKEM768_CT_LEN] = msg2[MLKEM768_CT_LEN..kem_len].try_into().unwrap();
    let ss_eph = kem.i_eph.map(|k| *k.decapsulate(&ct_eph).as_bytes()).unwrap_or(zero);
    let ss_init = kem.i_static.map(|k| *k.decapsulate(&ct_init).as_bytes()).unwrap_or(zero);
    let psk2 = psk(b"ct-e2e/1 psk2", &[(&ss_eph, &ct_eph, &ek_eph), (&ss_init, &ct_init, &i_kem_public)], &CHANNEL);
    as_initiator.set_psk(2, &psk2).unwrap();
    let mut payload2 = vec![0u8; msg2.len()];
    let n = as_initiator.read_message(&msg2[kem_len..], &mut payload2).map_err(|_| Stuck::Message2)?;
    payload2.truncate(n);
    let mut reads_down = as_initiator.into_transport_mode().map_err(|_| Stuck::Message2)?;

    // The other direction needs the responder's state: write message 2 again.
    as_responder.set_psk(2, &psk2).unwrap();
    let mut again = vec![0u8; msg2.len()];
    let n = as_responder.write_message(&payload2, &mut again).map_err(|_| Stuck::Message2)?;
    if again[..n] != msg2[kem_len..] {
        return Err(Stuck::Message2);
    }
    let mut reads_up = as_responder.into_transport_mode().map_err(|_| Stuck::Message2)?;

    let open = |state: &mut snow::TransportState, records: &[Vec<u8>]| -> Result<Vec<Vec<u8>>, Stuck> {
        records
            .iter()
            .map(|r| {
                let mut pt = vec![0u8; r.len()];
                let n = state.read_message(r, &mut pt).map_err(|_| Stuck::Transport)?;
                pt.truncate(n);
                Ok(pt)
            })
            .collect()
    };
    let up_plain = open(&mut reads_up, &up[2..])?;
    let down_plain = open(&mut reads_down, &down[1..])?;
    Ok(Plain { payload1, payload2, up: up_plain, down: down_plain })
}

fn occurs(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn g3_a_recorded_session_opens_only_with_both_key_families() {
    let rec = recorded_session().await;
    assert!(rec.up.len() > 2000 && rec.down.len() > 2000, "the relay saw the handshake");
    for canary in [CANARY_UP, CANARY_DOWN, &b"offer of the member"[..], &b"answer of the provider"[..]] {
        assert!(!occurs(&rec.up, canary) && !occurs(&rec.down, canary), "plaintext in the recording");
    }

    let s = secrets();
    let classical = ClassicalKeys { i_static: I_NOISE, r_static: R_NOISE, i_eph: s.i_eph_x25519, r_eph: s.r_eph_x25519 };
    let (r_kem, i_kem) = (MlKemKeypair::from_seed(&R_KEM_SEED), MlKemKeypair::from_seed(&I_KEM_SEED));
    let all_kem = KemKeys { r_static: Some(&r_kem), i_static: Some(&i_kem), i_eph: Some(&s.i_eph_kem) };
    let no_kem = KemKeys { r_static: None, i_static: None, i_eph: None };

    // (c) Both families: the exact plaintext. This shows the oracle can decrypt at all, and
    // that the X25519 ephemerals recomputed above are the ones the session used.
    let plain = oracle(&rec, Some(&classical), &all_kem).expect("with every secret the recording opens");
    assert_eq!(plain.payload1, b"offer of the member");
    assert_eq!(plain.payload2, b"answer of the provider");
    assert_eq!(plain.up, vec![b"ct-e2e/1 confirm".to_vec(), CANARY_UP.to_vec()]);
    assert_eq!(plain.down, vec![CANARY_DOWN.to_vec()]);

    // (a) Every X25519 secret, static and ephemeral, and no ML-KEM secret.
    assert_eq!(oracle(&rec, Some(&classical), &no_kem), Err(Stuck::Message1));
    // (a') ... plus each ML-KEM secret but one. Without the ephemeral or without the member's
    // static decapsulation key the transport keys stay out of reach; without the provider's,
    // message 1 does.
    let lacks = |r: bool, i: bool, e: bool| KemKeys { r_static: r.then_some(&r_kem), i_static: i.then_some(&i_kem), i_eph: e.then_some(&s.i_eph_kem) };
    assert_eq!(oracle(&rec, Some(&classical), &lacks(false, true, true)), Err(Stuck::Message1));
    assert_eq!(oracle(&rec, Some(&classical), &lacks(true, false, true)), Err(Stuck::Message2));
    assert_eq!(oracle(&rec, Some(&classical), &lacks(true, true, false)), Err(Stuck::Message2));
    assert_eq!(oracle(&rec, Some(&classical), &lacks(true, false, false)), Err(Stuck::Message2));

    // (b) Every ML-KEM decapsulation key and no X25519 secret.
    assert_eq!(oracle(&rec, None, &all_kem), Err(Stuck::Message1));
    // (b') ... plus each X25519 secret but one.
    for missing in 0..4 {
        let mut k = ClassicalKeys { i_static: I_NOISE, r_static: R_NOISE, i_eph: s.i_eph_x25519, r_eph: s.r_eph_x25519 };
        match missing {
            0 => k.i_static = [9; 32],
            1 => k.r_static = [9; 32],
            2 => k.i_eph = [9; 32],
            _ => k.r_eph = [9; 32],
        }
        assert!(oracle(&rec, Some(&k), &all_kem).is_err(), "X25519 secret {missing} is not needed");
    }
}
