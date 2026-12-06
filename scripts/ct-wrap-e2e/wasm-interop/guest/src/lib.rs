//! The production ct-e2e/1 code (`ct_common::ctwrap`) behind a minimal C ABI, built for
//! wasm32-unknown-unknown and driven by `../host`. No logic of its own: every operation is
//! one call into ct-common.
//!
//! ABI: the host asks for an input buffer with `input(len)`, writes into it, calls `call(op)`
//! and reads `call`'s return value many bytes from `output()`. A negative return value is an
//! error (the handshake step failed).

use std::sync::Mutex;

use ct_common::channel::ChannelId;
use ct_common::ctwrap::e2e::{Established, Initiator, PendingResponder, Responder};
use ct_common::ctwrap::hybrid_sig::{mldsa_raw, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_EK_LEN};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[derive(Default)]
struct State {
    input: Vec<u8>,
    output: Vec<u8>,
    rng: Option<ChaCha20Rng>,
    initiator: Option<Initiator<'static>>,
    responder: Option<Responder>,
    pending: Option<PendingResponder>,
    session: Option<Established>,
    mldsa_sk: Option<Box<[u8; MLDSA65_SK_LEN]>>,
}

// wasm32-unknown-unknown is single-threaded; the handshake states hold no thread-bound data.
struct Shared(Mutex<Option<State>>);
unsafe impl Sync for Shared {}
unsafe impl Send for Shared {}
static STATE: Shared = Shared(Mutex::new(None));

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut guard = STATE.0.lock().unwrap();
    f(guard.get_or_insert_with(State::default))
}

#[no_mangle]
pub extern "C" fn input(len: u32) -> *mut u8 {
    with(|s| {
        s.input = vec![0u8; len as usize];
        s.input.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    with(|s| s.output.as_ptr())
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    if input.len() < N {
        return None;
    }
    let (head, rest) = input.split_at(N);
    *input = rest;
    head.try_into().ok()
}

fn mlkem_from_seed(seed: &[u8; 64]) -> &'static MlKemKeypair {
    // The initiator borrows its static key for the length of the handshake; the harness
    // instance lives for one test run.
    Box::leak(Box::new(MlKemKeypair::from_seed(seed)))
}

fn run(s: &mut State, op: u32) -> Option<Vec<u8>> {
    let input = std::mem::take(&mut s.input);
    let mut i = &input[..];
    match op {
        // initiator: start
        1 => {
            let mut rng = ChaCha20Rng::from_seed(take::<32>(&mut i)?);
            let channel = ChannelId(take::<32>(&mut i)?);
            let noise = take::<32>(&mut i)?;
            let own_mlkem = mlkem_from_seed(&take::<64>(&mut i)?);
            let peer_noise = take::<32>(&mut i)?;
            let peer_mlkem = MlKemPublicKey::from_bytes(&take::<MLKEM768_EK_LEN>(&mut i)?).ok()?;
            let (initiator, msg1) =
                Initiator::start(&channel, &noise, own_mlkem, &peer_noise, &peer_mlkem, i, &mut rng).ok()?;
            s.initiator = Some(initiator);
            Some(msg1)
        }
        // initiator: finish -> confirmation(32) | handshake hash(32) | peer static(32) | answer
        2 => {
            let (est, confirmation) = s.initiator.take()?.finish(i).ok()?;
            let mut out = confirmation;
            out.extend_from_slice(&est.handshake_hash);
            out.extend_from_slice(&est.peer_static);
            out.extend_from_slice(&est.payload);
            s.session = Some(est);
            Some(out)
        }
        // responder: read message 1 -> peer static(32) | offer
        3 => {
            let mut rng = ChaCha20Rng::from_seed(take::<32>(&mut i)?);
            let channel = ChannelId(take::<32>(&mut i)?);
            let noise = take::<32>(&mut i)?;
            let own_mlkem = MlKemKeypair::from_seed(&take::<64>(&mut i)?);
            let (responder, offer) = Responder::read_message1(&channel, &noise, &own_mlkem, i, &mut rng).ok()?;
            let mut out = responder.peer_static().to_vec();
            out.extend_from_slice(&offer);
            s.responder = Some(responder);
            s.rng = Some(rng);
            Some(out)
        }
        // responder: write message 2 (peer ML-KEM key from the grant | answer)
        4 => {
            let peer_mlkem = MlKemPublicKey::from_bytes(&take::<MLKEM768_EK_LEN>(&mut i)?).ok()?;
            let (msg2, pending) = s.responder.take()?.write_message2(&peer_mlkem, i, s.rng.as_mut()?).ok()?;
            s.pending = Some(pending);
            Some(msg2)
        }
        // responder: confirm -> handshake hash(32)
        5 => {
            let est = s.pending.take()?.confirm(i).ok()?;
            let out = est.handshake_hash.to_vec();
            s.session = Some(est);
            Some(out)
        }
        // transport: write / read one record
        6 => {
            let mut out = vec![0u8; i.len() + 16];
            let n = s.session.as_mut()?.transport.write_message(i, &mut out).ok()?;
            out.truncate(n);
            Some(out)
        }
        7 => {
            let mut out = vec![0u8; i.len()];
            let n = s.session.as_mut()?.transport.read_message(i, &mut out).ok()?;
            out.truncate(n);
            Some(out)
        }
        // In-band key renewal (ADR-0027 section 7.1): the two operations that differ from a
        // handshake that opens a session. Both take the handshake hash of the keys in use.
        // initiator: start a renewal
        21 => {
            let mut rng = ChaCha20Rng::from_seed(take::<32>(&mut i)?);
            let channel = ChannelId(take::<32>(&mut i)?);
            let noise = take::<32>(&mut i)?;
            let own_mlkem = mlkem_from_seed(&take::<64>(&mut i)?);
            let peer_noise = take::<32>(&mut i)?;
            let peer_mlkem = MlKemPublicKey::from_bytes(&take::<MLKEM768_EK_LEN>(&mut i)?).ok()?;
            let previous = take::<32>(&mut i)?;
            let (initiator, msg1) =
                Initiator::start_renewal(&channel, &noise, own_mlkem, &peer_noise, &peer_mlkem, i, &previous, &mut rng).ok()?;
            s.initiator = Some(initiator);
            Some(msg1)
        }
        // responder: read message 1 of a renewal -> peer static(32) | offer
        23 => {
            let mut rng = ChaCha20Rng::from_seed(take::<32>(&mut i)?);
            let channel = ChannelId(take::<32>(&mut i)?);
            let noise = take::<32>(&mut i)?;
            let own_mlkem = MlKemKeypair::from_seed(&take::<64>(&mut i)?);
            let previous = take::<32>(&mut i)?;
            let (responder, offer) =
                Responder::read_message1_renewal(&channel, &noise, &own_mlkem, i, &previous, &mut rng).ok()?;
            let mut out = responder.peer_static().to_vec();
            out.extend_from_slice(&offer);
            s.responder = Some(responder);
            s.rng = Some(rng);
            Some(out)
        }
        // The alternative the ADR weighs: ML-DSA-65 keygen / sign / verify.
        10 => {
            let (pk, sk) = mldsa_raw::keygen(&take::<32>(&mut i)?);
            s.mldsa_sk = Some(Box::new(**sk));
            Some(pk.to_vec())
        }
        11 => mldsa_raw::sign(s.mldsa_sk.as_ref()?, i, b"", [0u8; 32]).map(|sig| sig.to_vec()),
        12 => {
            let pk = take::<MLDSA65_PK_LEN>(&mut i)?;
            let sig = take::<MLDSA65_SIG_LEN>(&mut i)?;
            mldsa_raw::verify(&pk, i, b"", &sig).then(Vec::new)
        }
        _ => None,
    }
}

#[no_mangle]
pub extern "C" fn call(op: u32) -> i32 {
    with(|s| match run(s, op) {
        Some(out) => {
            s.output = out;
            s.output.len() as i32
        }
        None => -1,
    })
}
