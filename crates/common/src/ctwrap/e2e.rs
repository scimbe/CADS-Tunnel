//! Suite `ct-e2e/1`: the hybrid end-to-end handshake of a ct-wrap channel.
//!
//! `Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s` over `snow`, with both pre-shared keys taken
//! from ML-KEM-768:
//!
//! - **psk0** from an encapsulation against the responder's **static** ML-KEM key. It is mixed
//!   in before any other token, so message 1 -- the initiator's static key and its payload --
//!   is protected by X25519 (`es`) **and** ML-KEM.
//! - **psk2** from an encapsulation against an **ephemeral** ML-KEM key the initiator sends
//!   inside message 1. It is mixed in at the end of message 2, so the transport keys depend
//!   on X25519 (`ee`, `se`) **and** a fresh ML-KEM secret.
//!
//! The result is an ordinary `snow::TransportState`, so the pumps in [`crate::noise`] and
//! [`crate::delivery`] carry a ct-wrap session unchanged.
//!
//! ## Wire
//!
//! Frames are the usual 2-byte big-endian length plus body ([`crate::noise::frame`]).
//!
//! | frame | body | size without payload |
//! |---|---|---|
//! | preamble | `"CTH" ‖ version ‖ suite` | 5 |
//! | message 1 | `ct_static(1088) ‖ noise_1(ek_eph(1184) ‖ payload)` | 2368 |
//! | message 2 | `ct_eph(1088) ‖ noise_2(payload)` | 1136 |
//! | refusal (instead of message 2) | `"CTN" ‖ version ‖ reason` | 5 |
//!
//! Prologue on both sides: `preamble ‖ channel_id ‖ ct_static`. The channel id of a ct-wrap
//! channel binds the suite, the policy flags and the responder's X25519 and ML-KEM keys
//! ([`super::channel_id`]), so two ends that disagree on any of them never derive the same
//! keys.
//!
//! ```text
//! psk0 = SHA-256(len‖"ct-e2e/1 psk0" ‖ ss_static ‖ ct_static ‖ ek_static ‖ channel_id)
//! psk2 = SHA-256(len‖"ct-e2e/1 psk2" ‖ ss_eph    ‖ ct_eph    ‖ ek_eph    ‖ channel_id)
//! ```
//!
//! `ct_eph` travels outside the Noise message; it is bound to the transcript because it is an
//! input of psk2, which Noise mixes into both the chaining key and the handshake hash.
//!
//! ## No downgrade
//!
//! There is no negotiation. A ct-wrap channel has exactly this suite; this module cannot
//! build a classical state. The responder reads the preamble first and refuses
//! ([`E2eError::PqRefused`], event name `pq_refused`) before any KEM operation if it is
//! missing or names another version or suite. A classical initiator is refused the same way;
//! a classical responder cannot parse the preamble and closes, which the initiator reports
//! as [`E2eError::PeerClosed`].
//!
//! ## Load
//!
//! The responder decapsulates before the initiator is authenticated, so three things stand in
//! front of the decapsulation in [`e2e_respond`]:
//!
//! - **A read deadline.** The preamble and message 1 must arrive completely within
//!   `read_timeout` (at most [`MAX_HANDSHAKE_READ_TIMEOUT`]), or the handshake ends with
//!   [`E2eError::HandshakeTimeout`]. A stream that sends a preamble and then nothing does not
//!   hold a responder.
//! - **The gate is asked last.** [`KemGate`] is asked only after message 1 has been read
//!   completely, immediately before the decapsulation. Reading is cheap; a bare preamble, or
//!   a stream that dies half-way, consumes no quota. A refusal costs no KEM operation.
//! - **The gate is keyed.** The caller names the source of the handshake with a [`GateKey`]
//!   that is known before any KEM operation: the holder key or grant digest the edge
//!   authenticated for this stream, or the source address. [`WindowKemGate`] counts per source
//!   and keeps a global ceiling on top, so one source cannot use up the quota of the others.
//!
//! What this does not bound is the number of streams that are open at the same time, each
//! waiting for its deadline; that limit belongs to the listener that accepts the streams.
//!
//! ## Limits of the claim
//!
//! Message 1 has no forward secrecy: it is protected by the responder's two static keys.
//! Authentication of both ends rests on X25519 static keys (classical). The formal model in
//! `formal/ct-wrap/` states exactly which secrecy and agreement properties are proved.

use std::io;
use std::time::Duration;

use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::mlkem::{MlKemCiphertext, MlKemKeypair, MlKemPublicKey, MlKemSharedSecret, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use crate::channel::ChannelId;
use crate::noise::frame;

/// Human-readable suite name.
pub const SUITE_NAME: &str = "ct-e2e/1";
/// The Noise protocol name of the suite.
pub const NOISE_PARAMS_E2E1: &str = "Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s";
/// First three bytes of the preamble.
pub const PREAMBLE_MAGIC: &[u8; 3] = b"CTH";
/// Preamble format version.
pub const PREAMBLE_VERSION: u8 = 1;
/// Suite id of `ct-e2e/1` in the preamble and in the channel id.
pub const SUITE_ID_E2E1: u8 = 1;
/// The preamble of `ct-e2e/1`: `"CTH" ‖ version ‖ suite`.
pub const PREAMBLE: [u8; 5] = [b'C', b'T', b'H', PREAMBLE_VERSION, SUITE_ID_E2E1];
/// First three bytes of a refusal frame.
pub const REFUSAL_MAGIC: &[u8; 3] = b"CTN";

/// Noise overhead of message 1: `e(32) ‖ enc(s)(32+16) ‖ tag(16)`.
const NOISE1_OVERHEAD: usize = 32 + 48 + 16;
/// Noise overhead of message 2: `e(32) ‖ tag(16)`.
const NOISE2_OVERHEAD: usize = 32 + 16;
/// Message 1 without payload.
pub const MESSAGE1_MIN_LEN: usize = MLKEM768_CT_LEN + NOISE1_OVERHEAD + MLKEM768_EK_LEN;
/// Message 2 without payload.
pub const MESSAGE2_MIN_LEN: usize = MLKEM768_CT_LEN + NOISE2_OVERHEAD;
/// Largest payload message 1 can carry (one frame is at most 65535 bytes).
pub const MESSAGE1_MAX_PAYLOAD: usize = u16::MAX as usize - MESSAGE1_MIN_LEN;
/// Largest payload message 2 can carry.
pub const MESSAGE2_MAX_PAYLOAD: usize = u16::MAX as usize - MESSAGE2_MIN_LEN;

/// Why a responder refused to start the hybrid handshake. Sent to the initiator in a refusal
/// frame and reported locally as the event `pq_refused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PqRefusal {
    /// The first frame was not a preamble (a classical peer, or garbage).
    NoPreamble = 1,
    /// The preamble names a format version this end does not speak.
    UnsupportedVersion = 2,
    /// The preamble names a suite this channel does not use.
    UnsupportedSuite = 3,
    /// The KEM gate refused: too many handshakes.
    Busy = 4,
}

impl PqRefusal {
    /// Parse the reason byte of a refusal frame.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(PqRefusal::NoPreamble),
            2 => Some(PqRefusal::UnsupportedVersion),
            3 => Some(PqRefusal::UnsupportedSuite),
            4 => Some(PqRefusal::Busy),
            _ => None,
        }
    }

    /// Stable label for logs and events.
    pub fn label(self) -> &'static str {
        match self {
            PqRefusal::NoPreamble => "no-preamble",
            PqRefusal::UnsupportedVersion => "unsupported-version",
            PqRefusal::UnsupportedSuite => "unsupported-suite",
            PqRefusal::Busy => "busy",
        }
    }
}

/// Why a `ct-e2e/1` handshake did not produce a session.
#[derive(Debug)]
pub enum E2eError {
    /// This end (the responder) refused before any KEM operation. Event name `pq_refused`.
    PqRefused(PqRefusal),
    /// The peer answered with a refusal frame. Unauthenticated: a hint for the operator, not
    /// something to act on automatically.
    RefusedByPeer(Option<PqRefusal>),
    /// The peer closed the stream instead of answering. Seen when the peer does not speak
    /// `ct-e2e/1` at all.
    PeerClosed,
    /// A handshake message had an impossible length or content.
    Format(&'static str),
    /// The peer's ephemeral ML-KEM key failed validation.
    Kem,
    /// The Noise handshake failed: wrong keys, wrong channel, wrong suite, or tampering.
    Noise(snow::Error),
    /// The responder's authorization callback rejected the initiator's static key.
    PeerNotAuthorized,
    /// The preamble and message 1 did not arrive completely within the read deadline.
    HandshakeTimeout,
    /// The underlying stream failed.
    Io(io::Error),
}

impl E2eError {
    /// The event name a caller should emit for this error, if it is a refusal.
    pub fn event_name(&self) -> Option<&'static str> {
        match self {
            E2eError::PqRefused(_) => Some("pq_refused"),
            E2eError::RefusedByPeer(_) | E2eError::PeerClosed => Some("pq_refused_by_peer"),
            _ => None,
        }
    }
}

impl std::fmt::Display for E2eError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            E2eError::PqRefused(r) => write!(f, "pq_refused: {} (suite {SUITE_NAME} required)", r.label()),
            E2eError::RefusedByPeer(Some(r)) => write!(f, "peer refused the {SUITE_NAME} handshake: {}", r.label()),
            E2eError::RefusedByPeer(None) => write!(f, "peer refused the {SUITE_NAME} handshake"),
            E2eError::PeerClosed => write!(f, "peer closed the stream; it does not speak {SUITE_NAME}"),
            E2eError::Format(what) => write!(f, "{SUITE_NAME} handshake message malformed: {what}"),
            E2eError::Kem => write!(f, "{SUITE_NAME}: peer's ML-KEM key is invalid"),
            E2eError::Noise(e) => write!(f, "{SUITE_NAME} handshake failed: {e}"),
            E2eError::PeerNotAuthorized => write!(f, "{SUITE_NAME}: peer's static key is not authorized"),
            E2eError::HandshakeTimeout => {
                write!(f, "{SUITE_NAME}: preamble and message 1 did not arrive within the read deadline")
            }
            E2eError::Io(e) => write!(f, "{SUITE_NAME} handshake i/o: {e}"),
        }
    }
}

impl std::error::Error for E2eError {}

impl From<io::Error> for E2eError {
    fn from(e: io::Error) -> Self {
        E2eError::Io(e)
    }
}

impl From<snow::Error> for E2eError {
    fn from(e: snow::Error) -> Self {
        E2eError::Noise(e)
    }
}

impl From<E2eError> for io::Error {
    fn from(e: E2eError) -> Self {
        match e {
            E2eError::Io(e) => e,
            E2eError::HandshakeTimeout => io::Error::new(io::ErrorKind::TimedOut, e.to_string()),
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}

/// Check a preamble frame body.
pub fn check_preamble(body: &[u8]) -> Result<(), PqRefusal> {
    if body.len() != PREAMBLE.len() || &body[..3] != PREAMBLE_MAGIC {
        return Err(PqRefusal::NoPreamble);
    }
    if body[3] != PREAMBLE_VERSION {
        return Err(PqRefusal::UnsupportedVersion);
    }
    if body[4] != SUITE_ID_E2E1 {
        return Err(PqRefusal::UnsupportedSuite);
    }
    Ok(())
}

/// The body of a refusal frame.
pub fn refusal_frame(reason: PqRefusal) -> [u8; 5] {
    [REFUSAL_MAGIC[0], REFUSAL_MAGIC[1], REFUSAL_MAGIC[2], PREAMBLE_VERSION, reason as u8]
}

/// Parse a frame received where message 2 was expected: `Some(reason)` if it is a refusal.
/// A refusal is 5 bytes and message 2 at least [`MESSAGE2_MIN_LEN`], so the two never collide.
pub fn parse_refusal(body: &[u8]) -> Option<Option<PqRefusal>> {
    if body.len() == 5 && &body[..3] == REFUSAL_MAGIC {
        return Some(PqRefusal::from_byte(body[4]));
    }
    None
}

/// The Noise prologue of both ends: `preamble ‖ channel_id ‖ ct_static`.
pub fn prologue(channel: &ChannelId, ct_static: &MlKemCiphertext) -> Vec<u8> {
    let mut p = Vec::with_capacity(PREAMBLE.len() + 32 + MLKEM768_CT_LEN);
    p.extend_from_slice(&PREAMBLE);
    p.extend_from_slice(&channel.0);
    p.extend_from_slice(ct_static);
    p
}

/// Derive a Noise PSK from an ML-KEM shared secret and everything that identifies the
/// encapsulation. All inputs have fixed lengths, so the concatenation is unambiguous.
fn derive_psk(
    label: &[u8],
    ss: &MlKemSharedSecret,
    ct: &MlKemCiphertext,
    ek: &[u8; MLKEM768_EK_LEN],
    channel: &ChannelId,
) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
    h.update(ss.as_bytes());
    h.update(ct);
    h.update(ek);
    h.update(channel.0);
    Zeroizing::new(h.finalize().into())
}

const PSK0_LABEL: &[u8] = b"ct-e2e/1 psk0";
const PSK2_LABEL: &[u8] = b"ct-e2e/1 psk2";

/// The random source handed to `snow` for its ephemeral X25519 key.
struct HandshakeRng(ChaCha20Rng);

impl RngCore for HandshakeRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for HandshakeRng {}
impl snow::types::Random for HandshakeRng {}

/// `snow`'s default primitives with the random source replaced by a ChaCha20 stream keyed
/// with 32 bytes from the caller's generator. In production the caller's generator is the
/// operating system's; in the interoperability vectors it is a fixed seed. One code path
/// serves both, so what the vectors pin is what runs.
struct SeededResolver {
    seed: Zeroizing<[u8; 32]>,
}

impl CryptoResolver for SeededResolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        Some(Box::new(HandshakeRng(ChaCha20Rng::from_seed(*self.seed))))
    }
    fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
        DefaultResolver.resolve_dh(choice)
    }
    fn resolve_hash(&self, choice: &snow::params::HashChoice) -> Option<Box<dyn snow::types::Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &snow::params::CipherChoice) -> Option<Box<dyn snow::types::Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

fn builder<'a, R: RngCore + CryptoRng>(rng: &mut R) -> snow::Builder<'a> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let params: snow::params::NoiseParams = NOISE_PARAMS_E2E1.parse().expect("valid noise params");
    snow::Builder::with_resolver(params, Box::new(SeededResolver { seed }))
}

/// An established `ct-e2e/1` session.
pub struct Established {
    /// The transport state; feed it to the pumps in [`crate::noise`] / [`crate::delivery`].
    pub transport: TransportState,
    /// The Noise handshake hash: a channel binding unique to this session.
    pub handshake_hash: [u8; 32],
    /// The peer's X25519 static key as proved in the handshake.
    pub peer_static: [u8; 32],
    /// The payload the peer sent in its handshake message.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Established {{ peer_static: {}.., .. }}", crate::hex::encode(&self.peer_static[..8]))
    }
}

/// Initiator state between message 1 and message 2.
pub struct Initiator {
    hs: snow::HandshakeState,
    channel: ChannelId,
    eph: MlKemKeypair,
}

impl Initiator {
    /// Build message 1 for `channel`.
    ///
    /// `peer_noise_public` and `peer_mlkem` are the responder's static keys, both taken from
    /// the channel's verified descriptor ([`super::channel_id::WrapChannelDescriptor`]).
    ///
    /// Randomness is drawn from `rng` in this order, which the interoperability vectors pin:
    /// 32 bytes (static encapsulation), 64 bytes (ephemeral ML-KEM seed), 32 bytes (Noise).
    pub fn start<R: RngCore + CryptoRng>(
        channel: &ChannelId,
        own_noise_private: &[u8; 32],
        peer_noise_public: &[u8; 32],
        peer_mlkem: &MlKemPublicKey,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>), E2eError> {
        if payload.len() > MESSAGE1_MAX_PAYLOAD {
            return Err(E2eError::Format("message 1 payload too large"));
        }
        let (ct_static, ss_static) = peer_mlkem.encapsulate(rng);
        let eph = MlKemKeypair::generate(rng);
        let psk0 = derive_psk(PSK0_LABEL, &ss_static, &ct_static, peer_mlkem.as_bytes(), channel);
        let prologue = prologue(channel, &ct_static);
        let mut hs = builder(rng)
            .local_private_key(own_noise_private)
            .remote_public_key(peer_noise_public)
            .prologue(&prologue)
            .psk(0, &psk0[..])
            .build_initiator()?;

        let mut inner = Vec::with_capacity(MLKEM768_EK_LEN + payload.len());
        inner.extend_from_slice(eph.public().as_bytes());
        inner.extend_from_slice(payload);
        let mut msg = vec![0u8; MLKEM768_CT_LEN + NOISE1_OVERHEAD + inner.len()];
        msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_static);
        let n = hs.write_message(&inner, &mut msg[MLKEM768_CT_LEN..])?;
        msg.truncate(MLKEM768_CT_LEN + n);
        Ok((Self { hs, channel: *channel, eph }, msg))
    }

    /// Process message 2 and finish the handshake.
    pub fn finish(mut self, message2: &[u8]) -> Result<Established, E2eError> {
        if message2.len() < MESSAGE2_MIN_LEN {
            return Err(E2eError::Format("message 2 too short"));
        }
        let ct_eph: MlKemCiphertext = message2[..MLKEM768_CT_LEN].try_into().expect("length checked");
        let ss_eph = self.eph.decapsulate(&ct_eph);
        let psk2 = derive_psk(PSK2_LABEL, &ss_eph, &ct_eph, self.eph.public().as_bytes(), &self.channel);
        self.hs.set_psk(2, &psk2[..])?;
        let mut payload = vec![0u8; message2.len()];
        let n = self.hs.read_message(&message2[MLKEM768_CT_LEN..], &mut payload)?;
        payload.truncate(n);
        finish(self.hs, payload)
    }
}

/// Responder state between message 1 and message 2.
pub struct Responder {
    hs: snow::HandshakeState,
    channel: ChannelId,
    peer_ephemeral: MlKemPublicKey,
    peer_static: [u8; 32],
}

impl Responder {
    /// Process message 1. Returns the state and the initiator's payload.
    ///
    /// The caller has already checked the preamble ([`check_preamble`]) and asked its
    /// [`KemGate`]; this function performs the static decapsulation.
    pub fn read_message1<R: RngCore + CryptoRng>(
        channel: &ChannelId,
        own_noise_private: &[u8; 32],
        own_mlkem: &MlKemKeypair,
        message1: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>), E2eError> {
        if message1.len() < MESSAGE1_MIN_LEN {
            return Err(E2eError::Format("message 1 too short"));
        }
        let ct_static: MlKemCiphertext = message1[..MLKEM768_CT_LEN].try_into().expect("length checked");
        let ss_static = own_mlkem.decapsulate(&ct_static);
        let psk0 = derive_psk(PSK0_LABEL, &ss_static, &ct_static, own_mlkem.public().as_bytes(), channel);
        let prologue = prologue(channel, &ct_static);
        let mut hs = builder(rng)
            .local_private_key(own_noise_private)
            .prologue(&prologue)
            .psk(0, &psk0[..])
            .build_responder()?;
        let mut inner = vec![0u8; message1.len()];
        let n = hs.read_message(&message1[MLKEM768_CT_LEN..], &mut inner)?;
        inner.truncate(n);
        if inner.len() < MLKEM768_EK_LEN {
            return Err(E2eError::Format("message 1 carries no ephemeral ML-KEM key"));
        }
        let peer_ephemeral = MlKemPublicKey::from_bytes(&inner[..MLKEM768_EK_LEN]).map_err(|_| E2eError::Kem)?;
        let peer_static: [u8; 32] = hs
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or(E2eError::Format("no remote static key after message 1"))?;
        let payload = inner[MLKEM768_EK_LEN..].to_vec();
        Ok((Self { hs, channel: *channel, peer_ephemeral, peer_static }, payload))
    }

    /// The initiator's X25519 static key, proved by message 1. Check it against the channel's
    /// members before answering.
    pub fn peer_static(&self) -> &[u8; 32] {
        &self.peer_static
    }

    /// Build message 2 and finish the handshake.
    pub fn write_message2<R: RngCore + CryptoRng>(
        mut self,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, Established), E2eError> {
        if payload.len() > MESSAGE2_MAX_PAYLOAD {
            return Err(E2eError::Format("message 2 payload too large"));
        }
        let (ct_eph, ss_eph) = self.peer_ephemeral.encapsulate(rng);
        let psk2 = derive_psk(PSK2_LABEL, &ss_eph, &ct_eph, self.peer_ephemeral.as_bytes(), &self.channel);
        self.hs.set_psk(2, &psk2[..])?;
        let mut msg = vec![0u8; MLKEM768_CT_LEN + NOISE2_OVERHEAD + payload.len()];
        msg[..MLKEM768_CT_LEN].copy_from_slice(&ct_eph);
        let n = self.hs.write_message(payload, &mut msg[MLKEM768_CT_LEN..])?;
        msg.truncate(MLKEM768_CT_LEN + n);
        let established = finish(self.hs, Vec::new())?;
        Ok((msg, established))
    }
}

fn finish(hs: snow::HandshakeState, payload: Vec<u8>) -> Result<Established, E2eError> {
    let handshake_hash: [u8; 32] =
        hs.get_handshake_hash().try_into().map_err(|_| E2eError::Format("handshake hash is not 32 bytes"))?;
    let peer_static: [u8; 32] = hs
        .get_remote_static()
        .and_then(|k| k.try_into().ok())
        .ok_or(E2eError::Format("no remote static key"))?;
    let transport = hs.into_transport_mode()?;
    Ok(Established { transport, handshake_hash, peer_static, payload })
}

/// Who is asking for a handshake, named by something the responder knows **before** any KEM
/// operation. The gate counts per key, so the key must not be chosen freely by the peer:
/// use what the transport below already authenticated or cannot be spoofed cheaply.
///
/// Preference, best first: the holder key the edge authenticated for this stream
/// ([`GateKey::holder`]), the digest of the grant it presented there
/// ([`GateKey::grant_digest`]), the source address of the connection ([`GateKey::source`]).
/// Never the initiator's Noise static key from message 1: it is only known after the
/// decapsulation the gate is there to protect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GateKey([u8; 32]);

impl GateKey {
    fn derive(kind: u8, bytes: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"ct-e2e/1 kem-gate");
        h.update([kind]);
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
        GateKey(h.finalize().into())
    }

    /// The Ed25519 holder key the edge authenticated for the stream (possession challenge).
    pub fn holder(holder: &[u8; 32]) -> Self {
        Self::derive(1, holder)
    }

    /// The digest of the grant the edge admitted the stream with.
    pub fn grant_digest(digest: &[u8; 32]) -> Self {
        Self::derive(2, digest)
    }

    /// A transport-level source, for example the bytes of the peer's IP address. Use the
    /// address without the port: a port is free to choose.
    pub fn source(bytes: &[u8]) -> Self {
        Self::derive(3, bytes)
    }
}

/// Admission control in front of the responder's KEM operations.
///
/// Asked once per incoming handshake, after the preamble was accepted and message 1 was read
/// completely, immediately before the decapsulation. Returning `false` refuses the handshake
/// with [`PqRefusal::Busy`]. A stream that never delivers a complete message 1 never reaches
/// the gate.
pub trait KemGate {
    /// Whether the handshake from `source` may proceed to the decapsulation.
    fn admit(&self, source: &GateKey) -> bool;
}

impl<F: Fn(&GateKey) -> bool> KemGate for F {
    fn admit(&self, source: &GateKey) -> bool {
        self(source)
    }
}

/// A [`KemGate`] that admits everything. For tests and for callers that are already behind an
/// admission check of their own (the broker path); say so at the call site.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnlimitedKemGate;

impl KemGate for UnlimitedKemGate {
    fn admit(&self, _source: &GateKey) -> bool {
        true
    }
}

struct WindowState {
    window: u64,
    total: u32,
    per_source: std::collections::HashMap<GateKey, u32>,
}

/// A fixed-window [`KemGate`] with two limits: at most `max_per_source` handshakes per window
/// from one [`GateKey`], and at most `max_total` per window for the whole listener.
///
/// The per-source limit is checked first, and a handshake refused by it does not count
/// against the total. A source that floods therefore uses up its own budget and nothing
/// else; the total is only the ceiling on the KEM work per window when many sources arrive.
/// Choose `max_per_source` well below `max_total`.
///
/// Memory is bounded: a source is recorded only when it is admitted, so the table holds at
/// most `max_total` entries, and it is emptied when the window advances.
///
/// Wall-clock-free: the caller supplies the current window index (for example
/// `now_secs / window_secs`), as with [`crate::ratelimit::KeyedRateLimiter`]. A window index
/// that goes backwards is treated as the current window, so a clock step cannot refill the
/// budgets.
pub struct WindowKemGate<C: Fn() -> u64> {
    max_per_source: u32,
    max_total: u32,
    state: std::sync::Mutex<WindowState>,
    window: C,
}

impl<C: Fn() -> u64> WindowKemGate<C> {
    /// `max_per_source` handshakes per window from one source, `max_total` per window in all;
    /// `window` returns the current window index.
    pub fn new(max_per_source: u32, max_total: u32, window: C) -> Self {
        Self {
            max_per_source,
            max_total,
            state: std::sync::Mutex::new(WindowState {
                window: 0,
                total: 0,
                per_source: std::collections::HashMap::new(),
            }),
            window,
        }
    }
}

impl<C: Fn() -> u64> KemGate for WindowKemGate<C> {
    fn admit(&self, source: &GateKey) -> bool {
        // A poisoned gate fails closed: refuse rather than admit unmetered.
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let now = (self.window)();
        if now > state.window {
            state.window = now;
            state.total = 0;
            state.per_source.clear();
        }
        let used = state.per_source.get(source).copied().unwrap_or(0);
        if used >= self.max_per_source || state.total >= self.max_total {
            return false;
        }
        state.per_source.insert(*source, used + 1);
        state.total += 1;
        true
    }
}

/// Default read deadline of [`e2e_respond`] for the preamble and message 1 together.
pub const DEFAULT_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest read deadline [`e2e_respond`] applies, whatever the caller passes.
pub const MAX_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// When a session must be rebuilt. `ct-e2e/1` has no in-band rekey: after the first limit is
/// reached the caller closes the session and runs a fresh handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyPolicy {
    /// Rebuild after this many bytes in either direction combined.
    pub max_bytes: u64,
    /// Rebuild after this long.
    pub max_age: Duration,
}

impl RekeyPolicy {
    /// The profile default: 1 GiB or 1 hour, whichever comes first.
    pub const DEFAULT: RekeyPolicy = RekeyPolicy { max_bytes: 1 << 30, max_age: Duration::from_secs(3600) };

    /// Whether a session that has carried `bytes` and lived for `age` must be rebuilt.
    pub fn must_rebuild(&self, bytes: u64, age: Duration) -> bool {
        bytes >= self.max_bytes || age >= self.max_age
    }
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Run the initiator side of `ct-e2e/1` over `(send, recv)`.
///
/// Writes the preamble and message 1, then waits for message 2. Like [`crate::a2a`], this has
/// no timeout of its own; the caller wraps it.
pub async fn e2e_initiate<W, R, G>(
    send: &mut W,
    recv: &mut R,
    channel: &ChannelId,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    peer_mlkem: &MlKemPublicKey,
    payload: &[u8],
    rng: &mut G,
) -> Result<Established, E2eError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    G: RngCore + CryptoRng,
{
    let (initiator, message1) =
        Initiator::start(channel, own_noise_private, peer_noise_public, peer_mlkem, payload, rng)?;
    let mut out = frame(&PREAMBLE);
    out.extend_from_slice(&frame(&message1));
    send.write_all(&out).await?;
    let message2 = match read_frame_or_eof(recv).await? {
        Some(m) => m,
        None => return Err(E2eError::PeerClosed),
    };
    if let Some(reason) = parse_refusal(&message2) {
        return Err(E2eError::RefusedByPeer(reason));
    }
    initiator.finish(&message2)
}

/// What stands in front of the responder's KEM operations: who is asking, the gate that
/// decides, and how long the peer may take to deliver the preamble and message 1.
pub struct Admission<'a, K: KemGate + ?Sized> {
    /// The admission control.
    pub gate: &'a K,
    /// The source of this handshake, known before any KEM operation.
    pub source: GateKey,
    /// Deadline for the preamble and message 1 together. Capped at
    /// [`MAX_HANDSHAKE_READ_TIMEOUT`]; [`DEFAULT_HANDSHAKE_READ_TIMEOUT`] is the profile value.
    pub read_timeout: Duration,
}

impl<'a, K: KemGate + ?Sized> Admission<'a, K> {
    /// `gate` for `source` with [`DEFAULT_HANDSHAKE_READ_TIMEOUT`].
    pub fn new(gate: &'a K, source: GateKey) -> Self {
        Self { gate, source, read_timeout: DEFAULT_HANDSHAKE_READ_TIMEOUT }
    }

    /// The same with another read deadline.
    pub fn with_read_timeout(mut self, read_timeout: Duration) -> Self {
        self.read_timeout = read_timeout;
        self
    }
}

/// What the responder read before the gate is asked.
enum Opening {
    Refuse(PqRefusal),
    Message1(Vec<u8>),
}

/// Read the preamble frame and the message-1 frame. No KEM operation, no gate.
async fn read_opening<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Opening, E2eError> {
    // The preamble frame has a known length. Anything else is refused without reading its
    // body, so a classical message 1 never reaches a KEM operation.
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    if u16::from_be_bytes(len) as usize != PREAMBLE.len() {
        return Ok(Opening::Refuse(PqRefusal::NoPreamble));
    }
    let mut preamble = [0u8; PREAMBLE.len()];
    recv.read_exact(&mut preamble).await?;
    if let Err(reason) = check_preamble(&preamble) {
        return Ok(Opening::Refuse(reason));
    }

    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n < MESSAGE1_MIN_LEN {
        return Err(E2eError::Format("message 1 too short"));
    }
    let mut message1 = vec![0u8; n];
    recv.read_exact(&mut message1).await?;
    Ok(Opening::Message1(message1))
}

/// Run the responder side of `ct-e2e/1` over `(send, recv)`.
///
/// Order of operations:
///
/// 1. read and check the preamble, then read message 1 completely -- both within
///    `admission.read_timeout` (capped at [`MAX_HANDSHAKE_READ_TIMEOUT`]), else
///    [`E2eError::HandshakeTimeout`];
/// 2. ask `admission.gate` for `admission.source`; a refusal is answered with
///    [`PqRefusal::Busy`] and costs no KEM operation;
/// 3. decapsulate and read message 1;
/// 4. call `authorize` with the initiator's static key and payload. `authorize` returns the
///    payload for message 2, or `None` to reject the initiator, in which case nothing is sent
///    and the result is [`E2eError::PeerNotAuthorized`]. On a ct-wrap channel `authorize`
///    checks the key with [`super::grant::authorize_handshake_peer`].
///
/// The deadline uses the tokio timer, so the caller runs inside a tokio runtime with the
/// time driver (every native listener does; the browser side only initiates).
#[allow(clippy::too_many_arguments)]
pub async fn e2e_respond<W, R, G, K, A>(
    send: &mut W,
    recv: &mut R,
    channel: &ChannelId,
    own_noise_private: &[u8; 32],
    own_mlkem: &MlKemKeypair,
    admission: Admission<'_, K>,
    authorize: A,
    rng: &mut G,
) -> Result<Established, E2eError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    G: RngCore + CryptoRng,
    K: KemGate + ?Sized,
    A: FnOnce(&[u8; 32], &[u8]) -> Option<Vec<u8>>,
{
    let limit = admission.read_timeout.min(MAX_HANDSHAKE_READ_TIMEOUT);
    let message1 = match tokio::time::timeout(limit, read_opening(recv)).await {
        Err(_elapsed) => return Err(E2eError::HandshakeTimeout),
        Ok(Err(e)) => return Err(e),
        Ok(Ok(Opening::Refuse(reason))) => return refuse(send, reason).await,
        Ok(Ok(Opening::Message1(message1))) => message1,
    };
    // Only a complete message 1 reaches the gate: the quota is spent on handshakes that would
    // otherwise cost a decapsulation, never on a bare preamble.
    if !admission.gate.admit(&admission.source) {
        return refuse(send, PqRefusal::Busy).await;
    }

    let (responder, offer) = Responder::read_message1(channel, own_noise_private, own_mlkem, &message1, rng)?;
    let peer_static = *responder.peer_static();
    let answer = authorize(&peer_static, &offer).ok_or(E2eError::PeerNotAuthorized)?;
    let (message2, mut established) = responder.write_message2(&answer, rng)?;
    send.write_all(&frame(&message2)).await?;
    established.payload = offer;
    Ok(established)
}

async fn refuse<W: AsyncWrite + Unpin>(send: &mut W, reason: PqRefusal) -> Result<Established, E2eError> {
    // Best effort: the refusal must be reported locally even if the peer is already gone.
    let _ = send.write_all(&frame(&refusal_frame(reason))).await;
    Err(E2eError::PqRefused(reason))
}

/// Read one frame; `None` if the stream ended cleanly before the first length byte.
async fn read_frame_or_eof<R: AsyncRead + Unpin>(recv: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    let mut got = 0;
    while got < 2 {
        let n = recv.read(&mut len[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n;
    }
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    recv.read_exact(&mut body).await?;
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preamble_checks_name_the_reason() {
        assert_eq!(check_preamble(&PREAMBLE), Ok(()));
        assert_eq!(check_preamble(b"CTH\x01"), Err(PqRefusal::NoPreamble));
        assert_eq!(check_preamble(b"XYZ\x01\x01"), Err(PqRefusal::NoPreamble));
        assert_eq!(check_preamble(b"CTH\x02\x01"), Err(PqRefusal::UnsupportedVersion));
        assert_eq!(check_preamble(b"CTH\x01\x02"), Err(PqRefusal::UnsupportedSuite));
        assert_eq!(check_preamble(b"CTH\x01\x00"), Err(PqRefusal::UnsupportedSuite));
    }

    #[test]
    fn refusal_frames_round_trip_and_never_look_like_message_2() {
        for r in [PqRefusal::NoPreamble, PqRefusal::UnsupportedVersion, PqRefusal::UnsupportedSuite, PqRefusal::Busy] {
            assert_eq!(parse_refusal(&refusal_frame(r)), Some(Some(r)));
        }
        assert_eq!(parse_refusal(b"CTN\x01\x09"), Some(None), "unknown reason is still a refusal");
        assert_eq!(parse_refusal(&[0u8; MESSAGE2_MIN_LEN]), None);
        assert!(MESSAGE2_MIN_LEN > 5);
    }

    #[test]
    fn sizes_match_the_measured_spike() {
        assert_eq!(MESSAGE1_MIN_LEN, 2368);
        assert_eq!(MESSAGE2_MIN_LEN, 1136);
    }

    fn key(n: u8) -> GateKey {
        GateKey::holder(&[n; 32])
    }

    #[test]
    fn the_window_gate_limits_per_source_and_recovers_in_the_next_window() {
        let window = std::sync::atomic::AtomicU64::new(7);
        let gate = WindowKemGate::new(2, 100, || window.load(std::sync::atomic::Ordering::SeqCst));
        assert!(gate.admit(&key(1)));
        assert!(gate.admit(&key(1)));
        assert!(!gate.admit(&key(1)), "third handshake of one source in the same window is refused");
        window.store(8, std::sync::atomic::Ordering::SeqCst);
        assert!(gate.admit(&key(1)), "a new window admits again");
    }

    /// Review finding (Kern, round 1): the gate was one counter for the whole listener, so
    /// one source could use up everybody's quota.
    #[test]
    fn a_flooding_source_exhausts_only_its_own_budget() {
        let gate = WindowKemGate::new(2, 10, || 1);
        let attacker = key(0xEE);
        let admitted = (0..1000).filter(|_| gate.admit(&attacker)).count();
        assert_eq!(admitted, 2, "the attacker gets its per-source budget and nothing more");
        for member in 1..=8u8 {
            assert!(gate.admit(&key(member)), "member {member} is admitted despite the flood");
        }
    }

    #[test]
    fn the_total_is_a_ceiling_over_all_sources_and_refusals_do_not_count_against_it() {
        let window = std::sync::atomic::AtomicU64::new(1);
        let gate = WindowKemGate::new(1, 3, || window.load(std::sync::atomic::Ordering::SeqCst));
        assert!(gate.admit(&key(1)));
        for _ in 0..50 {
            assert!(!gate.admit(&key(1)), "over its own budget");
        }
        assert!(gate.admit(&key(2)), "the 50 refusals above did not use up the total");
        assert!(gate.admit(&key(3)));
        assert!(!gate.admit(&key(4)), "the total of 3 is reached");
        assert!(gate.state.lock().unwrap().per_source.len() <= 3, "the table is bounded by the total");
        window.store(2, std::sync::atomic::Ordering::SeqCst);
        assert!(gate.admit(&key(4)));
        assert_eq!(gate.state.lock().unwrap().per_source.len(), 1, "the table is emptied with the window");
    }

    #[test]
    fn a_window_index_that_goes_backwards_does_not_refill_the_budgets() {
        let window = std::sync::atomic::AtomicU64::new(9);
        let gate = WindowKemGate::new(1, 10, || window.load(std::sync::atomic::Ordering::SeqCst));
        assert!(gate.admit(&key(1)));
        window.store(3, std::sync::atomic::Ordering::SeqCst);
        assert!(!gate.admit(&key(1)), "a clock step backwards is still the same window");
        window.store(9, std::sync::atomic::Ordering::SeqCst);
        assert!(!gate.admit(&key(1)));
        window.store(10, std::sync::atomic::Ordering::SeqCst);
        assert!(gate.admit(&key(1)));
    }

    #[test]
    fn gate_keys_of_different_kinds_never_collide() {
        let bytes = [7u8; 32];
        let keys = [GateKey::holder(&bytes), GateKey::grant_digest(&bytes), GateKey::source(&bytes)];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        assert_eq!(GateKey::holder(&bytes), GateKey::holder(&bytes));
        assert_ne!(GateKey::source(b"192.0.2.1"), GateKey::source(b"192.0.2.2"));
    }

    #[test]
    fn the_default_read_deadline_is_within_the_cap() {
        assert!(DEFAULT_HANDSHAKE_READ_TIMEOUT <= MAX_HANDSHAKE_READ_TIMEOUT);
        assert!(!DEFAULT_HANDSHAKE_READ_TIMEOUT.is_zero());
    }

    #[test]
    fn the_rekey_policy_trips_on_either_limit() {
        let p = RekeyPolicy::DEFAULT;
        assert!(!p.must_rebuild(0, Duration::ZERO));
        assert!(!p.must_rebuild((1 << 30) - 1, Duration::from_secs(3599)));
        assert!(p.must_rebuild(1 << 30, Duration::ZERO));
        assert!(p.must_rebuild(0, Duration::from_secs(3600)));
    }
}
