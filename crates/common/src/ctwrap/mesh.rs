//! Profile `mesh-pq`: suite `ct-e2e/1` for mesh channel sessions and `ct-client` tunnels.
//!
//! The classic mesh runs `Noise_IK` in two places: between two channel members
//! ([`crate::a2a`]: the relay session, the direct session after an upgrade) and between a
//! `ct-client` and the Origin behind an agent ([`crate::noise::client_handshake_for`] /
//! [`crate::noise::origin_handshake`]). This module lets both run the hybrid suite of
//! [`super::e2e`] instead, **per mesh or channel, by configuration**, and lets old and new
//! ends coexist while a mesh is being switched over.
//!
//! Nothing here changes a classic byte. An end in mode [`MeshE2eMode::Classic`] calls the
//! classic functions directly; it does not even look at the first frame.
//!
//! ## Negotiation
//!
//! The suite is chosen by the **first frame** of the session. `ct-e2e/1` opens with the
//! 5-byte preamble frame `"CTH" ‖ version ‖ suite`; a classic `Noise_IK` message 1 is at
//! least 96 bytes. A responder that accepts both reads the 2-byte frame length and knows.
//! There is no second round trip and no in-band fallback: the initiator sends exactly one of
//! the two openings, decided by its configuration, and never retries with the other.
//!
//! | mode | as initiator sends | as responder accepts |
//! |---|---|---|
//! | `classic` | `Noise_IK` | `Noise_IK` |
//! | `pq-accept` | `Noise_IK` | `Noise_IK` and `ct-e2e/1` |
//! | `pq-prefer` | `ct-e2e/1` | `Noise_IK` and `ct-e2e/1` |
//! | `pq-required` | `ct-e2e/1` | `ct-e2e/1` only |
//!
//! Rollout of a mesh, node by node, each step safe against every neighbour that is one step
//! behind or ahead: `classic` → `pq-accept` (everywhere) → `pq-prefer` (everywhere) →
//! `pq-required` (everywhere). Rollback is the same list backwards. A `pq-prefer` or
//! `pq-required` initiator against a `classic` responder fails closed (the classic responder
//! cannot parse the preamble and closes); that is two steps apart and is an operator error,
//! not a downgrade.
//!
//! **What each mode promises.** Only `pq-required` on both ends gives the post-quantum
//! properties unconditionally. A responder in `pq-accept` or `pq-prefer` still answers a
//! classic handshake, so an attacker who can break X25519 can still talk to it classically
//! as the member whose static key he broke; a session that *did* run `ct-e2e/1` is not
//! affected by that (its keys never depended on X25519 alone). [`MeshSession::suite`] says
//! which suite a session runs, so the caller can log it.
//!
//! ## Keys
//!
//! `ct-e2e/1` needs a static ML-KEM-768 key on each end, and each end needs the other's
//! public key **before** the handshake (the initiator encapsulates against the responder's
//! key in message 1; the responder encapsulates against the initiator's key in message 2,
//! which is what authenticates the initiator without relying on X25519). In the mesh these
//! keys are pinned by configuration, next to the Noise keys the mesh pins already:
//!
//! - [`encode_key_file`] / [`decode_key_file`]: this end's ML-KEM seed, one line
//!   `ct-mesh-pq-key:v1:<hex>`;
//! - [`MeshPqPeer`]: a peer's Noise key and ML-KEM key, one line
//!   `ct-mesh-pq-peer:v1:<base32>`, with a fingerprint to compare out of band;
//! - [`MeshPqPeers`]: a file of such lines, looked up by Noise key;
//! - [`TunnelClientKey`]: the two keys of a tunnel client, from one key file.
//!
//! The descriptor is not signed. It is trusted because the operator put it into the
//! configuration of this node, exactly like the pinned Noise key of a channel peer.
//!
//! ## Binding
//!
//! The handshake is bound (Noise prologue and both PSK derivations) to a context id that
//! takes the place of the ct-wrap channel id:
//!
//! ```text
//! channel: SHA-256(len‖"ct-mesh-pq-v1" ‖ 0x01 ‖ binding ‖ noise_i ‖ ek_i ‖ noise_r ‖ ek_r)
//! tunnel:  SHA-256(len‖"ct-mesh-pq-v1" ‖ 0x02 ‖ noise_r ‖ ek_r)
//! ```
//!
//! `binding` is 32 bytes the two ends agree on out of band (the channel id where the caller
//! has it, zero otherwise). Two ends that disagree on any pinned key, on the plane or on the
//! binding derive different keys and the handshake fails.
//!
//! ## The two planes
//!
//! - **Channel** ([`mesh_initiate`], [`mesh_respond_verified`], [`establish_direct_session`]):
//!   both ends are pinned. The responder answers only the expected Noise key, encapsulates
//!   against that member's pinned ML-KEM key, and holds no session before the initiator's
//!   key confirmation ([`super::e2e`]).
//! - **Tunnel** ([`tunnel_initiate`], [`tunnel_respond`], [`read_first_frame`]): the Origin is
//!   pinned by the client (capability plus [`MeshPqPeer`]). The client is, as in the classic
//!   tunnel, whoever holds the capability: it presents its ML-KEM key inside message 1
//!   ([`TunnelClients::Bearer`]). With [`TunnelClients::Pinned`] the Origin admits only
//!   clients whose two keys it has pinned; then the client is authenticated as long as
//!   X25519 **or** ML-KEM-768 holds.

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::e2e::{
    self, Authorized, E2eError, GateKey, KemGate, PqRefusal, Responder, UnlimitedKemGate, CONFIRMATION_LEN,
    DEFAULT_HANDSHAKE_READ_TIMEOUT, MAX_HANDSHAKE_READ_TIMEOUT, MESSAGE1_MIN_LEN, PREAMBLE,
};
use super::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_EK_LEN, MLKEM768_SEED_LEN};
use super::wire::{base32_decode, base32_encode};
use crate::channel::ChannelId;
use crate::delivery::SessionCaps;
use crate::noise::frame;

/// Profile name, for logs, events and documentation.
pub const PROFILE_MESH_PQ: &str = "mesh-pq";

const CONTEXT_DOMAIN: &[u8] = b"ct-mesh-pq-v1";
const PLANE_CHANNEL: u8 = 1;
const PLANE_TUNNEL: u8 = 2;
const KEY_FILE_PREFIX: &str = "ct-mesh-pq-key:v1:";
const PEER_PREFIX: &str = "ct-mesh-pq-peer:v1:";
const FINGERPRINT_DOMAIN: &[u8] = b"ct-mesh-pq-fp-v1";

/// First byte of the message-1 payload of a tunnel handshake: the client's static ML-KEM
/// key follows (`0x50 ‖ ek(1184) ‖ classic payload`).
pub const TUNNEL_PAYLOAD_TAG: u8 = 0x50;

/// A configuration value of this profile was not usable. The text names the value kind,
/// never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshConfigError(pub String);

impl std::fmt::Display for MeshConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MeshConfigError {}

fn cfg_err<T>(msg: impl Into<String>) -> Result<T, MeshConfigError> {
    Err(MeshConfigError(msg.into()))
}

/// Which suite an end offers and accepts. See the module documentation for the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeshE2eMode {
    /// `Noise_IK` only. The default; byte-identical to a build without this module.
    Classic,
    /// Initiates `Noise_IK`; accepts `Noise_IK` and `ct-e2e/1`.
    PqAccept,
    /// Initiates `ct-e2e/1`; accepts `Noise_IK` and `ct-e2e/1`.
    PqPrefer,
    /// `ct-e2e/1` only.
    PqRequired,
}

impl MeshE2eMode {
    /// Every mode, in rollout order.
    pub const ALL: [MeshE2eMode; 4] =
        [MeshE2eMode::Classic, MeshE2eMode::PqAccept, MeshE2eMode::PqPrefer, MeshE2eMode::PqRequired];

    /// Parse a configuration value. There is no default and no alias: an unknown value is an
    /// error, so a typo can never select the classic suite silently.
    pub fn parse(s: &str) -> Result<Self, MeshConfigError> {
        match s {
            "classic" => Ok(MeshE2eMode::Classic),
            "pq-accept" => Ok(MeshE2eMode::PqAccept),
            "pq-prefer" => Ok(MeshE2eMode::PqPrefer),
            "pq-required" => Ok(MeshE2eMode::PqRequired),
            other => cfg_err(format!(
                "unknown end-to-end mode {other:?}: expected classic, pq-accept, pq-prefer or pq-required"
            )),
        }
    }

    /// The configuration value.
    pub fn as_str(self) -> &'static str {
        match self {
            MeshE2eMode::Classic => "classic",
            MeshE2eMode::PqAccept => "pq-accept",
            MeshE2eMode::PqPrefer => "pq-prefer",
            MeshE2eMode::PqRequired => "pq-required",
        }
    }

    /// Whether this end opens a session with `ct-e2e/1`.
    pub fn initiates_pq(self) -> bool {
        matches!(self, MeshE2eMode::PqPrefer | MeshE2eMode::PqRequired)
    }

    /// Whether this end answers a classic `Noise_IK` message 1.
    pub fn accepts_classic(self) -> bool {
        !matches!(self, MeshE2eMode::PqRequired)
    }

    /// Whether this end answers a `ct-e2e/1` preamble.
    pub fn accepts_pq(self) -> bool {
        !matches!(self, MeshE2eMode::Classic)
    }
}

impl std::fmt::Display for MeshE2eMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The suite a session runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeshSuite {
    /// `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
    Classic,
    /// `ct-e2e/1`.
    CtE2e1,
}

impl MeshSuite {
    /// Stable label for logs and events.
    pub fn label(self) -> &'static str {
        match self {
            MeshSuite::Classic => "noise-ik",
            MeshSuite::CtE2e1 => e2e::SUITE_NAME,
        }
    }
}

/// Encode this end's ML-KEM key for its key file: `ct-mesh-pq-key:v1:<hex seed>`. The
/// result is secret; write it with owner-only permissions.
pub fn encode_key_file(key: &MlKemKeypair) -> Result<Zeroizing<String>, MeshConfigError> {
    let Some(seed) = key.seed() else {
        return cfg_err("this ML-KEM key was not derived from a seed and cannot be stored");
    };
    let mut out = Zeroizing::new(String::with_capacity(KEY_FILE_PREFIX.len() + 2 * MLKEM768_SEED_LEN + 1));
    out.push_str(KEY_FILE_PREFIX);
    out.push_str(&crate::hex::encode(seed));
    out.push('\n');
    Ok(out)
}

/// Parse a key file written by [`encode_key_file`]. Surrounding whitespace is ignored;
/// anything else is an error.
pub fn decode_key_file(text: &str) -> Result<MlKemKeypair, MeshConfigError> {
    let Some(hex) = text.trim().strip_prefix(KEY_FILE_PREFIX) else {
        return cfg_err("not a mesh-pq key file: expected one line starting with ct-mesh-pq-key:v1:");
    };
    let seed: Option<[u8; MLKEM768_SEED_LEN]> = crate::hex::decode_array(hex);
    let Some(seed) = seed else {
        return cfg_err("mesh-pq key file: the seed is not 64 bytes of lower-case hex");
    };
    let seed = Zeroizing::new(seed);
    Ok(MlKemKeypair::from_seed(&seed))
}

/// Generate a fresh static ML-KEM-768 key from the operating system's generator.
pub fn generate_key() -> MlKemKeypair {
    MlKemKeypair::generate(&mut OsRng)
}

/// Read a key file ([`decode_key_file`]). The file content is wiped from memory after
/// parsing.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_key_file(path: &std::path::Path) -> Result<MlKemKeypair, MeshConfigError> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| MeshConfigError(format!("{}: {e}", path.display())))?,
    );
    decode_key_file(&text).map_err(|e| MeshConfigError(format!("{}: {}", path.display(), e.0)))
}

/// Write `key` to a **new** key file, readable by the owner only. An existing file is never
/// overwritten: replacing a key is a decision, not a side effect.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_new_key_file(path: &std::path::Path, key: &MlKemKeypair) -> Result<(), MeshConfigError> {
    use std::io::Write;
    let text = encode_key_file(key)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| MeshConfigError(format!("{}: {e}", path.display())))?;
    file.write_all(text.as_bytes()).map_err(|e| MeshConfigError(format!("{}: {e}", path.display())))
}

/// Read a file that holds exactly one peer descriptor ([`MeshPqPeer::decode`]).
#[cfg(not(target_arch = "wasm32"))]
pub fn read_peer_file(path: &std::path::Path) -> Result<MeshPqPeer, MeshConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| MeshConfigError(format!("{}: {e}", path.display())))?;
    MeshPqPeer::decode(text.trim()).map_err(|e| MeshConfigError(format!("{}: {}", path.display(), e.0)))
}

/// Read a peers file ([`MeshPqPeers::parse`]).
#[cfg(not(target_arch = "wasm32"))]
pub fn read_peers_file(path: &std::path::Path) -> Result<MeshPqPeers, MeshConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| MeshConfigError(format!("{}: {e}", path.display())))?;
    MeshPqPeers::parse(&text).map_err(|e| MeshConfigError(format!("{}: {}", path.display(), e.0)))
}

/// The two static public keys of a mesh end: its Noise (X25519) key and its ML-KEM-768 key.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshPqPeer {
    /// The Noise static public key: the member Noise key of a channel peer, the Origin
    /// Identity of a tunnel.
    pub noise: [u8; 32],
    /// The static ML-KEM-768 encapsulation key.
    pub mlkem: MlKemPublicKey,
}

impl MeshPqPeer {
    /// The descriptor of the end that holds `noise_private` and `mlkem`.
    pub fn of(noise_private: &[u8; 32], mlkem: &MlKemKeypair) -> Self {
        Self { noise: noise_public(noise_private), mlkem: mlkem.public().clone() }
    }

    /// `ct-mesh-pq-peer:v1:<base32(noise ‖ ek)>`.
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(32 + MLKEM768_EK_LEN);
        raw.extend_from_slice(&self.noise);
        raw.extend_from_slice(self.mlkem.as_bytes());
        format!("{PEER_PREFIX}{}", base32_encode(&raw))
    }

    /// Parse a descriptor. Strict: one encoding per descriptor, and the ML-KEM key must pass
    /// the FIPS 203 check.
    pub fn decode(s: &str) -> Result<Self, MeshConfigError> {
        let Some(body) = s.strip_prefix(PEER_PREFIX) else {
            return cfg_err("not a mesh-pq peer descriptor: expected ct-mesh-pq-peer:v1:<base32>");
        };
        if body.bytes().any(|b| b.is_ascii_uppercase()) {
            return cfg_err("mesh-pq peer descriptor: base32 must be lower case");
        }
        let Some(raw) = base32_decode(body) else {
            return cfg_err("mesh-pq peer descriptor: not canonical base32");
        };
        if raw.len() != 32 + MLKEM768_EK_LEN {
            return cfg_err("mesh-pq peer descriptor: wrong length");
        }
        let noise: [u8; 32] = raw[..32].try_into().expect("length checked");
        let Ok(mlkem) = MlKemPublicKey::from_bytes(&raw[32..]) else {
            return cfg_err("mesh-pq peer descriptor: the ML-KEM-768 key is invalid");
        };
        Ok(Self { noise, mlkem })
    }

    /// `SHA-256("ct-mesh-pq-fp-v1" ‖ noise ‖ ek)`: what two operators compare out of band.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(self.noise);
        h.update(self.mlkem.as_bytes());
        h.finalize().into()
    }

    /// The fingerprint as hex, grouped for reading aloud.
    pub fn fingerprint_display(&self) -> String {
        let hex = crate::hex::encode(&self.fingerprint()[..16]);
        hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).expect("hex is ascii")).collect::<Vec<_>>().join("-")
    }
}

impl std::fmt::Debug for MeshPqPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MeshPqPeer {{ noise: {}.., fp: {} }}", crate::hex::encode(&self.noise[..8]), self.fingerprint_display())
    }
}

/// The pinned peers of this end, by Noise key.
#[derive(Debug, Clone, Default)]
pub struct MeshPqPeers {
    by_noise: HashMap<[u8; 32], MlKemPublicKey>,
}

impl MeshPqPeers {
    /// No peers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a peers file: one descriptor per line; empty lines and lines starting with `#`
    /// are skipped. A Noise key that appears with two different ML-KEM keys is an error.
    pub fn parse(text: &str) -> Result<Self, MeshConfigError> {
        let mut peers = Self::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let peer = MeshPqPeer::decode(line).map_err(|e| MeshConfigError(format!("line {}: {}", i + 1, e.0)))?;
            peers.insert(peer).map_err(|e| MeshConfigError(format!("line {}: {}", i + 1, e.0)))?;
        }
        Ok(peers)
    }

    /// Add a peer. Adding the same descriptor twice is fine; a second ML-KEM key for a known
    /// Noise key is refused.
    pub fn insert(&mut self, peer: MeshPqPeer) -> Result<(), MeshConfigError> {
        if let Some(known) = self.by_noise.get(&peer.noise) {
            if *known != peer.mlkem {
                return cfg_err("two different ML-KEM keys are pinned for the same Noise key");
            }
            return Ok(());
        }
        self.by_noise.insert(peer.noise, peer.mlkem);
        Ok(())
    }

    /// The pinned ML-KEM key of the peer with this Noise key.
    pub fn get(&self, noise: &[u8; 32]) -> Option<&MlKemPublicKey> {
        self.by_noise.get(noise)
    }

    /// Number of pinned peers.
    pub fn len(&self) -> usize {
        self.by_noise.len()
    }

    /// Whether no peer is pinned.
    pub fn is_empty(&self) -> bool {
        self.by_noise.is_empty()
    }
}

/// What one end needs to run a channel session with one peer under this profile.
#[derive(Clone, Copy)]
pub struct MeshPq<'a> {
    /// What this end offers and accepts.
    pub mode: MeshE2eMode,
    /// This end's static ML-KEM key.
    pub own_mlkem: &'a MlKemKeypair,
    /// The peer's pinned static ML-KEM key.
    pub peer_mlkem: &'a MlKemPublicKey,
    /// 32 bytes both ends agree on out of band: the channel id where the caller has it, zero
    /// otherwise.
    pub binding: [u8; 32],
}

impl std::fmt::Debug for MeshPq<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MeshPq {{ mode: {}, .. }}", self.mode)
    }
}

/// An established mesh channel session.
pub struct MeshSession {
    /// The transport state; feed it to the pumps in [`crate::noise`] / [`crate::delivery`].
    pub transport: TransportState,
    /// The capabilities both ends agreed on ([`crate::delivery`]).
    pub caps: SessionCaps,
    /// The suite the session runs.
    pub suite: MeshSuite,
}

impl std::fmt::Debug for MeshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MeshSession {{ suite: {}, caps: {:?} }}", self.suite.label(), self.caps)
    }
}

fn noise_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn context(plane: u8, parts: &[&[u8]]) -> ChannelId {
    let mut h = Sha256::new();
    h.update((CONTEXT_DOMAIN.len() as u32).to_le_bytes());
    h.update(CONTEXT_DOMAIN);
    h.update([plane]);
    // Every part has a fixed length for its position, so the concatenation is unambiguous.
    for p in parts {
        h.update(p);
    }
    ChannelId(h.finalize().into())
}

/// The context id of a channel session (see the module documentation).
pub fn channel_context(binding: &[u8; 32], initiator: &MeshPqPeer, responder: &MeshPqPeer) -> ChannelId {
    context(
        PLANE_CHANNEL,
        &[binding, &initiator.noise, initiator.mlkem.as_bytes(), &responder.noise, responder.mlkem.as_bytes()],
    )
}

/// The context id of a tunnel session (see the module documentation).
pub fn tunnel_context(origin: &MeshPqPeer) -> ChannelId {
    context(PLANE_TUNNEL, &[&origin.noise, origin.mlkem.as_bytes()])
}

fn pq_active<'a, 'b>(pq: Option<&'b MeshPq<'a>>) -> Option<&'b MeshPq<'a>> {
    pq.filter(|p| p.mode != MeshE2eMode::Classic)
}

/// Initiator half of a mesh channel session.
///
/// With `pq` absent or in a mode that initiates classically this **is**
/// [`crate::a2a::a2a_initiate_with_caps`] -- the same call, the same bytes. Otherwise it runs
/// `ct-e2e/1` against the pinned keys and never falls back. Like the classic function it has
/// no timeout of its own; the caller wraps it.
pub async fn mesh_initiate<W, R>(
    send: &mut W,
    recv: &mut R,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    offer: SessionCaps,
    pq: Option<&MeshPq<'_>>,
) -> io::Result<MeshSession>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let Some(pq) = pq.filter(|p| p.mode.initiates_pq()) else {
        let (transport, caps) =
            crate::a2a::a2a_initiate_with_caps(send, recv, own_noise_private, peer_noise_public, offer).await?;
        return Ok(MeshSession { transport, caps, suite: MeshSuite::Classic });
    };
    let own = MeshPqPeer::of(own_noise_private, pq.own_mlkem);
    let peer = MeshPqPeer { noise: *peer_noise_public, mlkem: pq.peer_mlkem.clone() };
    let ctx = channel_context(&pq.binding, &own, &peer);
    let established = e2e::e2e_initiate(
        send,
        recv,
        &ctx,
        own_noise_private,
        pq.own_mlkem,
        peer_noise_public,
        pq.peer_mlkem,
        &offer.to_payload(),
        &mut OsRng,
    )
    .await?;
    // Intersected again here: a responder cannot switch on anything this side did not offer.
    let caps = SessionCaps::from_payload(&established.payload).map_or(SessionCaps::NONE, |a| a.intersect(offer));
    Ok(MeshSession { transport: established.transport, caps, suite: MeshSuite::CtE2e1 })
}

/// Responder half of a mesh channel session; the peer must be `expected_peer_noise_public`.
///
/// With `pq` absent or in mode `classic` this **is**
/// [`crate::a2a::a2a_respond_verified_with_caps`]. Otherwise the first frame decides: a
/// `ct-e2e/1` preamble is answered with `ct-e2e/1`; a classic message 1 is answered
/// classically if the mode still accepts it, and refused with a `pq_refused` frame if not.
///
/// The `ct-e2e/1` path asks no [`KemGate`] of its own: a channel stream reaches this function
/// only after the edge broker admitted both members with their grants. It applies the read
/// deadlines of [`super::e2e::e2e_respond`] from the moment the first frame length arrived.
pub async fn mesh_respond_verified<W, R>(
    send: &mut W,
    recv: &mut R,
    own_noise_private: &[u8; 32],
    expected_peer_noise_public: &[u8; 32],
    own_caps: SessionCaps,
    pq: Option<&MeshPq<'_>>,
) -> io::Result<MeshSession>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let Some(pq) = pq_active(pq) else {
        let (transport, caps) = crate::a2a::a2a_respond_verified_with_caps(
            send,
            recv,
            own_noise_private,
            expected_peer_noise_public,
            own_caps,
        )
        .await?;
        return Ok(MeshSession { transport, caps, suite: MeshSuite::Classic });
    };

    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    if u16::from_be_bytes(len) as usize != PREAMBLE.len() {
        if !pq.mode.accepts_classic() {
            return Err(refuse(send, PqRefusal::NoPreamble).await.into());
        }
        // A classic message 1. Hand the classic responder the stream as it was: the two
        // length bytes first, then the rest.
        let mut replay = io::Cursor::new(len).chain(&mut *recv);
        let (transport, caps) = crate::a2a::a2a_respond_verified_with_caps(
            send,
            &mut replay,
            own_noise_private,
            expected_peer_noise_public,
            own_caps,
        )
        .await?;
        return Ok(MeshSession { transport, caps, suite: MeshSuite::Classic });
    }

    let own = MeshPqPeer::of(own_noise_private, pq.own_mlkem);
    let peer = MeshPqPeer { noise: *expected_peer_noise_public, mlkem: pq.peer_mlkem.clone() };
    let ctx = channel_context(&pq.binding, &peer, &own);
    let mut agreed = SessionCaps::NONE;
    let established = respond_after_length(
        send,
        recv,
        &[(*own_noise_private, ctx)],
        pq.own_mlkem,
        &UnlimitedKemGate,
        GateKey::holder(expected_peer_noise_public),
        DEFAULT_HANDSHAKE_READ_TIMEOUT,
        |_candidate, peer_static, offer| {
            if peer_static != expected_peer_noise_public {
                return None;
            }
            agreed = SessionCaps::from_payload(offer).map_or(SessionCaps::NONE, |o| o.intersect(own_caps));
            Some(Authorized { peer_mlkem: pq.peer_mlkem.clone(), answer: agreed.to_payload() })
        },
    )
    .await?;
    Ok(MeshSession { transport: established.0.transport, caps: agreed, suite: MeshSuite::CtE2e1 })
}

/// [`crate::a2a::establish_direct_session`] under this profile: bring a freshly connected
/// direct link up as a mesh channel session and return the tuple
/// [`crate::noise::noise_pump_multiplexed`]'s late-bind one-shot consumes, plus the suite.
///
/// The direct session is a fresh handshake with the same pinned keys and the same mode as
/// the relay session, so a channel in `pq-required` never carries a byte under a classical
/// key, on either leg.
pub async fn establish_direct_session<W, R>(
    mut send: W,
    mut recv: R,
    initiator: bool,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    pq: Option<&MeshPq<'_>>,
) -> io::Result<(TransportState, R, W, MeshSuite)>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let session = if initiator {
        mesh_initiate(&mut send, &mut recv, own_noise_private, peer_noise_public, SessionCaps::NONE, pq).await?
    } else {
        mesh_respond_verified(&mut send, &mut recv, own_noise_private, peer_noise_public, SessionCaps::NONE, pq)
            .await?
    };
    Ok((session.transport, recv, send, session.suite))
}

/// The first frame of a tunnel stream, as far as it was read.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstFrame {
    /// A classic `Noise_IK` message 1, read completely: exactly what
    /// [`crate::noise::read_frame`] would have returned.
    Classic(Vec<u8>),
    /// The frame has the length of a `ct-e2e/1` preamble. Its body is still unread; continue
    /// with [`tunnel_respond`].
    PqPreamble,
}

/// Read the first frame of a tunnel stream far enough to know the suite.
///
/// Only an Origin that accepts `ct-e2e/1` calls this. One in mode `classic` keeps calling
/// [`crate::noise::read_frame`], so its behaviour does not change at all.
pub async fn read_first_frame<R: AsyncRead + Unpin>(recv: &mut R) -> io::Result<FirstFrame> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n == PREAMBLE.len() {
        return Ok(FirstFrame::PqPreamble);
    }
    let mut body = vec![0u8; n];
    recv.read_exact(&mut body).await?;
    Ok(FirstFrame::Classic(body))
}

/// Refuse a classic message 1 on a tunnel in mode `pq-required`: answer with the `pq_refused`
/// frame and return the error to report. No KEM operation, no session.
pub async fn tunnel_refuse_classic<W: AsyncWrite + Unpin>(send: &mut W) -> E2eError {
    refuse(send, PqRefusal::NoPreamble).await
}

/// Initiator half of a `ct-e2e/1` tunnel: a `ct-client` towards the Origin `origin`.
///
/// `classic_payload` is what the classic handshake would have carried in message 1 (empty on
/// the relayed path, [`crate::noise::direct_handshake_payload`] on the direct path); the
/// Origin sees it unchanged. `own_mlkem` is presented to the Origin inside message 1, which
/// is encrypted to the Origin's two static keys. No timeout of its own; the caller wraps it.
pub async fn tunnel_initiate<W, R>(
    send: &mut W,
    recv: &mut R,
    own_noise_private: &[u8; 32],
    own_mlkem: &MlKemKeypair,
    origin: &MeshPqPeer,
    classic_payload: &[u8],
) -> Result<e2e::Established, E2eError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut payload = Vec::with_capacity(1 + MLKEM768_EK_LEN + classic_payload.len());
    payload.push(TUNNEL_PAYLOAD_TAG);
    payload.extend_from_slice(own_mlkem.public().as_bytes());
    payload.extend_from_slice(classic_payload);
    e2e::e2e_initiate(
        send,
        recv,
        &tunnel_context(origin),
        own_noise_private,
        own_mlkem,
        &origin.noise,
        &origin.mlkem,
        &payload,
        &mut OsRng,
    )
    .await
}

const CLIENT_NOISE_DOMAIN: &[u8] = b"ct-mesh-pq client noise v1";

/// The two static keys of a tunnel client.
///
/// The classic `ct-client` draws a fresh Noise key per run, because the Origin does not pin
/// it. Under `ct-e2e/1` that still works ([`TunnelClientKey::generate`]). A client that an
/// Origin pins ([`TunnelClients::Pinned`]) needs keys that stay: they come from one key file
/// ([`decode_key_file`]), the Noise key derived from the ML-KEM seed, so one file is one
/// client identity.
pub struct TunnelClientKey {
    /// The Noise static private key: `SHA-256("ct-mesh-pq client noise v1" ‖ seed)`.
    pub noise_private: Zeroizing<[u8; 32]>,
    /// The static ML-KEM key.
    pub mlkem: MlKemKeypair,
}

impl TunnelClientKey {
    /// The client identity of an ML-KEM key that was derived from a seed.
    pub fn from_mlkem(mlkem: MlKemKeypair) -> Result<Self, MeshConfigError> {
        let Some(seed) = mlkem.seed() else {
            return cfg_err("a tunnel client key must be derived from a seed");
        };
        let mut h = Sha256::new();
        h.update(CLIENT_NOISE_DOMAIN);
        h.update(seed);
        let noise_private = Zeroizing::new(h.finalize().into());
        Ok(Self { noise_private, mlkem })
    }

    /// Fresh keys, for a client no Origin pins.
    pub fn generate() -> Self {
        Self::from_mlkem(generate_key()).expect("a generated key has a seed")
    }

    /// What an Origin that pins this client is given.
    pub fn descriptor(&self) -> MeshPqPeer {
        MeshPqPeer::of(&self.noise_private, &self.mlkem)
    }
}

impl std::fmt::Debug for TunnelClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TunnelClientKey {{ {:?} }}", self.descriptor())
    }
}

/// Which clients a `ct-e2e/1` tunnel responder admits.
#[derive(Debug, Clone, Copy)]
pub enum TunnelClients<'a> {
    /// Whoever completes the handshake, as in the classic tunnel: possession of the
    /// capability is the credential. The client's ML-KEM key is the one it presents.
    Bearer,
    /// Only clients whose Noise key and ML-KEM key are pinned here.
    Pinned(&'a MeshPqPeers),
}

/// An established `ct-e2e/1` tunnel on the Origin side.
pub struct TunnelSession {
    /// The transport state.
    pub transport: TransportState,
    /// The client's Noise static key, confirmed.
    pub client_noise: [u8; 32],
    /// The classic part of the client's message-1 payload (see [`tunnel_initiate`]).
    pub classic_payload: Vec<u8>,
    /// Index into `origin_noise_privates` of the Origin key the client pinned.
    pub origin_key_index: usize,
}

impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TunnelSession {{ client: {}.., .. }}", crate::hex::encode(&self.client_noise[..8]))
    }
}

/// Admission in front of a tunnel responder's KEM operations.
pub struct TunnelAdmission<'a, K: KemGate + ?Sized> {
    /// The gate; see [`super::e2e::KemGate`].
    pub gate: &'a K,
    /// Who is asking, known before any KEM operation.
    pub source: GateKey,
    /// Read deadline for the opening and again for the confirmation.
    pub read_timeout: Duration,
}

/// Responder half of a `ct-e2e/1` tunnel, called after [`read_first_frame`] returned
/// [`FirstFrame::PqPreamble`].
///
/// `origin_noise_privates` are the Origin keys this agent holds (more than one during a key
/// rotation); the one the client pinned is found by trial, as in the classic path. Every
/// failed trial costs one decapsulation; the gate is asked once, before the first.
///
/// `check_classic_payload` sees the classic part of the client's message-1 payload **before
/// message 2 is written** and may reject it (the direct-connect token check). It runs for
/// every message 1 that decrypts, including a replayed one, so it must not connect anywhere.
/// The session exists only when this function returns `Ok`: after the client's confirmation.
pub async fn tunnel_respond<W, R, K, P>(
    send: &mut W,
    recv: &mut R,
    origin_noise_privates: &[[u8; 32]],
    own_mlkem: &MlKemKeypair,
    clients: TunnelClients<'_>,
    admission: TunnelAdmission<'_, K>,
    check_classic_payload: P,
) -> Result<TunnelSession, E2eError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    K: KemGate + ?Sized,
    P: FnOnce(&[u8]) -> bool,
{
    let candidates: Vec<([u8; 32], ChannelId)> = origin_noise_privates
        .iter()
        .map(|private| (*private, tunnel_context(&MeshPqPeer::of(private, own_mlkem))))
        .collect();
    let mut classic_payload = Vec::new();
    let mut check = Some(check_classic_payload);
    let (established, origin_key_index) = respond_after_length(
        send,
        recv,
        &candidates,
        own_mlkem,
        admission.gate,
        admission.source,
        admission.read_timeout,
        |_candidate, client_noise, payload| {
            let rest = payload.strip_prefix(&[TUNNEL_PAYLOAD_TAG])?;
            if rest.len() < MLKEM768_EK_LEN {
                return None;
            }
            let (ek, classic) = rest.split_at(MLKEM768_EK_LEN);
            let presented = MlKemPublicKey::from_bytes(ek).ok()?;
            if let TunnelClients::Pinned(peers) = clients {
                if peers.get(client_noise) != Some(&presented) {
                    return None;
                }
            }
            if !(check.take()?)(classic) {
                return None;
            }
            classic_payload = classic.to_vec();
            Some(Authorized { peer_mlkem: presented, answer: Vec::new() })
        },
    )
    .await?;
    Ok(TunnelSession {
        transport: established.transport,
        client_noise: established.peer_static,
        classic_payload,
        origin_key_index,
    })
}

async fn refuse<W: AsyncWrite + Unpin>(send: &mut W, reason: PqRefusal) -> E2eError {
    // Best effort: the refusal is reported locally even if the peer is already gone.
    let _ = send.write_all(&frame(&e2e::refusal_frame(reason))).await;
    let _ = send.flush().await;
    E2eError::PqRefused(reason)
}

/// The rest of the opening after a frame length of `PREAMBLE.len()` was read: the preamble
/// body and the complete message 1. No KEM operation.
async fn read_opening_rest<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Result<Vec<u8>, PqRefusal>, E2eError> {
    let mut preamble = [0u8; PREAMBLE.len()];
    recv.read_exact(&mut preamble).await?;
    if let Err(reason) = e2e::check_preamble(&preamble) {
        return Ok(Err(reason));
    }
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n < MESSAGE1_MIN_LEN {
        return Err(E2eError::Format("message 1 too short"));
    }
    let mut message1 = vec![0u8; n];
    recv.read_exact(&mut message1).await?;
    Ok(Ok(message1))
}

async fn read_confirmation<R: AsyncRead + Unpin>(recv: &mut R) -> Result<[u8; CONFIRMATION_LEN], E2eError> {
    let eof_is_unconfirmed = |e: io::Error| match e.kind() {
        io::ErrorKind::UnexpectedEof => E2eError::NotConfirmed,
        _ => E2eError::Io(e),
    };
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await.map_err(eof_is_unconfirmed)?;
    if u16::from_be_bytes(len) as usize != CONFIRMATION_LEN {
        return Err(E2eError::NotConfirmed);
    }
    let mut record = [0u8; CONFIRMATION_LEN];
    recv.read_exact(&mut record).await.map_err(eof_is_unconfirmed)?;
    Ok(record)
}

/// The responder side of `ct-e2e/1` for a stream whose first frame length (that of a
/// preamble) has already been consumed. The same order of operations and the same deadlines
/// as [`super::e2e::e2e_respond`], which cannot be used here because it reads that length
/// itself and takes exactly one Noise key:
///
/// 1. read the preamble body and message 1 completely, within the deadline;
/// 2. ask the gate; a refusal costs no KEM operation;
/// 3. try the candidates `(noise private key, context id)` in order until message 1 decrypts;
/// 4. `authorize(candidate index, peer static key, payload)` decides and names the
///    initiator's ML-KEM key; `None` sends nothing;
/// 5. send message 2;
/// 6. read and verify the confirmation within the deadline. Only then is there a session.
#[allow(clippy::too_many_arguments)]
async fn respond_after_length<W, R, K, A>(
    send: &mut W,
    recv: &mut R,
    candidates: &[([u8; 32], ChannelId)],
    own_mlkem: &MlKemKeypair,
    gate: &K,
    source: GateKey,
    read_timeout: Duration,
    authorize: A,
) -> Result<(e2e::Established, usize), E2eError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    K: KemGate + ?Sized,
    A: FnOnce(usize, &[u8; 32], &[u8]) -> Option<Authorized>,
{
    let limit = read_timeout.min(MAX_HANDSHAKE_READ_TIMEOUT);
    let message1 = match tokio::time::timeout(limit, read_opening_rest(recv)).await {
        Err(_elapsed) => return Err(E2eError::HandshakeTimeout),
        Ok(Err(e)) => return Err(e),
        Ok(Ok(Err(reason))) => return Err(refuse(send, reason).await),
        Ok(Ok(Ok(message1))) => message1,
    };
    if !gate.admit(&source) {
        return Err(refuse(send, PqRefusal::Busy).await);
    }

    let mut found = None;
    let mut last = E2eError::Format("no origin key configured");
    for (index, (private, ctx)) in candidates.iter().enumerate() {
        match Responder::read_message1(ctx, private, own_mlkem, &message1, &mut OsRng) {
            Ok((responder, offer)) => {
                found = Some((index, responder, offer));
                break;
            }
            Err(e) => last = e,
        }
    }
    let Some((index, responder, offer)) = found else {
        return Err(last);
    };
    let peer_static = *responder.peer_static();
    let authorized = authorize(index, &peer_static, &offer).ok_or(E2eError::PeerNotAuthorized)?;
    let (message2, pending) = responder.write_message2(&authorized.peer_mlkem, &authorized.answer, &mut OsRng)?;
    send.write_all(&frame(&message2)).await?;
    send.flush().await?;

    // Up to here the peer has shown nothing a recording of an earlier message 1 does not
    // show. The session exists only once the confirmation verifies.
    let confirmation = match tokio::time::timeout(limit, read_confirmation(recv)).await {
        Err(_elapsed) => return Err(E2eError::ConfirmationTimeout),
        Ok(Err(e)) => return Err(e),
        Ok(Ok(record)) => record,
    };
    let mut established = pending.confirm(&confirmation)?;
    established.payload = offer;
    Ok((established, index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn mlkem(n: u8) -> MlKemKeypair {
        MlKemKeypair::generate(&mut rand_chacha::ChaCha20Rng::from_seed([n; 32]))
    }

    #[test]
    fn mode_parses_exactly_its_four_values() {
        for mode in MeshE2eMode::ALL {
            assert_eq!(MeshE2eMode::parse(mode.as_str()), Ok(mode));
        }
        for bad in ["", "Classic", "pq", "pq_required", "pq-required ", "required", "auto"] {
            assert!(MeshE2eMode::parse(bad).is_err(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn mode_table_is_the_documented_one() {
        use MeshE2eMode::*;
        let table = [
            (Classic, false, true, false),
            (PqAccept, false, true, true),
            (PqPrefer, true, true, true),
            (PqRequired, true, false, true),
        ];
        for (mode, initiates_pq, accepts_classic, accepts_pq) in table {
            assert_eq!(mode.initiates_pq(), initiates_pq, "{mode}");
            assert_eq!(mode.accepts_classic(), accepts_classic, "{mode}");
            assert_eq!(mode.accepts_pq(), accepts_pq, "{mode}");
        }
    }

    #[test]
    fn key_file_round_trips_and_is_strict() {
        let key = mlkem(1);
        let text = encode_key_file(&key).unwrap();
        assert!(text.starts_with("ct-mesh-pq-key:v1:"));
        let back = decode_key_file(&text).unwrap();
        assert_eq!(back.public(), key.public());
        assert!(decode_key_file("").is_err());
        assert!(decode_key_file(&text.replace("v1", "v2")).is_err());
        assert!(decode_key_file(&text.trim()[..text.trim().len() - 2]).is_err(), "short seed");
        assert!(decode_key_file(&text.to_uppercase()).is_err());
    }

    #[test]
    fn peer_descriptor_round_trips_and_is_strict() {
        let peer = MeshPqPeer { noise: [7; 32], mlkem: mlkem(2).public().clone() };
        let text = peer.encode();
        assert_eq!(MeshPqPeer::decode(&text).unwrap(), peer);
        assert!(MeshPqPeer::decode(&text[1..]).is_err());
        assert!(MeshPqPeer::decode(&format!("{text}a")).is_err());
        assert!(MeshPqPeer::decode(&text[..text.len() - 8]).is_err());
        assert!(MeshPqPeer::decode(&text.replace("ct-mesh-pq-peer:v1:", "ct-mesh-pq-peer:v2:")).is_err());
        let upper = format!("{PEER_PREFIX}{}", text[PEER_PREFIX.len()..].to_uppercase());
        assert!(MeshPqPeer::decode(&upper).is_err(), "one encoding per descriptor");
        // An ML-KEM key that fails the FIPS 203 modulus check is refused.
        let mut raw = vec![7u8; 32];
        raw.extend_from_slice(&[0xff; MLKEM768_EK_LEN]);
        assert!(MeshPqPeer::decode(&format!("{PEER_PREFIX}{}", base32_encode(&raw))).is_err());
    }

    #[test]
    fn fingerprint_depends_on_both_keys() {
        let a = MeshPqPeer { noise: [7; 32], mlkem: mlkem(2).public().clone() };
        let other_noise = MeshPqPeer { noise: [8; 32], mlkem: a.mlkem.clone() };
        let other_mlkem = MeshPqPeer { noise: [7; 32], mlkem: mlkem(3).public().clone() };
        assert_ne!(a.fingerprint(), other_noise.fingerprint());
        assert_ne!(a.fingerprint(), other_mlkem.fingerprint());
        assert_eq!(a.fingerprint_display().len(), 32 + 7);
    }

    #[test]
    fn peers_file_skips_comments_and_refuses_a_second_key() {
        let a = MeshPqPeer { noise: [7; 32], mlkem: mlkem(2).public().clone() };
        let b = MeshPqPeer { noise: [8; 32], mlkem: mlkem(3).public().clone() };
        let text = format!("# peers\n\n{}\n  {}  \n{}\n", a.encode(), b.encode(), a.encode());
        let peers = MeshPqPeers::parse(&text).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers.get(&[7; 32]), Some(&a.mlkem));
        assert_eq!(peers.get(&[9; 32]), None);
        let clash = MeshPqPeer { noise: [7; 32], mlkem: b.mlkem.clone() };
        let err = MeshPqPeers::parse(&format!("{}\n{}\n", a.encode(), clash.encode())).unwrap_err();
        assert!(err.0.starts_with("line 2:"), "{err}");
        assert!(MeshPqPeers::parse("garbage\n").unwrap_err().0.starts_with("line 1:"));
    }

    #[test]
    fn contexts_separate_planes_roles_bindings_and_keys() {
        let a = MeshPqPeer { noise: [1; 32], mlkem: mlkem(1).public().clone() };
        let b = MeshPqPeer { noise: [2; 32], mlkem: mlkem(2).public().clone() };
        let base = channel_context(&[0; 32], &a, &b);
        assert_ne!(base, channel_context(&[0; 32], &b, &a), "roles");
        assert_ne!(base, channel_context(&[1; 32], &a, &b), "binding");
        let b2 = MeshPqPeer { noise: [2; 32], mlkem: mlkem(3).public().clone() };
        assert_ne!(base, channel_context(&[0; 32], &a, &b2), "responder ML-KEM key");
        let a2 = MeshPqPeer { noise: [1; 32], mlkem: mlkem(4).public().clone() };
        assert_ne!(base, channel_context(&[0; 32], &a2, &b), "initiator ML-KEM key");
        assert_ne!(tunnel_context(&b), tunnel_context(&b2));
        assert_ne!(tunnel_context(&b), base);
    }

    /// The context id is part of what two versions have to agree on: the preimage is written
    /// out here a second time, byte by byte, so that a changed plane byte, domain or order
    /// fails here and not as a handshake that no longer decrypts between two releases.
    #[test]
    fn the_context_preimage_is_domain_plane_and_the_keys_in_this_order() {
        let a = MeshPqPeer { noise: [1; 32], mlkem: mlkem(1).public().clone() };
        let b = MeshPqPeer { noise: [2; 32], mlkem: mlkem(2).public().clone() };
        let preimage = |plane: u8, parts: &[&[u8]]| {
            let mut h = Sha256::new();
            h.update((CONTEXT_DOMAIN.len() as u32).to_le_bytes());
            h.update(CONTEXT_DOMAIN);
            h.update([plane]);
            for p in parts {
                h.update(p);
            }
            let digest: [u8; 32] = h.finalize().into();
            digest
        };
        assert_eq!(tunnel_context(&b).0, preimage(2, &[&b.noise, b.mlkem.as_bytes()]), "tunnel plane is 2");
        assert_eq!(
            channel_context(&[7; 32], &a, &b).0,
            preimage(1, &[&[7; 32], &a.noise, a.mlkem.as_bytes(), &b.noise, b.mlkem.as_bytes()]),
            "channel plane is 1"
        );
    }
}
