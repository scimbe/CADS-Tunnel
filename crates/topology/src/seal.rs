//! `ct-seal/1`: sealed objects for the signed topology (AP-12).
//!
//! Goal: a node reads only the part that concerns it, and whoever stores and relays the
//! objects (the provider, the operator of the control plane) reads none of it. A sealed object
//! is one **envelope**: the author encrypts the content once under a fresh content key,
//! wraps that key once per recipient with X25519 **and** ML-KEM-768, commits to the content
//! key in the header, and signs the whole envelope with the hybrid signature (Ed25519 and
//! ML-DSA-65) of the crate.
//!
//! No primitive is new: every piece is in the repository. **The combination is new**, though,
//! and the format has had no review of its own beyond the independent review that found the
//! issues this version fixes:
//!
//! - **Wrap.** `Noise_Npsk0_25519_ChaChaPoly_BLAKE2s` (a one-way pattern: the sender is
//!   anonymous, the recipient's static X25519 key is known) over `snow`. The PSK is SHA-256
//!   over an ML-KEM-768 shared secret (encapsulated against the recipient's static ML-KEM key),
//!   the ciphertext, the encapsulation key and a binding to header and author. This is the
//!   *idea* of `psk0` in `ct-e2e/1` ([`ct_common::ctwrap::e2e`]) -- ML-KEM secret as Noise PSK,
//!   so the wrap key depends on X25519 **and** ML-KEM -- but a different pattern (`Npsk0`, not
//!   `IKpsk0+psk2`) and a different binding, so the review of `ct-e2e/1` does not carry over.
//!   The Noise payload is the 32-byte content key.
//! - **Body.** The ChaCha20-Poly1305 of `snow`'s default resolver, keyed with the content key,
//!   nonce 0: the key is fresh per object and used for this one body only, and nothing in this
//!   crate's public API lets a caller choose it.
//! - **Key commitment.** The header carries `SHA-256("ct-seal/1 key-commitment" ‖ content key ‖
//!   the 89 header bytes before it)`. A recipient checks it after unwrapping and before it
//!   touches the body. See below for what it gives.
//! - **Author.** [`HybridSigningKey`], over the whole envelope, domain `ct-seal/1 envelope`.
//!
//! **Deviation from the plan, on purpose.** The plan asks to bind the format to the published
//! draft of a hybrid HPKE. No HPKE crate is in the repository and a new crate needs a
//! decision. The suite byte exists so the object can move to the final HPKE later.
//!
//! ## Wire (suite 1)
//!
//! ```text
//! header   "CTSL" ‖ suite(1) ‖ kind(1) ‖ bucket(1) ‖ n(2, BE) ‖ topology(32) ‖ object(32)
//!          ‖ epoch(8, BE) ‖ serial(8, BE)                                      = 89 bytes
//!          ‖ key commitment                                                    = 32 bytes
//! author   fingerprint of the author's hybrid public key                       = 32 bytes
//! entries  n × ( recipient(32) ‖ ct_mlkem(1088) ‖ noise_message(80) )           ascending by
//!          recipient fingerprint, no duplicates
//! body     ChaCha20-Poly1305( u32 len(LE) ‖ data ‖ zeros ) padded to the bucket, + 16
//! sig      hybrid signature over everything before it                          = 3374 bytes
//! ```
//!
//! The bucket byte selects 16, 64, 256 or 1024 KiB (`0..=3`) for the padded plaintext. A
//! recipient's `noise_message` is `e(32) ‖ AEAD(content_key)(48)`.
//!
//! Bound into every wrap (Noise prologue and PSK): the whole header (including the commitment)
//! and the author's fingerprint; the PSK also takes the ML-KEM secret, ciphertext and
//! encapsulation key, which fix the recipient. Bound into the body (associated data): the
//! header, the author and **all** entries. So an object, a recipient entry, a serial or an
//! epoch cannot be moved to another place without breaking both the wrap and the signature,
//! and [`open`] additionally compares the header with the [`Context`] the caller asked for.
//!
//! ## What the key commitment gives, and what it does not
//!
//! Without it, the author could wrap *different* content keys for different recipients under
//! one valid signature: one recipient opens, another finds garbage, and a ChaCha20-Poly1305
//! ciphertext can even be built that opens under two keys. With it, every recipient that
//! unwraps a content key either finds the one the author committed to, in the signed header and
//! tied to this object's context, or gets [`SealError::KeyCommitment`]. So **all recipients who
//! open an object read the same plaintext**, and the error says "the author wrapped something
//! else", which is not the error of transit damage ([`SealError::Decrypt`]) or of a foreign
//! signature ([`SealError::BadSignature`]). It does **not** make the author honest: an author
//! can still seal wrong content, or garbage entries for recipients other than you (you cannot
//! tell whether somebody else's entry opens), or leave a recipient out.
//!
//! ## Order of checks when opening
//!
//! Header and suite (cheap) → context → author → exact length → **signature** → recipient order
//! → own entry → low-order check of `e` → decapsulation → wrap → **key commitment** → body →
//! padding. The signature comes before any KEM operation, so only the expected author can make
//! a node decapsulate anything. After a valid signature the errors differ and are meant to:
//! [`SealError::Malformed`] (entries not in canonical order), [`SealError::NotARecipient`],
//! [`SealError::LowOrderKey`], [`SealError::Decrypt`] (wrap, body or padding does not open: the
//! caller learns no more than that), [`SealError::KeyCommitment`]. They are all behind the
//! author's signature, so none is an oracle for an outsider.
//!
//! ## What sealing does not hide, and does not do
//!
//! Sizes (to the bucket), the number of recipients and their key fingerprints, the author's
//! fingerprint, the topology id, the kind, epoch and serial, and the time of storage and
//! retrieval stay visible to whoever stores the object: they are in the clear because the
//! store has to route and order objects.
//!
//! **No forward secrecy, and why.** The wrap is to the recipient's *static* keys, because a
//! stored object must open later, at any time, for a recipient that is offline when it is
//! written: there is no round trip in which the recipient could contribute an ephemeral key.
//! The sender's ephemeral X25519 key `e` does not help: whoever holds the recipient's static
//! X25519 secret recomputes `es`, and whoever holds the ML-KEM secret recomputes the PSK. So an
//! envelope recorded today opens if **both** static secrets of a recipient leak later (one is
//! not enough). Removing a recipient protects only objects sealed afterwards; what they
//! read, they read. Sealing does not authenticate that the author *may* author this object
//! (the caller checks the author key against the signed chain) and does not prevent replay of
//! an old, valid object (the caller compares the serial and epoch).
//!
//! **Key hygiene.** We wipe what we own ([`Zeroizing`]): the content key, the PSK, the padded
//! plaintext, the Noise seeds, the recipient's X25519 secret ([`RecipientSecret::new`] takes it
//! by value, so no copy has to stay with the caller), and the ML-KEM secrets (in `ct-common`).
//! `snow` 0.9.7 does **not** wipe its internal keys (the Noise handshake and cipher states
//! hold copies of the PSK, the ephemeral and the content key) and `x25519-dalek` takes its
//! input by value; a memory dump of a live process may therefore still contain key material.
//!
//! ## Determinism
//!
//! [`seal`] draws from the caller's generator in this order: content key (32), then per
//! recipient in ascending fingerprint order the ML-KEM randomness `m` (32) and the seed of
//! Noise's ephemeral key (32), then the ML-DSA randomness (32). With a fixed generator the
//! envelope is reproducible; the published vectors use that.

use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};
use ct_common::ctwrap::mlkem::{MlKemCiphertext, MlKemKeypair, MlKemPublicKey, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use zeroize::Zeroizing;

use std::fmt;

pub const MAGIC: &[u8; 4] = b"CTSL";
/// The only suite this build writes and reads: Noise `Npsk0` over X25519 + ML-KEM-768,
/// ChaCha20-Poly1305, BLAKE2s; signature hybrid Ed25519 + ML-DSA-65.
pub const SUITE_1: u8 = 1;
/// Padded plaintext sizes, selected by the bucket byte.
pub const BUCKETS: [usize; 4] = [16 << 10, 64 << 10, 256 << 10, 1024 << 10];
/// The most data one object holds: the largest bucket less the length prefix.
pub const MAX_PLAINTEXT: usize = BUCKETS[3] - 4;
pub const MAX_RECIPIENTS: usize = 64;
/// The header without the key commitment: what the commitment is computed over.
pub const BASE_LEN: usize = 89;
/// The header: [`BASE_LEN`] bytes and the 32-byte key commitment.
pub const HEADER_LEN: usize = BASE_LEN + 32;
pub const WRAP_LEN: usize = 32 + 48;
pub const ENTRY_LEN: usize = 32 + MLKEM768_CT_LEN + WRAP_LEN;
const TAG: usize = 16;

const NOISE_PARAMS: &str = "Noise_Npsk0_25519_ChaChaPoly_BLAKE2s";
/// Signature domain of the envelope signature.
pub const SIG_DOMAIN: &[u8] = b"ct-seal/1 envelope";

/// What a sealed object is for. The kind is in the header and bound into every wrap, so an
/// object cannot be presented as another kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// The part of a revision that concerns one node, sealed to that node's agent.
    Slice = 1,
    /// An enrolment claim, sealed to the keeper.
    Claim = 2,
    /// A status report, sealed to the observers.
    Report = 3,
    /// A draft, sealed to the owner and editors.
    Draft = 4,
}

impl Kind {
    pub fn from_byte(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Slice,
            2 => Kind::Claim,
            3 => Kind::Report,
            4 => Kind::Draft,
            _ => return None,
        })
    }
}

/// Where an object belongs: the data the header carries and the opener checks. For a slice,
/// `object` is the opaque reference of the place and `serial` the revision number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub topology: [u8; 32],
    pub kind: Kind,
    pub object: [u8; 32],
    pub epoch: u64,
    pub serial: u64,
}

/// Why sealing or opening failed. Opening reports every failure of the cryptography as
/// [`SealError::Decrypt`]: the caller learns nothing about which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    Malformed(&'static str),
    /// Suite byte this build does not know: refused before any key operation.
    UnknownSuite(u8),
    UnknownKind(u8),
    /// The header is well formed but names another object than the one asked for.
    ContextMismatch(&'static str),
    /// Written by another key than the expected author.
    WrongAuthor,
    BadSignature,
    NotARecipient,
    /// The wrap, the body or the padding does not open.
    Decrypt,
    /// The content key in the wrap is not the one the author committed to in the signed header:
    /// the author (not transit damage) wrapped something else for this recipient.
    KeyCommitment,
    /// An X25519 key of small order: as a recipient key when sealing, as the sender's `e` when opening.
    LowOrderKey,
    TooLarge,
    NoRecipients,
    TooManyRecipients,
    DuplicateRecipient,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Malformed(w) => write!(f, "sealed object is malformed: {w}"),
            SealError::UnknownSuite(s) => write!(f, "sealed object has suite {s}, which this build does not know"),
            SealError::UnknownKind(k) => write!(f, "sealed object has kind {k}, which this build does not know"),
            SealError::ContextMismatch(w) => write!(f, "sealed object belongs to another {w}"),
            SealError::WrongAuthor => f.write_str("sealed object was written by another key than expected"),
            SealError::BadSignature => f.write_str("sealed object has a bad signature"),
            SealError::NotARecipient => f.write_str("not a recipient of this sealed object"),
            SealError::Decrypt => f.write_str("sealed object does not open"),
            SealError::KeyCommitment => f.write_str("the author wrapped another content key than the one committed to in the header"),
            SealError::LowOrderKey => f.write_str("X25519 key of small order"),
            SealError::TooLarge => f.write_str("content is larger than the largest bucket"),
            SealError::NoRecipients => f.write_str("a sealed object needs at least one recipient"),
            SealError::TooManyRecipients => f.write_str("too many recipients"),
            SealError::DuplicateRecipient => f.write_str("a recipient appears twice"),
        }
    }
}

impl std::error::Error for SealError {}

/// The public keys a recipient is sealed to.
#[derive(Clone, Debug)]
pub struct RecipientPublic {
    pub x25519: [u8; 32],
    pub mlkem: MlKemPublicKey,
}

impl RecipientPublic {
    /// What the envelope names the recipient by: `SHA-256(len ‖ "ct-seal/1 recipient" ‖ x25519 ‖ ml-kem ek)`.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        put_label(&mut h, b"ct-seal/1 recipient");
        h.update(self.x25519);
        h.update(self.mlkem.as_bytes());
        h.finalize().into()
    }
}

/// A recipient's secret keys.
pub struct RecipientSecret {
    x25519: Zeroizing<[u8; 32]>,
    mlkem: MlKemKeypair,
    public: RecipientPublic,
}

impl RecipientSecret {
    /// Takes the secrets by value, so no copy has to stay with the caller (a `Zeroizing` array is
    /// moved in, not copied; the temporary `StaticSecret` is wiped on drop).
    pub fn new(x25519_secret: Zeroizing<[u8; 32]>, mlkem: MlKemKeypair) -> Self {
        let sk = x25519_dalek::StaticSecret::from(*x25519_secret);
        let public = RecipientPublic { x25519: *x25519_dalek::PublicKey::from(&sk).as_bytes(), mlkem: mlkem.public().clone() };
        RecipientSecret { x25519: x25519_secret, mlkem, public }
    }
    pub fn public(&self) -> &RecipientPublic {
        &self.public
    }
}

fn put_label(h: &mut Sha256, label: &[u8]) {
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
}

// ---------------------------------------------------------------------------- randomness

struct SealRng(ChaCha20Rng);

impl RngCore for SealRng {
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
impl CryptoRng for SealRng {}
impl snow::types::Random for SealRng {}

/// `snow`'s default primitives with the random source replaced by a ChaCha20 stream keyed
/// from the caller's generator: the same arrangement as `ct-e2e/1`, so one code path serves
/// production (operating-system randomness) and the published vectors (a fixed seed).
struct SeededResolver {
    seed: Zeroizing<[u8; 32]>,
}

impl CryptoResolver for SeededResolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        Some(Box::new(SealRng(ChaCha20Rng::from_seed(*self.seed))))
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

// ---------------------------------------------------------------------------------- parts

/// An X25519 public key of small order (the eight points of order dividing 8, in their
/// canonical and non-canonical encodings). A clamped scalar is a multiple of 8, so the shared
/// secret with such a point is all zero: it contributes nothing, whoever holds the scalar.
/// `snow` does not show us its DH output, so the check is made on the public value.
fn low_order(pk: &[u8; 32]) -> bool {
    let sk = x25519_dalek::StaticSecret::from([0x42u8; 32]);
    !sk.diffie_hellman(&x25519_dalek::PublicKey::from(*pk)).was_contributory()
}

fn header_base(ctx: &Context, bucket: u8, n: u16) -> [u8; BASE_LEN] {
    let mut h = [0u8; BASE_LEN];
    h[0..4].copy_from_slice(MAGIC);
    h[4] = SUITE_1;
    h[5] = ctx.kind as u8;
    h[6] = bucket;
    h[7..9].copy_from_slice(&n.to_be_bytes());
    h[9..41].copy_from_slice(&ctx.topology);
    h[41..73].copy_from_slice(&ctx.object);
    h[73..81].copy_from_slice(&ctx.epoch.to_be_bytes());
    h[81..89].copy_from_slice(&ctx.serial.to_be_bytes());
    h
}

/// `SHA-256(len ‖ "ct-seal/1 key-commitment" ‖ content key ‖ header base)`.
fn key_commitment(key: &[u8; 32], base: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    put_label(&mut h, b"ct-seal/1 key-commitment");
    h.update(key);
    h.update(base);
    h.finalize().into()
}

fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn wrap_binding(header: &[u8], author: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    put_label(&mut h, b"ct-seal/1 wrap");
    h.update(header);
    h.update(author);
    h.finalize().into()
}

fn wrap_psk(ss: &[u8; 32], ct: &MlKemCiphertext, ek: &[u8; MLKEM768_EK_LEN], binding: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    put_label(&mut h, b"ct-seal/1 psk0");
    h.update(ss);
    h.update(ct);
    h.update(ek);
    h.update(binding);
    Zeroizing::new(h.finalize().into())
}

fn body_aad(header: &[u8], author: &[u8; 32], entries: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    put_label(&mut h, b"ct-seal/1 body");
    h.update(header);
    h.update(author);
    h.update(entries);
    h.finalize().into()
}

fn cipher(key: &[u8; 32]) -> Box<dyn snow::types::Cipher> {
    let mut c = DefaultResolver.resolve_cipher(&snow::params::CipherChoice::ChaChaPoly).expect("ChaChaPoly is built in");
    c.set(key);
    c
}

fn bucket_for(len: usize) -> Result<u8, SealError> {
    if len > MAX_PLAINTEXT {
        return Err(SealError::TooLarge);
    }
    Ok(BUCKETS.iter().position(|b| len + 4 <= *b).expect("len <= MAX_PLAINTEXT") as u8)
}

/// Deviations from what [`seal`] writes, for the unit tests of what [`open`] refuses: only an
/// author could produce such an envelope. **Exists only in test builds of this crate** (not as
/// a feature, so no other crate or image can switch it on): it includes choosing the content
/// key, which would reuse the keystream of the fixed body nonce.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Quirks {
    /// Fill the padding with this byte instead of zeros.
    pub filler: u8,
    /// Use at least this bucket although a smaller one would hold the content.
    pub min_bucket: u8,
    /// Write the entries in descending order.
    pub reverse: bool,
    /// Use this content key instead of the drawn one (the draw still happens).
    pub content_key: Option<[u8; 32]>,
    /// Write this length into the length prefix instead of the true one.
    pub declared_len: Option<u32>,
    /// Put these entries into the envelope instead of the freshly built ones.
    pub entries: Option<&'static [u8]>,
    /// Wrap this other content key for the second recipient (the header commits to the first).
    pub other_key_for_second: Option<[u8; 32]>,
    /// Write this commitment instead of the true one.
    pub commitment: Option<[u8; 32]>,
}

#[cfg(not(test))]
#[derive(Clone, Copy, Default)]
struct Quirks;

/// Seal `plaintext` for `recipients`, authored by `author`. See the module text for the order
/// in which `rng` is drawn. At least one and at most [`MAX_RECIPIENTS`] distinct recipients,
/// none with an X25519 key of small order.
pub fn seal<R: RngCore + CryptoRng>(
    author: &HybridSigningKey,
    recipients: &[RecipientPublic],
    ctx: &Context,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    seal_impl(author, recipients, ctx, plaintext, rng, Quirks::default())
}

fn seal_impl<R: RngCore + CryptoRng>(
    author: &HybridSigningKey,
    recipients: &[RecipientPublic],
    ctx: &Context,
    plaintext: &[u8],
    rng: &mut R,
    #[allow(unused_variables)] quirks: Quirks,
) -> Result<Vec<u8>, SealError> {
    if recipients.is_empty() {
        return Err(SealError::NoRecipients);
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(SealError::TooManyRecipients);
    }
    if recipients.iter().any(|r| low_order(&r.x25519)) {
        return Err(SealError::LowOrderKey);
    }
    #[allow(unused_mut)]
    let mut bucket = bucket_for(plaintext.len())?;
    #[cfg(test)]
    {
        bucket = bucket.max(quirks.min_bucket.min(3));
    }
    let mut sorted: Vec<([u8; 32], &RecipientPublic)> = recipients.iter().map(|r| (r.fingerprint(), r)).collect();
    sorted.sort_by_key(|a| a.0);
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(SealError::DuplicateRecipient);
    }
    let author_fp = author.public().fingerprint();

    #[allow(unused_mut)]
    let mut content_key = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *content_key);
    #[cfg(test)]
    {
        if let Some(k) = quirks.content_key {
            *content_key = k;
        }
    }
    let base = header_base(ctx, bucket, sorted.len() as u16);
    #[allow(unused_mut)]
    let mut commitment = key_commitment(&content_key, &base);
    #[cfg(test)]
    {
        if let Some(c) = quirks.commitment {
            commitment = c;
        }
    }
    let mut header = [0u8; HEADER_LEN];
    header[..BASE_LEN].copy_from_slice(&base);
    header[BASE_LEN..].copy_from_slice(&commitment);

    let order: Vec<&([u8; 32], &RecipientPublic)> = {
        #[cfg(test)]
        {
            if quirks.reverse { sorted.iter().rev().collect() } else { sorted.iter().collect() }
        }
        #[cfg(not(test))]
        {
            sorted.iter().collect()
        }
    };
    let mut entries = Vec::with_capacity(sorted.len() * ENTRY_LEN);
    for (idx, (fp, r)) in order.into_iter().enumerate() {
        let (ct, ss) = r.mlkem.encapsulate(rng);
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        let binding = wrap_binding(&header, &author_fp);
        let psk = wrap_psk(ss.as_bytes(), &ct, r.mlkem.as_bytes(), &binding);
        let params: snow::params::NoiseParams = NOISE_PARAMS.parse().expect("valid noise params");
        let mut hs = snow::Builder::with_resolver(params, Box::new(SeededResolver { seed }))
            .remote_public_key(&r.x25519)
            .psk(0, &psk[..])
            .prologue(&binding)
            .build_initiator()
            .map_err(|_| SealError::Decrypt)?;
        #[allow(unused_mut)]
        let mut wrapped: Zeroizing<[u8; 32]> = Zeroizing::new(*content_key);
        #[cfg(test)]
        {
            if let (1, Some(k)) = (idx, quirks.other_key_for_second) {
                *wrapped = k;
            }
        }
        let _ = idx;
        let mut out = [0u8; WRAP_LEN + 16];
        let n = hs.write_message(&wrapped[..], &mut out).map_err(|_| SealError::Decrypt)?;
        debug_assert_eq!(n, WRAP_LEN);
        entries.extend_from_slice(fp);
        entries.extend_from_slice(&ct);
        entries.extend_from_slice(&out[..n]);
    }

    let size = BUCKETS[bucket as usize];
    #[cfg(test)]
    let filler = quirks.filler;
    #[cfg(not(test))]
    let filler = 0u8;
    let mut padded = Zeroizing::new(vec![filler; size]);
    #[allow(unused_mut)]
    let mut declared = plaintext.len() as u32;
    #[cfg(test)]
    {
        if let Some(d) = quirks.declared_len {
            declared = d;
        }
    }
    padded[..4].copy_from_slice(&declared.to_le_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    #[cfg(test)]
    {
        if let Some(e) = quirks.entries {
            entries = e.to_vec();
        }
    }
    let aad = body_aad(&header, &author_fp, &entries);
    let mut body = vec![0u8; size + TAG];
    let n = cipher(&content_key).encrypt(0, &aad, &padded, &mut body);
    debug_assert_eq!(n, size + TAG);

    let mut env = Vec::with_capacity(HEADER_LEN + 32 + entries.len() + body.len() + HybridSignature::WIRE_LEN);
    env.extend_from_slice(&header);
    env.extend_from_slice(&author_fp);
    env.extend_from_slice(&entries);
    env.extend_from_slice(&body);
    let sig = author.sign(SIG_DOMAIN, &env, rng).map_err(|_| SealError::Decrypt)?;
    env.extend_from_slice(&sig.encode());
    Ok(env)
}

/// What the header of an envelope says. Shared by [`UnverifiedHeader`] and [`VerifiedHeader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderFields {
    pub suite: u8,
    pub context: Context,
    pub bucket: usize,
    pub author: [u8; 32],
    pub recipients: Vec<[u8; 32]>,
    pub key_commitment: [u8; 32],
}

/// A header read from bytes **nobody has verified**: the shape is checked, the signature is
/// not, so anyone could have written every field. Fit for routing hints, never for a decision.
/// Use [`verified_header`] for the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedHeader(pub HeaderFields);

/// A header whose envelope carries a valid signature of the expected author (see
/// [`verified_header`]). Cannot be built any other way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHeader {
    fields: HeaderFields,
}

impl VerifiedHeader {
    pub fn fields(&self) -> &HeaderFields {
        &self.fields
    }
}

struct Parsed<'a> {
    header: &'a [u8],
    n: usize,
    bucket: u8,
    context: Context,
    author: [u8; 32],
    entries: &'a [u8],
    body: &'a [u8],
    sig: &'a [u8],
    signed: &'a [u8],
}

fn parse(env: &[u8]) -> Result<Parsed<'_>, SealError> {
    if env.len() < HEADER_LEN + 32 {
        return Err(SealError::Malformed("shorter than a header"));
    }
    if &env[0..4] != MAGIC {
        return Err(SealError::Malformed("magic"));
    }
    if env[4] != SUITE_1 {
        return Err(SealError::UnknownSuite(env[4]));
    }
    let kind = Kind::from_byte(env[5]).ok_or(SealError::UnknownKind(env[5]))?;
    let bucket = env[6];
    if bucket as usize >= BUCKETS.len() {
        return Err(SealError::Malformed("bucket"));
    }
    let n = u16::from_be_bytes([env[7], env[8]]) as usize;
    if n == 0 {
        return Err(SealError::NoRecipients);
    }
    if n > MAX_RECIPIENTS {
        return Err(SealError::TooManyRecipients);
    }
    let body_len = BUCKETS[bucket as usize] + TAG;
    let want = HEADER_LEN + 32 + n * ENTRY_LEN + body_len + HybridSignature::WIRE_LEN;
    if env.len() != want {
        return Err(SealError::Malformed("length"));
    }
    let context = Context {
        topology: env[9..41].try_into().expect("32"),
        kind,
        object: env[41..73].try_into().expect("32"),
        epoch: u64::from_be_bytes(env[73..81].try_into().expect("8")),
        serial: u64::from_be_bytes(env[81..89].try_into().expect("8")),
    };
    let author: [u8; 32] = env[HEADER_LEN..HEADER_LEN + 32].try_into().expect("32");
    let e0 = HEADER_LEN + 32;
    let e1 = e0 + n * ENTRY_LEN;
    let b1 = e1 + body_len;
    Ok(Parsed { header: &env[..HEADER_LEN], n, bucket, context, author, entries: &env[e0..e1], body: &env[e1..b1], sig: &env[b1..], signed: &env[..b1] })
}

fn fields_of(p: &Parsed<'_>) -> HeaderFields {
    HeaderFields {
        suite: SUITE_1,
        context: p.context,
        bucket: BUCKETS[p.bucket as usize],
        author: p.author,
        recipients: (0..p.n).map(|i| p.entries[i * ENTRY_LEN..i * ENTRY_LEN + 32].try_into().expect("32")).collect(),
        key_commitment: p.header[BASE_LEN..].try_into().expect("32"),
    }
}

fn check_signature(p: &Parsed<'_>, author: &HybridPublicKey) -> Result<(), SealError> {
    if p.author != author.fingerprint() {
        return Err(SealError::WrongAuthor);
    }
    let sig = HybridSignature::decode(p.sig).map_err(|_| SealError::Malformed("signature"))?;
    author.verify(SIG_DOMAIN, p.signed, &sig).map_err(|_| SealError::BadSignature)
}

/// Read the header of an envelope **without verifying anything** but its shape. Every field may
/// have been written by anybody; the type says so. For routing hints only.
pub fn unverified_header(env: &[u8]) -> Result<UnverifiedHeader, SealError> {
    Ok(UnverifiedHeader(fields_of(&parse(env)?)))
}

/// Verify the author's signature over the whole envelope and return the header. This is what a
/// store should use before it orders, counts or indexes by anything in the header: it costs a
/// hybrid signature verification, and afterwards the store knows that the expected author wrote
/// exactly these bytes (it still cannot read the content, and it does not know that the author
/// was entitled to write this object).
pub fn verified_header(env: &[u8], author: &HybridPublicKey) -> Result<VerifiedHeader, SealError> {
    let p = parse(env)?;
    check_signature(&p, author)?;
    Ok(VerifiedHeader { fields: fields_of(&p) })
}

/// Open an envelope. `ctx` is what the caller asked for (which topology, which kind, which
/// object, which epoch and serial); `author` is the key the caller expects, validated against
/// the signed chain.
///
/// Failures before the signature is verified are about shape and what was asked for
/// ([`SealError::Malformed`], [`SealError::UnknownSuite`], [`SealError::UnknownKind`],
/// [`SealError::ContextMismatch`], [`SealError::WrongAuthor`], [`SealError::BadSignature`]).
/// **After a valid signature the errors differ, on purpose**: [`SealError::Malformed`] (entries
/// out of order), [`SealError::NotARecipient`], [`SealError::LowOrderKey`],
/// [`SealError::Decrypt`] (the wrap, the body or the padding does not open),
/// [`SealError::KeyCommitment`] (the author wrapped another key than the one it committed to).
/// Only the expected author can reach them. The content comes back in a buffer that is wiped on
/// drop.
pub fn open(env: &[u8], me: &RecipientSecret, ctx: &Context, author: &HybridPublicKey) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let p = parse(env)?;
    let c = &p.context;
    if c.topology != ctx.topology {
        return Err(SealError::ContextMismatch("topology"));
    }
    if c.kind != ctx.kind {
        return Err(SealError::ContextMismatch("kind"));
    }
    if c.object != ctx.object {
        return Err(SealError::ContextMismatch("object"));
    }
    if c.epoch != ctx.epoch {
        return Err(SealError::ContextMismatch("epoch"));
    }
    if c.serial != ctx.serial {
        return Err(SealError::ContextMismatch("serial"));
    }
    check_signature(&p, author)?;

    let mut prev: Option<&[u8]> = None;
    let mut mine: Option<&[u8]> = None;
    let my_fp = me.public.fingerprint();
    for i in 0..p.n {
        let e = &p.entries[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
        if let Some(q) = prev {
            if q >= &e[..32] {
                return Err(SealError::Malformed("recipients not strictly ascending"));
            }
        }
        prev = Some(&e[..32]);
        if e[..32] == my_fp {
            mine = Some(e);
        }
    }
    let e = mine.ok_or(SealError::NotARecipient)?;
    let ct: MlKemCiphertext = e[32..32 + MLKEM768_CT_LEN].try_into().expect("ct length");
    let wrap = &e[32 + MLKEM768_CT_LEN..];
    let sender_e: [u8; 32] = wrap[..32].try_into().expect("32");
    if low_order(&sender_e) {
        return Err(SealError::LowOrderKey);
    }
    let ss = me.mlkem.decapsulate(&ct);
    let binding = wrap_binding(p.header, &p.author);
    let psk = wrap_psk(ss.as_bytes(), &ct, me.public.mlkem.as_bytes(), &binding);
    let params: snow::params::NoiseParams = NOISE_PARAMS.parse().expect("valid noise params");
    let mut hs = snow::Builder::new(params)
        .local_private_key(&me.x25519[..])
        .psk(0, &psk[..])
        .prologue(&binding)
        .build_responder()
        .map_err(|_| SealError::Decrypt)?;
    let mut key = Zeroizing::new([0u8; 64]);
    let n = hs.read_message(wrap, &mut key[..]).map_err(|_| SealError::Decrypt)?;
    debug_assert_eq!(n, 32);
    let content_key: Zeroizing<[u8; 32]> = Zeroizing::new(key[..32].try_into().expect("32"));
    let committed: [u8; 32] = p.header[BASE_LEN..].try_into().expect("32");
    if !same(&key_commitment(&content_key, &p.header[..BASE_LEN]), &committed) {
        return Err(SealError::KeyCommitment);
    }

    let size = BUCKETS[p.bucket as usize];
    let aad = body_aad(p.header, &p.author, p.entries);
    let mut padded = Zeroizing::new(vec![0u8; size + TAG]);
    let n = cipher(&content_key).decrypt(0, &aad, p.body, &mut padded).map_err(|_| SealError::Decrypt)?;
    debug_assert_eq!(n, size);
    let len = u32::from_le_bytes(padded[..4].try_into().expect("4")) as usize;
    if len > size - 4 || padded[4 + len..size].iter().any(|b| *b != 0) {
        return Err(SealError::Decrypt);
    }
    // The smallest bucket that holds the content: anything else is not what `seal` writes.
    if bucket_for(len)? != p.bucket {
        return Err(SealError::Decrypt);
    }
    Ok(Zeroizing::new(padded[4..4 + len].to_vec()))
}

/// Tests of what [`open`] refuses that only an author could provoke. They use [`Quirks`], which
/// exists only here: not a feature, not part of any build but this crate's own test build.
#[cfg(test)]
mod tests {
    use super::*;

    fn author(seed: u8) -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[seed; 64])
    }
    fn recipient(seed: u8) -> RecipientSecret {
        RecipientSecret::new(Zeroizing::new([seed; 32]), MlKemKeypair::from_seed(&[seed; 64]))
    }
    fn ctx(serial: u64) -> Context {
        Context { topology: [0x11; 32], kind: Kind::Slice, object: [0x22; 32], epoch: 1, serial }
    }
    fn rng(seed: u64) -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(seed)
    }
    fn pubs(rs: &[&RecipientSecret]) -> Vec<RecipientPublic> {
        rs.iter().map(|r| r.public().clone()).collect()
    }
    fn data(len: usize) -> Vec<u8> {
        vec![0xAB; len]
    }
    fn q(a: &HybridSigningKey, rs: &[&RecipientSecret], c: &Context, seed: u64, quirks: Quirks) -> Vec<u8> {
        seal_impl(a, &pubs(rs), c, &data(300), &mut rng(seed), quirks).unwrap()
    }
    /// Sign again after the test changed bytes: the author's valid signature over other bytes.
    fn resign(a: &HybridSigningKey, bytes: &[u8]) -> Vec<u8> {
        let signed = &bytes[..bytes.len() - HybridSignature::WIRE_LEN];
        let mut v = signed.to_vec();
        v.extend_from_slice(&a.sign(SIG_DOMAIN, signed, &mut rng(99)).unwrap().encode());
        v
    }

    #[test]
    fn the_envelope_is_canonical_what_seal_does_not_write_does_not_open() {
        let a = author(7);
        let (r1, r2) = (recipient(1), recipient(2));
        let c = ctx(5);
        assert!(open(&q(&a, &[&r1, &r2], &c, 1, Quirks::default()), &r1, &c, a.public()).is_ok());
        // Padding that is not zeros, a bucket larger than needed, entries out of order: all signed by the author, none accepted.
        assert_eq!(open(&q(&a, &[&r1], &c, 1, Quirks { filler: 1, ..Quirks::default() }), &r1, &c, a.public()), Err(SealError::Decrypt));
        assert_eq!(open(&q(&a, &[&r1], &c, 1, Quirks { min_bucket: 1, ..Quirks::default() }), &r1, &c, a.public()), Err(SealError::Decrypt));
        assert_eq!(open(&q(&a, &[&r1, &r2], &c, 1, Quirks { reverse: true, ..Quirks::default() }), &r1, &c, a.public()), Err(SealError::Malformed("recipients not strictly ascending")));
        // A length prefix that does not fit the bucket, or leaves data behind it, does not open.
        for declared in [16u32 << 10, (16 << 10) - 3, u32::MAX, 5] {
            let e = q(&a, &[&r1], &c, 4, Quirks { declared_len: Some(declared), ..Quirks::default() });
            assert_eq!(open(&e, &r1, &c, a.public()), Err(SealError::Decrypt), "declared {declared}");
        }
        let e = q(&a, &[&r1], &c, 4, Quirks { declared_len: Some((16 << 10) - 4), ..Quirks::default() });
        assert_eq!(open(&e, &r1, &c, a.public()).unwrap().len(), (16 << 10) - 4);
    }

    #[test]
    fn wraps_and_body_are_bound_to_header_author_and_all_entries() {
        let a = author(7);
        let a2 = author(8);
        let (r1, r2) = (recipient(1), recipient(2));
        let c = ctx(5);
        let c6 = ctx(6);
        let key = Some([0x5A; 32]);
        let kq = |entries| Quirks { content_key: key, entries, ..Quirks::default() };
        let e0 = HEADER_LEN + 32;
        let b0 = e0 + ENTRY_LEN;
        // Entries sealed under revision 5 of author 7, put by the author into revision 6 and into an object of author 8, same content key.
        let x = q(&a, &[&r1], &c, 1, kq(None));
        let theirs: &'static [u8] = Box::leak(x[e0..e0 + ENTRY_LEN].to_vec().into_boxed_slice());
        let moved = q(&a, &[&r1], &c6, 2, kq(Some(theirs)));
        assert_eq!(open(&moved, &r1, &c6, a.public()), Err(SealError::Decrypt), "wrap of another header");
        let other_author = q(&a2, &[&r1], &c, 3, kq(Some(theirs)));
        assert_eq!(open(&other_author, &r1, &c, a2.public()), Err(SealError::Decrypt), "wrap of another author");
        assert!(open(&q(&a, &[&r1], &c6, 2, kq(None)), &r1, &c6, a.public()).is_ok(), "control");

        // Body of one object, same content key, under the header and entries of another: only the associated data tells them apart.
        let y = q(&a, &[&r1], &c6, 11, kq(None));
        let mut cross = y.clone();
        cross[b0..b0 + (16 << 10) + 16].copy_from_slice(&x[b0..b0 + (16 << 10) + 16]);
        assert_eq!(open(&resign(&a, &cross), &r1, &c6, a.public()), Err(SealError::Decrypt), "body bound to header and entries");
        // ... and to the whole entry list, and to the author.
        let z = q(&a, &[&r1, &r2], &c6, 12, kq(None));
        let mut cross2 = z.clone();
        let zb0 = e0 + 2 * ENTRY_LEN;
        cross2[zb0..zb0 + (16 << 10) + 16].copy_from_slice(&y[b0..b0 + (16 << 10) + 16]);
        assert_eq!(open(&resign(&a, &cross2), &r1, &c6, a.public()), Err(SealError::Decrypt), "body bound to the whole entry list");
        let ya2 = q(&a2, &[&r1], &c6, 11, kq(None));
        let mut cross3 = ya2.clone();
        cross3[b0..b0 + (16 << 10) + 16].copy_from_slice(&y[b0..b0 + (16 << 10) + 16]);
        assert_eq!(open(&resign(&a2, &cross3), &r1, &c6, a2.public()), Err(SealError::Decrypt), "body bound to the author");
    }

    #[test]
    fn the_author_cannot_wrap_different_keys_for_different_recipients_unnoticed() {
        let a = author(7);
        let (r1, r2) = (recipient(1), recipient(2));
        let c = ctx(5);
        let mut recs = [r1.public().fingerprint(), r2.public().fingerprint()];
        recs.sort();
        // The second recipient in fingerprint order gets another key under the same signature.
        let (first, second) = if recs[0] == r1.public().fingerprint() { (&r1, &r2) } else { (&r2, &r1) };
        let env = q(&a, &[&r1, &r2], &c, 1, Quirks { other_key_for_second: Some([0x77; 32]), ..Quirks::default() });
        assert_eq!(open(&env, first, &c, a.public()).unwrap().len(), 300);
        assert_eq!(open(&env, second, &c, a.public()), Err(SealError::KeyCommitment), "named, not a decryption failure");
        // A wrong commitment in the header is the same refusal for everybody.
        let env = q(&a, &[&r1, &r2], &c, 1, Quirks { commitment: Some([1; 32]), ..Quirks::default() });
        assert_eq!(open(&env, &r1, &c, a.public()), Err(SealError::KeyCommitment));
        assert_eq!(open(&env, &r2, &c, a.public()), Err(SealError::KeyCommitment));
        // Transit damage of the wrap is not that error.
        let env = q(&a, &[&r1], &c, 1, Quirks::default());
        let mut damaged = env.clone();
        damaged[HEADER_LEN + 32 + 32 + MLKEM768_CT_LEN + 40] ^= 1;
        assert_eq!(open(&resign(&a, &damaged), &r1, &c, a.public()), Err(SealError::Decrypt));
    }

    #[test]
    fn the_commitment_is_over_the_key_and_the_context() {
        let key = [3u8; 32];
        let base = header_base(&ctx(5), 0, 1);
        assert_eq!(key_commitment(&key, &base), key_commitment(&key, &base));
        assert_ne!(key_commitment(&key, &base), key_commitment(&[4u8; 32], &base));
        assert_ne!(key_commitment(&key, &base), key_commitment(&key, &header_base(&ctx(6), 0, 1)));
        assert_ne!(key_commitment(&key, &base), key_commitment(&key, &header_base(&ctx(5), 1, 1)));
        assert_ne!(key_commitment(&key, &base), key_commitment(&key, &header_base(&ctx(5), 0, 2)));
        // The commitment sits in the header and the header is what the wraps and the body are bound to.
        let a = author(7);
        let r1 = recipient(1);
        let env = q(&a, &[&r1], &ctx(5), 1, Quirks::default());
        assert_eq!(&env[BASE_LEN..HEADER_LEN], &key_commitment(&drawn_key(1), &env[..BASE_LEN])[..]);
    }

    /// The first 32 bytes `rng(seed)` hands out: the content key.
    fn drawn_key(seed: u64) -> [u8; 32] {
        let mut k = [0u8; 32];
        rng(seed).fill_bytes(&mut k);
        k
    }

    #[test]
    fn a_sender_key_of_small_order_is_refused_on_opening() {
        let a = author(7);
        let r1 = recipient(1);
        let c = ctx(5);
        let env = q(&a, &[&r1], &c, 1, Quirks::default());
        let e0 = HEADER_LEN + 32;
        let e_at = e0 + 32 + MLKEM768_CT_LEN;
        for k in [[0u8; 32], { let mut one = [0u8; 32]; one[0] = 1; one }] {
            let mut bad = env.clone();
            bad[e_at..e_at + 32].copy_from_slice(&k);
            assert_eq!(open(&resign(&a, &bad), &r1, &c, a.public()), Err(SealError::LowOrderKey));
        }
        assert!(!low_order(&[9u8; 32]));
        assert!(low_order(&[0u8; 32]));
    }
}
