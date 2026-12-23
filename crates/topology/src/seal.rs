//! `ct-seal/1`: sealed objects for the signed topology (AP-12).
//!
//! Goal: a node reads only the part that concerns it, and whoever stores and relays the
//! objects (the provider, the operator of the control plane) reads none of it. A sealed object
//! is one **envelope**: the author encrypts the content once under a fresh content key,
//! wraps that key once per recipient with X25519 **and** ML-KEM-768, and signs the whole
//! envelope with the hybrid signature (Ed25519 and ML-DSA-65) of the crate.
//!
//! Nothing here is a new primitive and nothing is a new combiner. Every piece is already in
//! the repository and is used the way the suite `ct-e2e/1` uses it:
//!
//! - **Wrap.** `Noise_Npsk0_25519_ChaChaPoly_BLAKE2s` (a one-way pattern: the sender is
//!   anonymous, the recipient's static X25519 key is known) over `snow`, with the PSK taken
//!   from an ML-KEM-768 encapsulation against the recipient's static ML-KEM key, hashed with
//!   everything the wrap is bound to. That is the `psk0` construction of `ct-e2e/1`
//!   ([`ct_common::ctwrap::e2e`]); the wrap key depends on X25519 **and** on ML-KEM, so it holds
//!   while either holds. The Noise payload is the 32-byte content key.
//! - **Body.** The ChaCha20-Poly1305 of `snow`'s default resolver, keyed with the content key,
//!   nonce 0 (the key is used for this one body only).
//! - **Author.** [`HybridSigningKey`], over the whole envelope, domain `ct-seal/1 envelope`.
//!
//! **Deviation from the plan, on purpose.** The plan asks to bind the format to the published
//! draft of a hybrid HPKE. No HPKE crate is in the repository and a new crate needs a
//! decision, so this module composes the repository's own, already reviewed `ct-e2e/1`
//! construction instead. The suite byte exists so the object can move to the final HPKE
//! later; until an independent review, the claims do not rest on this format being final.
//!
//! ## Wire (suite 1)
//!
//! ```text
//! header   "CTSL" ‖ suite(1) ‖ kind(1) ‖ bucket(1) ‖ n(2, BE) ‖ topology(32) ‖ object(32)
//!          ‖ epoch(8, BE) ‖ serial(8, BE)                                      = 89 bytes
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
//! Bound into every wrap (Noise prologue and PSK): the header and the author's fingerprint;
//! the PSK also takes the ML-KEM secret, ciphertext and encapsulation key, which fix the
//! recipient. Bound into the body (associated data): the header, the author and **all** entries. So an object, a recipient entry, a serial or an
//! epoch cannot be moved to another place without breaking both the wrap and the signature,
//! and [`open`] additionally compares the header with the [`Context`] the caller asked for.
//!
//! ## Order of checks when opening
//!
//! Header and suite (cheap) → context → author → exact length → **signature** → own entry →
//! decapsulation → wrap → body → padding. The signature comes before any KEM operation, so
//! only the expected author can make a node decapsulate anything.
//!
//! ## What sealing does not hide, and does not do
//!
//! Sizes (to the bucket), the number of recipients and their key fingerprints, the author's
//! fingerprint, the topology id, the kind, epoch and serial, and the time of storage and
//! retrieval stay visible to whoever stores the object: they are in the clear because the
//! store has to route and order objects. No forward secrecy: an object recorded today opens
//! if a recipient's static keys leak later (X25519 and ML-KEM both). Removing a recipient
//! protects only objects sealed afterwards; what they read, they read. Sealing does not
//! authenticate that the author *may* author this object (the caller checks the author key
//! against the signed chain) and does not prevent replay of an old, valid object (the caller
//! compares the serial and epoch).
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
pub const HEADER_LEN: usize = 89;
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
    Decrypt,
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
    pub fn new(x25519_secret: [u8; 32], mlkem: MlKemKeypair) -> Self {
        let sk = x25519_dalek::StaticSecret::from(x25519_secret);
        let public = RecipientPublic { x25519: *x25519_dalek::PublicKey::from(&sk).as_bytes(), mlkem: mlkem.public().clone() };
        RecipientSecret { x25519: Zeroizing::new(x25519_secret), mlkem, public }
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

fn header_bytes(ctx: &Context, bucket: u8, n: u16) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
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

/// Deviations from what [`seal`] writes, for the tests that check what [`open`] refuses: only
/// the author could produce such an envelope. Not for production use.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Quirks {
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
    /// Put these entries into the envelope instead of the freshly built ones (the body is bound
    /// to them all the same).
    pub entries: Option<&'static [u8]>,
}

/// Seal `plaintext` for `recipients`, authored by `author`. See the module text for the order
/// in which `rng` is drawn. At least one and at most [`MAX_RECIPIENTS`] distinct recipients.
pub fn seal<R: RngCore + CryptoRng>(
    author: &HybridSigningKey,
    recipients: &[RecipientPublic],
    ctx: &Context,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    seal_with(author, recipients, ctx, plaintext, rng, Quirks::default())
}

#[doc(hidden)]
pub fn seal_with<R: RngCore + CryptoRng>(
    author: &HybridSigningKey,
    recipients: &[RecipientPublic],
    ctx: &Context,
    plaintext: &[u8],
    rng: &mut R,
    quirks: Quirks,
) -> Result<Vec<u8>, SealError> {
    if recipients.is_empty() {
        return Err(SealError::NoRecipients);
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(SealError::TooManyRecipients);
    }
    let bucket = bucket_for(plaintext.len())?.max(quirks.min_bucket.min(3));
    let mut sorted: Vec<([u8; 32], &RecipientPublic)> = recipients.iter().map(|r| (r.fingerprint(), r)).collect();
    sorted.sort_by_key(|a| a.0);
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(SealError::DuplicateRecipient);
    }
    let header = header_bytes(ctx, bucket, sorted.len() as u16);
    let author_fp = author.public().fingerprint();

    let mut content_key = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *content_key);
    if let Some(k) = quirks.content_key {
        *content_key = k;
    }

    let mut entries = Vec::with_capacity(sorted.len() * ENTRY_LEN);
    let order: Vec<&([u8; 32], &RecipientPublic)> = if quirks.reverse { sorted.iter().rev().collect() } else { sorted.iter().collect() };
    for (fp, r) in order {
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
        let mut out = [0u8; WRAP_LEN + 16];
        let n = hs.write_message(&content_key[..], &mut out).map_err(|_| SealError::Decrypt)?;
        debug_assert_eq!(n, WRAP_LEN);
        entries.extend_from_slice(fp);
        entries.extend_from_slice(&ct);
        entries.extend_from_slice(&out[..n]);
    }

    let size = BUCKETS[bucket as usize];
    let mut padded = Zeroizing::new(vec![quirks.filler; size]);
    padded[..4].copy_from_slice(&quirks.declared_len.unwrap_or(plaintext.len() as u32).to_le_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    if let Some(e) = quirks.entries {
        entries = e.to_vec();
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

/// What the header of an envelope says, for a store that routes and orders objects. Nothing
/// is verified: the store reads the same bytes anybody reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub suite: u8,
    pub context: Context,
    pub bucket: usize,
    pub author: [u8; 32],
    pub recipients: Vec<[u8; 32]>,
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

/// Read the header of an envelope (suite, context, author and recipient fingerprints),
/// checking only its shape.
pub fn header(env: &[u8]) -> Result<Header, SealError> {
    let p = parse(env)?;
    let recipients = (0..p.n).map(|i| p.entries[i * ENTRY_LEN..i * ENTRY_LEN + 32].try_into().expect("32")).collect();
    Ok(Header { suite: SUITE_1, context: p.context, bucket: BUCKETS[p.bucket as usize], author: p.author, recipients })
}

/// Open an envelope. `ctx` is what the caller asked for (which topology, which kind, which
/// object, which epoch and serial); `author` is the key the caller expects, validated against
/// the signed chain. Every cryptographic failure after the signature is [`SealError::Decrypt`].
pub fn open(env: &[u8], me: &RecipientSecret, ctx: &Context, author: &HybridPublicKey) -> Result<Vec<u8>, SealError> {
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
    if p.author != author.fingerprint() {
        return Err(SealError::WrongAuthor);
    }
    let sig = HybridSignature::decode(p.sig).map_err(|_| SealError::Malformed("signature"))?;
    author.verify(SIG_DOMAIN, p.signed, &sig).map_err(|_| SealError::BadSignature)?;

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
    Ok(padded[4..4 + len].to_vec())
}
