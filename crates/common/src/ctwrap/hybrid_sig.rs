//! Hybrid signatures: Ed25519 **and** ML-DSA-65 (FIPS 204). A signature is valid only if both
//! components verify, so it holds as long as either scheme does.
//!
//! Every wire object starts with an algorithm byte ([`SigAlg`]); an unknown value is a
//! decoding error, never a fallback to a weaker check.
//!
//! Both components sign the same framed message:
//!
//! ```text
//! len("ct-hybrid-sig-v1") ‖ "ct-hybrid-sig-v1" ‖ alg ‖ fingerprint(public key) ‖
//!     len(domain) ‖ domain ‖ len(message) ‖ message
//! ```
//!
//! The domain names the object being signed (a grant, an invitation, a manifest), so a
//! signature for one kind of object is never valid for another. The frame starts with a
//! length-prefixed label that no v1 object uses (v1 preimages are ASCII strings such as
//! `ct-grant:v1|...`), so the Ed25519 half of a hybrid signature cannot be lifted out and
//! presented as a v1 signature, and no v1 signature is a valid half of a hybrid one. Binding
//! the public key fingerprint ties each half to the exact pair of keys.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_65 as lc;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::preimage::Preimage;

/// ML-DSA-65 verification key length.
pub const MLDSA65_PK_LEN: usize = 1952;
/// ML-DSA-65 expanded signing key length.
pub const MLDSA65_SK_LEN: usize = 4032;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;

const FRAME_DOMAIN: &[u8] = b"ct-hybrid-sig-v1";
const FINGERPRINT_DOMAIN: &[u8] = b"ct-hybrid-pk-v1";

/// The signature algorithm of a hybrid key or signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SigAlg {
    /// Ed25519 together with ML-DSA-65; both must verify.
    Ed25519MlDsa65 = 1,
}

impl SigAlg {
    /// The wire byte.
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    /// Parse the wire byte; anything unknown is refused.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(SigAlg::Ed25519MlDsa65),
            _ => None,
        }
    }

    /// Stable label for signing bytes and logs.
    pub fn label(self) -> &'static str {
        match self {
            SigAlg::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
        }
    }
}

/// Why a hybrid operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridSigError {
    /// Wire bytes were not a well-formed key or signature.
    Malformed,
    /// The algorithm byte names an algorithm this build does not know.
    UnknownAlgorithm,
    /// Key and signature name different algorithms.
    AlgorithmMismatch,
    /// The Ed25519 public key is not a valid curve point.
    BadKey,
    /// The Ed25519 component did not verify.
    Ed25519Invalid,
    /// The ML-DSA-65 component did not verify.
    MlDsaInvalid,
    /// Signing failed (ML-DSA rejection sampling exhausted; practically unreachable).
    Signing,
}

impl std::fmt::Display for HybridSigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            HybridSigError::Malformed => "hybrid key or signature bytes malformed",
            HybridSigError::UnknownAlgorithm => "unknown hybrid signature algorithm",
            HybridSigError::AlgorithmMismatch => "hybrid key and signature algorithms differ",
            HybridSigError::BadKey => "Ed25519 public key invalid",
            HybridSigError::Ed25519Invalid => "Ed25519 component of the hybrid signature invalid",
            HybridSigError::MlDsaInvalid => "ML-DSA-65 component of the hybrid signature invalid",
            HybridSigError::Signing => "hybrid signing failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for HybridSigError {}

/// The raw ML-DSA-65 primitive, exactly as the hybrid layer calls it. Public only so the
/// NIST ACVP vectors can be run through the same three functions (`tests/ctwrap_kat.rs`).
#[doc(hidden)]
pub mod mldsa_raw {
    use super::*;

    /// `ML-DSA.KeyGen_internal(seed)` → (verification key, expanded signing key).
    pub fn keygen(seed: &[u8; 32]) -> (Box<[u8; MLDSA65_PK_LEN]>, Box<Zeroizing<[u8; MLDSA65_SK_LEN]>>) {
        let kp = lc::generate_key_pair(*seed);
        (Box::new(*kp.verification_key.as_ref()), Box::new(Zeroizing::new(*kp.signing_key.as_ref())))
    }

    /// `ML-DSA.Sign(sk, message, context)` with explicit randomness `rnd` (all zero for the
    /// deterministic variant).
    pub fn sign(
        sk: &[u8; MLDSA65_SK_LEN],
        message: &[u8],
        context: &[u8],
        rnd: [u8; 32],
    ) -> Option<Box<[u8; MLDSA65_SIG_LEN]>> {
        let sk = lc::MLDSA65SigningKey::new(*sk);
        lc::sign(&sk, message, context, rnd).ok().map(|s| Box::new(*s.as_ref()))
    }

    /// `ML-DSA.Verify(pk, message, signature, context)`.
    pub fn verify(pk: &[u8; MLDSA65_PK_LEN], message: &[u8], context: &[u8], sig: &[u8; MLDSA65_SIG_LEN]) -> bool {
        let pk = lc::MLDSA65VerificationKey::new(*pk);
        let sig = lc::MLDSA65Signature::new(*sig);
        lc::verify(&pk, message, context, &sig).is_ok()
    }
}

/// A hybrid public key.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    alg: SigAlg,
    ed25519: [u8; 32],
    mldsa65: Box<[u8; MLDSA65_PK_LEN]>,
}

impl HybridPublicKey {
    /// Wire length of [`HybridPublicKey::encode`].
    pub const WIRE_LEN: usize = 1 + 32 + MLDSA65_PK_LEN;

    /// Assemble a key from its parts. The Ed25519 half must be a valid point.
    pub fn from_parts(ed25519: [u8; 32], mldsa65: &[u8]) -> Result<Self, HybridSigError> {
        VerifyingKey::from_bytes(&ed25519).map_err(|_| HybridSigError::BadKey)?;
        let mldsa65: [u8; MLDSA65_PK_LEN] = mldsa65.try_into().map_err(|_| HybridSigError::Malformed)?;
        Ok(Self { alg: SigAlg::Ed25519MlDsa65, ed25519, mldsa65: Box::new(mldsa65) })
    }

    /// The algorithm.
    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The Ed25519 half.
    pub fn ed25519(&self) -> &[u8; 32] {
        &self.ed25519
    }

    /// The ML-DSA-65 half.
    pub fn mldsa65(&self) -> &[u8; MLDSA65_PK_LEN] {
        &self.mldsa65
    }

    /// `alg(1) ‖ ed25519(32) ‖ ml-dsa-65(1952)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(self.alg.as_byte());
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65[..]);
        out
    }

    /// Inverse of [`HybridPublicKey::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.is_empty() {
            return Err(HybridSigError::Malformed);
        }
        SigAlg::from_byte(bytes[0]).ok_or(HybridSigError::UnknownAlgorithm)?;
        if bytes.len() != Self::WIRE_LEN {
            return Err(HybridSigError::Malformed);
        }
        let ed25519: [u8; 32] = bytes[1..33].try_into().expect("32 bytes");
        Self::from_parts(ed25519, &bytes[33..])
    }

    /// SHA-256 fingerprint of the encoded key, domain separated.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Preimage::new(FINGERPRINT_DOMAIN).finish());
        h.update(self.encode());
        h.finalize().into()
    }

    /// Verify `signature` over `message` under `domain`. Both components are always checked.
    pub fn verify(&self, domain: &[u8], message: &[u8], signature: &HybridSignature) -> Result<(), HybridSigError> {
        if signature.alg != self.alg {
            return Err(HybridSigError::AlgorithmMismatch);
        }
        let framed = framed_message(self, domain, message);
        let ed_ok = match VerifyingKey::from_bytes(&self.ed25519) {
            Ok(vk) => vk.verify_strict(&framed, &ed25519_dalek::Signature::from_bytes(&signature.ed25519)).is_ok(),
            Err(_) => return Err(HybridSigError::BadKey),
        };
        let pq_ok = mldsa_raw::verify(&self.mldsa65, &framed, FRAME_DOMAIN, &signature.mldsa65);
        match (ed_ok, pq_ok) {
            (true, true) => Ok(()),
            (false, _) => Err(HybridSigError::Ed25519Invalid),
            (true, false) => Err(HybridSigError::MlDsaInvalid),
        }
    }
}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridPublicKey({}, {}..)", self.alg.label(), crate::hex::encode(&self.fingerprint()[..8]))
    }
}

/// The message both components sign.
fn framed_message(key: &HybridPublicKey, domain: &[u8], message: &[u8]) -> Vec<u8> {
    Preimage::new(FRAME_DOMAIN)
        .tag(key.alg.as_byte())
        .fixed(&key.fingerprint())
        .var_bytes(domain)
        .var_bytes(message)
        .finish()
}

/// A hybrid signature.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    alg: SigAlg,
    ed25519: [u8; 64],
    mldsa65: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl HybridSignature {
    /// Wire length of [`HybridSignature::encode`].
    pub const WIRE_LEN: usize = 1 + 64 + MLDSA65_SIG_LEN;

    /// The algorithm.
    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    /// `alg(1) ‖ ed25519(64) ‖ ml-dsa-65(3309)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(self.alg.as_byte());
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65[..]);
        out
    }

    /// Inverse of [`HybridSignature::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.is_empty() {
            return Err(HybridSigError::Malformed);
        }
        let alg = SigAlg::from_byte(bytes[0]).ok_or(HybridSigError::UnknownAlgorithm)?;
        if bytes.len() != Self::WIRE_LEN {
            return Err(HybridSigError::Malformed);
        }
        let ed25519: [u8; 64] = bytes[1..65].try_into().expect("64 bytes");
        let mldsa65: [u8; MLDSA65_SIG_LEN] = bytes[65..].try_into().expect("length checked");
        Ok(Self { alg, ed25519, mldsa65: Box::new(mldsa65) })
    }
}

impl std::fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridSignature({}, {}..)", self.alg.label(), crate::hex::encode(&self.ed25519[..8]))
    }
}

/// A hybrid signing key. Stored as a 64-byte secret (`ed25519 seed ‖ ml-dsa seed`); all secret
/// material is wiped on drop.
pub struct HybridSigningKey {
    secret: Zeroizing<[u8; 64]>,
    ed25519: SigningKey,
    mldsa65: Box<Zeroizing<[u8; MLDSA65_SK_LEN]>>,
    public: HybridPublicKey,
}

impl HybridSigningKey {
    /// Length of [`HybridSigningKey::to_secret_bytes`].
    pub const SECRET_LEN: usize = 64;

    /// Generate a fresh key.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut secret = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *secret);
        Self::from_secret_bytes(&secret)
    }

    /// Rebuild the key from its 64-byte secret.
    pub fn from_secret_bytes(secret: &[u8; 64]) -> Self {
        let ed_seed: Zeroizing<[u8; 32]> = Zeroizing::new(secret[..32].try_into().expect("32 bytes"));
        let pq_seed: Zeroizing<[u8; 32]> = Zeroizing::new(secret[32..].try_into().expect("32 bytes"));
        let ed25519 = SigningKey::from_bytes(&ed_seed);
        let (pq_pk, pq_sk) = mldsa_raw::keygen(&pq_seed);
        let public =
            HybridPublicKey { alg: SigAlg::Ed25519MlDsa65, ed25519: ed25519.verifying_key().to_bytes(), mldsa65: pq_pk };
        Self { secret: Zeroizing::new(*secret), ed25519, mldsa65: pq_sk, public }
    }

    /// The 64-byte secret to persist. Treat like any private key.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(*self.secret)
    }

    /// The public key.
    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Sign `message` under `domain`. ML-DSA runs in its hedged mode with 32 fresh bytes
    /// from `rng`.
    pub fn sign<R: RngCore + CryptoRng>(
        &self,
        domain: &[u8],
        message: &[u8],
        rng: &mut R,
    ) -> Result<HybridSignature, HybridSigError> {
        let mut rnd = [0u8; 32];
        rng.fill_bytes(&mut rnd);
        self.sign_with_randomness(domain, message, rnd)
    }

    /// [`HybridSigningKey::sign`] with the ML-DSA randomness supplied by the caller, so test
    /// vectors are reproducible. Not for production use.
    #[doc(hidden)]
    pub fn sign_with_randomness(
        &self,
        domain: &[u8],
        message: &[u8],
        rnd: [u8; 32],
    ) -> Result<HybridSignature, HybridSigError> {
        let framed = framed_message(&self.public, domain, message);
        let ed25519 = self.ed25519.sign(&framed).to_bytes();
        let mldsa65 = mldsa_raw::sign(&self.mldsa65, &framed, FRAME_DOMAIN, rnd).ok_or(HybridSigError::Signing)?;
        Ok(HybridSignature { alg: self.public.alg, ed25519, mldsa65 })
    }
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridSigningKey {{ public: {:?}, secret: .. }}", self.public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    fn key(n: u8) -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[n; 64])
    }

    #[test]
    fn a_signature_verifies_under_its_key_domain_and_message() {
        let k = key(1);
        let sig = k.sign(b"dom", b"message", &mut rng(1)).unwrap();
        assert_eq!(k.public().verify(b"dom", b"message", &sig), Ok(()));
    }

    #[test]
    fn a_different_message_domain_or_key_is_rejected() {
        let k = key(1);
        let sig = k.sign(b"dom", b"message", &mut rng(1)).unwrap();
        assert_eq!(k.public().verify(b"dom", b"messagf", &sig), Err(HybridSigError::Ed25519Invalid));
        assert_eq!(k.public().verify(b"dom2", b"message", &sig), Err(HybridSigError::Ed25519Invalid));
        assert_eq!(key(2).public().verify(b"dom", b"message", &sig), Err(HybridSigError::Ed25519Invalid));
    }

    /// The property the type exists for: one valid half is not enough.
    #[test]
    fn each_half_alone_is_rejected() {
        let k = key(3);
        let good = k.sign(b"dom", b"message", &mut rng(3)).unwrap();

        // Valid Ed25519 half, broken ML-DSA half.
        let mut pq_broken = good.clone();
        pq_broken.mldsa65[100] ^= 1;
        assert_eq!(k.public().verify(b"dom", b"message", &pq_broken), Err(HybridSigError::MlDsaInvalid));

        // Valid ML-DSA half, broken Ed25519 half.
        let mut ed_broken = good.clone();
        ed_broken.ed25519[5] ^= 1;
        assert_eq!(k.public().verify(b"dom", b"message", &ed_broken), Err(HybridSigError::Ed25519Invalid));

        // An attacker who owns only an Ed25519 key (classical break of the operator's
        // Ed25519 half, modelled by re-signing with the real Ed25519 seed) cannot produce a
        // valid hybrid signature without the ML-DSA key.
        let other_pq = HybridSigningKey::from_secret_bytes(&{
            let mut s = [3u8; 64];
            s[32..].fill(9);
            s
        });
        let forged = other_pq.sign(b"dom", b"message", &mut rng(4)).unwrap();
        assert_eq!(other_pq.public().ed25519(), k.public().ed25519(), "same Ed25519 half");
        assert!(k.public().verify(b"dom", b"message", &forged).is_err());

        // And the mirror image: the real ML-DSA key with a different Ed25519 key.
        let other_ed = HybridSigningKey::from_secret_bytes(&{
            let mut s = [3u8; 64];
            s[..32].fill(9);
            s
        });
        let forged = other_ed.sign(b"dom", b"message", &mut rng(5)).unwrap();
        assert_eq!(other_ed.public().mldsa65(), k.public().mldsa65(), "same ML-DSA half");
        assert!(k.public().verify(b"dom", b"message", &forged).is_err());
    }

    /// The Ed25519 half of a hybrid signature is not a signature over the bare message, so it
    /// cannot be presented to a v1 verifier; and a v1 signature is not a valid Ed25519 half.
    #[test]
    fn the_ed25519_half_is_not_interchangeable_with_a_plain_ed25519_signature() {
        let k = key(4);
        let msg = b"ct-grant:v1|aa|bb|initiate|rw|0|1";
        let sig = k.sign(b"ct-grant-v2", msg, &mut rng(6)).unwrap();
        let vk = VerifyingKey::from_bytes(k.public().ed25519()).unwrap();
        assert!(vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig.ed25519)).is_err());

        let plain = SigningKey::from_bytes(&[4u8; 32]).sign(msg).to_bytes();
        let spliced = HybridSignature { alg: sig.alg, ed25519: plain, mldsa65: sig.mldsa65.clone() };
        assert_eq!(k.public().verify(b"ct-grant-v2", msg, &spliced), Err(HybridSigError::Ed25519Invalid));
    }

    #[test]
    fn keys_and_signatures_round_trip_and_reject_malformed_bytes() {
        let k = key(5);
        let sig = k.sign(b"d", b"m", &mut rng(7)).unwrap();
        let pk_bytes = k.public().encode();
        let sig_bytes = sig.encode();
        assert_eq!(pk_bytes.len(), HybridPublicKey::WIRE_LEN);
        assert_eq!(sig_bytes.len(), HybridSignature::WIRE_LEN);
        assert_eq!(&HybridPublicKey::decode(&pk_bytes).unwrap(), k.public());
        assert_eq!(HybridSignature::decode(&sig_bytes).unwrap(), sig);

        assert_eq!(HybridPublicKey::decode(&pk_bytes[..100]), Err(HybridSigError::Malformed));
        assert_eq!(HybridSignature::decode(&sig_bytes[..100]), Err(HybridSigError::Malformed));
        assert_eq!(HybridPublicKey::decode(&[]), Err(HybridSigError::Malformed));
        let mut unknown = pk_bytes.clone();
        unknown[0] = 2;
        assert_eq!(HybridPublicKey::decode(&unknown), Err(HybridSigError::UnknownAlgorithm));
        let mut unknown = sig_bytes.clone();
        unknown[0] = 0;
        assert_eq!(HybridSignature::decode(&unknown), Err(HybridSigError::UnknownAlgorithm));
        let mut longer = sig_bytes.clone();
        longer.push(0);
        assert_eq!(HybridSignature::decode(&longer), Err(HybridSigError::Malformed));
    }

    #[test]
    fn the_secret_bytes_reproduce_the_key_and_signing_with_fixed_randomness_is_deterministic() {
        let k = HybridSigningKey::generate(&mut rng(8));
        let again = HybridSigningKey::from_secret_bytes(&k.to_secret_bytes());
        assert_eq!(k.public(), again.public());
        let a = k.sign_with_randomness(b"d", b"m", [7; 32]).unwrap();
        let b = again.sign_with_randomness(b"d", b"m", [7; 32]).unwrap();
        assert_eq!(a, b);
        let c = k.sign_with_randomness(b"d", b"m", [8; 32]).unwrap();
        assert_ne!(a, c, "hedged signing depends on the randomness");
        assert_eq!(k.public().verify(b"d", b"m", &c), Ok(()));
    }

    #[test]
    fn debug_output_never_prints_the_secret() {
        let k = key(6);
        let text = format!("{k:?}");
        assert!(!text.contains(&crate::hex::encode(&[6u8; 8])));
    }
}
