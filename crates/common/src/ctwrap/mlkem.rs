//! ML-KEM-768 (FIPS 203) for the `ct-e2e/1` suite.
//!
//! A thin, typed layer over `libcrux-ml-kem`: fixed-size keys and ciphertexts, the FIPS 203
//! input checks applied where a value enters (an encapsulation key is checked when it is
//! parsed, §7.2; an expanded decapsulation key when it is imported, §7.3), and secrets held
//! in memory that is wiped on drop. `tests/ctwrap_kat.rs` runs the NIST ACVP vectors through
//! exactly these functions; `tests/ctwrap_cross.rs` cross-checks them against `aws-lc-rs` and
//! RustCrypto `ml-kem`.
//!
//! Not covered: constant-time behaviour is the property of the underlying crate and was not
//! measured here, neither natively nor under a wasm JIT.

use libcrux_ml_kem::mlkem768 as lc;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroizing;

/// Encapsulation (public) key length.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Expanded decapsulation (private) key length.
pub const MLKEM768_DK_LEN: usize = 2400;
/// Ciphertext length.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Shared secret length.
pub const MLKEM768_SS_LEN: usize = 32;
/// Key generation seed length (`d ‖ z`, FIPS 203 `ML-KEM.KeyGen_internal`).
pub const MLKEM768_SEED_LEN: usize = 64;

/// A value was not a well-formed ML-KEM-768 object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemError {
    /// Wrong length.
    Length,
    /// An encapsulation key failed the FIPS 203 §7.2 modulus check.
    InvalidEncapsulationKey,
    /// An expanded decapsulation key failed the FIPS 203 §7.3 hash check.
    InvalidDecapsulationKey,
}

impl std::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MlKemError::Length => write!(f, "ML-KEM-768 value has the wrong length"),
            MlKemError::InvalidEncapsulationKey => write!(f, "ML-KEM-768 encapsulation key is invalid"),
            MlKemError::InvalidDecapsulationKey => write!(f, "ML-KEM-768 decapsulation key is invalid"),
        }
    }
}

impl std::error::Error for MlKemError {}

/// An ML-KEM-768 ciphertext.
pub type MlKemCiphertext = [u8; MLKEM768_CT_LEN];

/// An ML-KEM-768 shared secret; wiped on drop.
pub struct MlKemSharedSecret(Zeroizing<[u8; MLKEM768_SS_LEN]>);

impl MlKemSharedSecret {
    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; MLKEM768_SS_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKemSharedSecret(..)")
    }
}

/// A validated ML-KEM-768 encapsulation key. Constructing one runs the FIPS 203 §7.2 check,
/// so every value of this type is safe to encapsulate against.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKemPublicKey(Box<[u8; MLKEM768_EK_LEN]>);

impl MlKemPublicKey {
    /// Parse and validate an encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlKemError> {
        let raw: [u8; MLKEM768_EK_LEN] = bytes.try_into().map_err(|_| MlKemError::Length)?;
        if !lc::validate_public_key(&lc::MlKem768PublicKey::from(raw)) {
            return Err(MlKemError::InvalidEncapsulationKey);
        }
        Ok(Self(Box::new(raw)))
    }

    /// The key bytes.
    pub fn as_bytes(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.0
    }

    /// Encapsulate against this key with fresh randomness from `rng`.
    pub fn encapsulate<R: RngCore + CryptoRng>(&self, rng: &mut R) -> (MlKemCiphertext, MlKemSharedSecret) {
        let mut m = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *m);
        self.encapsulate_derand(&m)
    }

    /// `ML-KEM.Encaps_internal` with caller-supplied randomness `m`. For known-answer tests
    /// only: a production caller uses [`MlKemPublicKey::encapsulate`].
    #[doc(hidden)]
    pub fn encapsulate_derand(&self, m: &[u8; 32]) -> (MlKemCiphertext, MlKemSharedSecret) {
        let (ct, ss) = lc::encapsulate(&lc::MlKem768PublicKey::from(&*self.0), *m);
        (*ct.as_slice(), MlKemSharedSecret(Zeroizing::new(ss)))
    }
}

impl std::fmt::Debug for MlKemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKemPublicKey({}..)", crate::hex::encode(&self.0[..8]))
    }
}

/// An ML-KEM-768 key pair. The seed and the expanded decapsulation key are wiped on drop.
pub struct MlKemKeypair {
    /// `d ‖ z`. Absent for a key imported in expanded form.
    seed: Option<Zeroizing<[u8; MLKEM768_SEED_LEN]>>,
    dk: Box<Zeroizing<[u8; MLKEM768_DK_LEN]>>,
    ek: MlKemPublicKey,
}

impl MlKemKeypair {
    /// Generate a fresh key pair.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed(&seed)
    }

    /// Derive the key pair from its 64-byte seed `d ‖ z`. This is the storage form: persist
    /// the seed, not the expanded key.
    pub fn from_seed(seed: &[u8; MLKEM768_SEED_LEN]) -> Self {
        let kp = lc::generate_key_pair(*seed);
        let dk = Box::new(Zeroizing::new(*kp.sk()));
        let ek = MlKemPublicKey(Box::new(*kp.pk()));
        Self { seed: Some(Zeroizing::new(*seed)), dk, ek }
    }

    /// Import an expanded decapsulation key (`dk_pke ‖ ek ‖ H(ek) ‖ z`), running the
    /// FIPS 203 §7.3 checks. Used for interoperability tests; [`MlKemKeypair::from_seed`] is
    /// the normal path.
    pub fn from_expanded(dk: &[u8]) -> Result<Self, MlKemError> {
        let raw: [u8; MLKEM768_DK_LEN] = dk.try_into().map_err(|_| MlKemError::Length)?;
        let dk = Box::new(Zeroizing::new(raw));
        let ek = MlKemPublicKey::from_bytes(&dk[1152..1152 + MLKEM768_EK_LEN])
            .map_err(|_| MlKemError::InvalidDecapsulationKey)?;
        // libcrux's check takes a ciphertext it does not use; only the key is inspected.
        let private = lc::MlKem768PrivateKey::from(&**dk);
        if !lc::validate_private_key(&private, &lc::MlKem768Ciphertext::from([0u8; MLKEM768_CT_LEN])) {
            return Err(MlKemError::InvalidDecapsulationKey);
        }
        Ok(Self { seed: None, dk, ek })
    }

    /// The seed this key pair was derived from, if it was derived from one.
    pub fn seed(&self) -> Option<&[u8; MLKEM768_SEED_LEN]> {
        self.seed.as_deref()
    }

    /// The encapsulation key.
    pub fn public(&self) -> &MlKemPublicKey {
        &self.ek
    }

    /// The expanded decapsulation key bytes.
    #[doc(hidden)]
    pub fn expanded_secret(&self) -> &[u8; MLKEM768_DK_LEN] {
        &self.dk
    }

    /// Decapsulate. Never fails: a ciphertext that was not produced for this key yields a
    /// pseudo-random secret (implicit rejection), which the handshake then fails on.
    pub fn decapsulate(&self, ct: &MlKemCiphertext) -> MlKemSharedSecret {
        let ss = lc::decapsulate(&lc::MlKem768PrivateKey::from(&**self.dk), &lc::MlKem768Ciphertext::from(ct));
        MlKemSharedSecret(Zeroizing::new(ss))
    }
}

impl std::fmt::Debug for MlKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKemKeypair {{ public: {:?}, secret: .. }}", self.ek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    #[test]
    fn encapsulate_and_decapsulate_agree() {
        let mut r = rng(1);
        let kp = MlKemKeypair::generate(&mut r);
        let (ct, ss) = kp.public().encapsulate(&mut r);
        assert_eq!(kp.decapsulate(&ct).as_bytes(), ss.as_bytes());
    }

    #[test]
    fn a_tampered_ciphertext_yields_a_different_secret_not_an_error() {
        let mut r = rng(2);
        let kp = MlKemKeypair::generate(&mut r);
        let (mut ct, ss) = kp.public().encapsulate(&mut r);
        ct[17] ^= 0x40;
        assert_ne!(kp.decapsulate(&ct).as_bytes(), ss.as_bytes());
    }

    #[test]
    fn the_seed_reproduces_the_key_pair() {
        let kp = MlKemKeypair::generate(&mut rng(3));
        let again = MlKemKeypair::from_seed(kp.seed().unwrap());
        assert_eq!(kp.public(), again.public());
        assert_eq!(kp.expanded_secret(), again.expanded_secret());
    }

    #[test]
    fn an_encapsulation_key_with_a_coefficient_out_of_range_is_refused() {
        let kp = MlKemKeypair::generate(&mut rng(4));
        let mut ek = *kp.public().as_bytes();
        ek[0] = 0xff;
        ek[1] = 0xff;
        assert_eq!(MlKemPublicKey::from_bytes(&ek), Err(MlKemError::InvalidEncapsulationKey));
        assert_eq!(MlKemPublicKey::from_bytes(&ek[..100]), Err(MlKemError::Length));
    }

    #[test]
    fn an_expanded_key_round_trips_and_a_modified_hash_is_refused() {
        let kp = MlKemKeypair::generate(&mut rng(5));
        let imported = MlKemKeypair::from_expanded(kp.expanded_secret()).unwrap();
        assert_eq!(imported.public(), kp.public());
        assert!(imported.seed().is_none());
        let mut bad = *kp.expanded_secret();
        bad[1152 + MLKEM768_EK_LEN] ^= 1; // first byte of H(ek)
        assert_eq!(MlKemKeypair::from_expanded(&bad).unwrap_err(), MlKemError::InvalidDecapsulationKey);
    }

    #[test]
    fn debug_output_never_prints_secret_bytes() {
        let kp = MlKemKeypair::from_seed(&[0xAB; 64]);
        let (_, ss) = kp.public().encapsulate(&mut rng(6));
        let text = format!("{kp:?} {ss:?}");
        assert!(!text.contains(&crate::hex::encode(&kp.expanded_secret()[..8])));
        assert!(!text.contains(&crate::hex::encode(&ss.as_bytes()[..8])));
    }
}
