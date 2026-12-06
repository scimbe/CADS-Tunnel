//! The revocation list of a `legacy-forward` channel: the digests of its revoked grants at
//! one moment, under the operator's hybrid signature.
//!
//! ```text
//! "CTR1" ‖ channel(32) ‖ issued_at(u64 LE) ‖ n(u32 LE) ‖ n × digest(32) ‖ hybrid signature
//! ```
//!
//! The provider's `expose` signs a new list whenever a grant is revoked and every few seconds
//! otherwise. Whoever stores and serves it (the byte store inside `expose`, or a control
//! plane) holds no key: a member verifies the signature against the operator key in the
//! channel's descriptor and refuses a list older than it tolerates, so withholding the
//! current list ends the member's sessions instead of extending them. A store can check the
//! same signature before it keeps a list ([`RevocationList::verify_signature`]), and a
//! control plane takes the digests of a verified list as revocations for its edge: the
//! authority is the operator's signature on the list, not the account that uploaded it.

use super::channel_id::WrapChannelDescriptor;
use super::hybrid_sig::{HybridSignature, HybridSigningKey};
use crate::channel::ChannelId;

const MAGIC: &[u8; 4] = b"CTR1";
const DOMAIN: &[u8] = b"ct-wrap-revocations-v1";
/// Most digests one list carries. A channel past this many revoked, unexpired grants is
/// rotated (`expose rotate`): a new channel id starts with an empty list.
pub const MAX_REVOCATIONS: usize = 7000;
/// A list signed further in the future than this is refused (clock difference).
pub const MAX_FUTURE_SECS: u64 = 60;

/// Why a revocation list was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationError {
    /// Wire bytes malformed.
    Malformed,
    /// The hybrid signature does not verify under the descriptor's operator.
    BadSignature(String),
    /// The list is another channel's.
    WrongChannel,
    /// Signed longer ago than the verifier accepts: `(age, max)` in seconds.
    TooOld(u64, u64),
    /// Signed in the future.
    FromTheFuture,
    /// More than [`MAX_REVOCATIONS`] digests.
    TooMany,
    /// Signing failed.
    Sign(String),
}

impl std::fmt::Display for RevocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevocationError::Malformed => write!(f, "revocation list: malformed"),
            RevocationError::BadSignature(e) => write!(f, "revocation list: {e}"),
            RevocationError::WrongChannel => write!(f, "revocation list: another channel's"),
            RevocationError::TooOld(age, max) => write!(f, "revocation list: {age} s old, at most {max} s allowed"),
            RevocationError::FromTheFuture => write!(f, "revocation list: signed in the future"),
            RevocationError::TooMany => {
                write!(f, "more than {MAX_REVOCATIONS} revoked grants; rotate the channel")
            }
            RevocationError::Sign(e) => write!(f, "revocation list: cannot sign: {e}"),
        }
    }
}

impl std::error::Error for RevocationError {}

/// The revoked grants of a channel at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    /// The channel.
    pub channel: ChannelId,
    /// When the operator signed it (unix seconds).
    pub issued_at: u64,
    /// Digests of the revoked grants (`SignedChannelGrantV2::digest`).
    pub digests: Vec<[u8; 32]>,
}

impl RevocationList {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(44 + 32 * self.digests.len());
        m.extend_from_slice(&self.channel.0);
        m.extend_from_slice(&self.issued_at.to_le_bytes());
        m.extend_from_slice(&(self.digests.len() as u32).to_le_bytes());
        for d in &self.digests {
            m.extend_from_slice(d);
        }
        m
    }

    /// Sign the list: the wire bytes.
    pub fn sign<R: rand::RngCore + rand::CryptoRng>(
        &self,
        operator: &HybridSigningKey,
        rng: &mut R,
    ) -> Result<Vec<u8>, RevocationError> {
        if self.digests.len() > MAX_REVOCATIONS {
            return Err(RevocationError::TooMany);
        }
        let body = self.signing_bytes();
        let signature = operator.sign(DOMAIN, &body, rng).map_err(|e| RevocationError::Sign(e.to_string()))?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&body);
        out.extend_from_slice(&signature.encode());
        Ok(out)
    }

    /// Decode a list and verify that the operator of `descriptor` signed it for the channel
    /// `descriptor` describes. Says nothing about its age.
    pub fn verify_signature(descriptor: &WrapChannelDescriptor, bytes: &[u8]) -> Result<Self, RevocationError> {
        let sig_len = HybridSignature::WIRE_LEN;
        if bytes.len() < 4 + 44 + sig_len || &bytes[..4] != MAGIC {
            return Err(RevocationError::Malformed);
        }
        let (body, sig) = bytes[4..].split_at(bytes.len() - 4 - sig_len);
        let n = u32::from_le_bytes([body[40], body[41], body[42], body[43]]) as usize;
        if n > MAX_REVOCATIONS || body.len() != 44 + 32 * n {
            return Err(RevocationError::Malformed);
        }
        let signature = HybridSignature::decode(sig).map_err(|e| RevocationError::BadSignature(e.to_string()))?;
        descriptor
            .operator
            .verify(DOMAIN, body, &signature)
            .map_err(|e| RevocationError::BadSignature(e.to_string()))?;
        let mut channel = [0u8; 32];
        channel.copy_from_slice(&body[..32]);
        if ChannelId(channel) != descriptor.channel_id() {
            return Err(RevocationError::WrongChannel);
        }
        let mut at = [0u8; 8];
        at.copy_from_slice(&body[32..40]);
        let digests = body[44..]
            .chunks_exact(32)
            .map(|c| {
                let mut d = [0u8; 32];
                d.copy_from_slice(c);
                d
            })
            .collect();
        Ok(Self { channel: ChannelId(channel), issued_at: u64::from_le_bytes(at), digests })
    }

    /// [`RevocationList::verify_signature`], and the list is at most `max_age_secs` old at
    /// `now` and not from further in the future than [`MAX_FUTURE_SECS`].
    pub fn verify(
        descriptor: &WrapChannelDescriptor,
        bytes: &[u8],
        now: u64,
        max_age_secs: u64,
    ) -> Result<Self, RevocationError> {
        let list = Self::verify_signature(descriptor, bytes)?;
        if list.issued_at.saturating_add(max_age_secs) < now {
            return Err(RevocationError::TooOld(now - list.issued_at, max_age_secs));
        }
        if list.issued_at > now.saturating_add(MAX_FUTURE_SECS) {
            return Err(RevocationError::FromTheFuture);
        }
        Ok(list)
    }

    /// Whether the grant with `digest` is on the list.
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.digests.contains(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags};
    use crate::ctwrap::e2e::SUITE_ID_E2E1;
    use crate::ctwrap::mlkem::MlKemKeypair;
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    fn descriptor(op: &HybridSigningKey, salt: u8) -> WrapChannelDescriptor {
        WrapChannelDescriptor {
            operator: op.public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(false),
            holder: [0x21; 32],
            noise: [0x22; 32],
            mlkem: MlKemKeypair::from_seed(&[0x23; 64]).public().clone(),
            edge_ca_hash: edge_ca_list_hash(&[b"ca".to_vec()]),
            salt: [salt; 32],
        }
    }

    #[test]
    fn a_list_round_trips_and_is_bound_to_operator_channel_and_time() {
        let op = HybridSigningKey::from_secret_bytes(&[0x51; 64]);
        let d = descriptor(&op, 1);
        let list = RevocationList { channel: d.channel_id(), issued_at: 1_000, digests: vec![[7; 32], [9; 32]] };
        let bytes = list.sign(&op, &mut rng(1)).unwrap();
        let got = RevocationList::verify(&d, &bytes, 1_010, 30).unwrap();
        assert_eq!(got, list);
        assert!(got.contains(&[7; 32]) && !got.contains(&[8; 32]));

        // Age and clock.
        assert_eq!(RevocationList::verify(&d, &bytes, 1_031, 30), Err(RevocationError::TooOld(31, 30)));
        assert_eq!(RevocationList::verify(&d, &bytes, 1_030, 30).map(|l| l.issued_at), Ok(1_000));
        assert_eq!(RevocationList::verify(&d, &bytes, 939, 30), Err(RevocationError::FromTheFuture));
        // The signature check alone does not look at the clock.
        assert_eq!(RevocationList::verify_signature(&d, &bytes).unwrap(), list);

        // Another channel of the same operator; another operator.
        let other_channel = descriptor(&op, 2);
        assert_eq!(RevocationList::verify_signature(&other_channel, &bytes), Err(RevocationError::WrongChannel));
        let other_op = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let forged = list.sign(&other_op, &mut rng(2)).unwrap();
        assert!(matches!(RevocationList::verify_signature(&d, &forged), Err(RevocationError::BadSignature(_))));
    }

    #[test]
    fn a_tampered_or_truncated_list_is_refused() {
        let op = HybridSigningKey::from_secret_bytes(&[0x51; 64]);
        let d = descriptor(&op, 1);
        let list = RevocationList { channel: d.channel_id(), issued_at: 1_000, digests: vec![[7; 32]] };
        let bytes = list.sign(&op, &mut rng(1)).unwrap();
        // Removing the one digest (and fixing the count) must not verify: an empty list is
        // exactly what an attacker wants a member to see.
        let mut emptied = bytes[..4 + 40].to_vec();
        emptied.extend_from_slice(&0u32.to_le_bytes());
        emptied.extend_from_slice(&bytes[4 + 44 + 32..]);
        assert!(matches!(RevocationList::verify_signature(&d, &emptied), Err(RevocationError::BadSignature(_))));
        let mut flipped = bytes.clone();
        flipped[4 + 44] ^= 1;
        assert!(matches!(RevocationList::verify_signature(&d, &flipped), Err(RevocationError::BadSignature(_))));
        let mut newer = bytes.clone();
        newer[4 + 32] ^= 1;
        assert!(matches!(RevocationList::verify_signature(&d, &newer), Err(RevocationError::BadSignature(_))));
        for cut in [0, 3, 4 + 43, bytes.len() - 1] {
            assert_eq!(RevocationList::verify_signature(&d, &bytes[..cut]), Err(RevocationError::Malformed), "{cut}");
        }
        let mut wrong_magic = bytes.clone();
        wrong_magic[0] = b'X';
        assert_eq!(RevocationList::verify_signature(&d, &wrong_magic), Err(RevocationError::Malformed));
        let too_many = RevocationList { channel: d.channel_id(), issued_at: 1, digests: vec![[0; 32]; MAX_REVOCATIONS + 1] };
        assert_eq!(too_many.sign(&op, &mut rng(3)), Err(RevocationError::TooMany));
    }
}
