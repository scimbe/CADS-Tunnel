//! The operator's statement about the browser shell it delivers.
//!
//! A browser gets the code that makes it a member of a channel from the provider's web
//! entrance, over TLS with a WebPKI certificate: classic authentication. The invite code is
//! the one thing a browser holds that did not come that way. It carries the channel id, the
//! channel id fixes the operator's hybrid key ([`WrapChannelDescriptor::verify_against`]),
//! and with this statement the operator signs, Ed25519 and ML-DSA-65, the manifest of the
//! shell bundle it delivers: the SHA-256 of every file.
//!
//! The shell and the service worker check the statement before an invite code is redeemed,
//! before a worker is registered, before a worker installs and before a worker follows the
//! provider to another build. A bundle the operator did not sign starts nothing.
//!
//! What this cannot do: the code that checks is itself delivered over that TLS connection.
//! Who can forge the origin's certificate and replaces the page or the worker script as a
//! whole runs code that checks nothing. A browser has no place for a pin that survives that;
//! the native member (`ct-agent wrap`) has. See ADR-0028, "Browser path".

use sha2::{Digest, Sha256};

use super::channel_id::WrapChannelDescriptor;
use super::hybrid_sig::{HybridSigError, HybridSignature, HybridSigningKey};
use crate::channel::ChannelId;

/// Domain separation of the statement.
pub const SHELL_STATEMENT_DOMAIN: &[u8] = b"ct-wrap-shell-v1";

/// Why a statement is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellStatementError {
    /// The descriptor is not the one of the channel id.
    Channel,
    /// Not a hybrid signature.
    Malformed,
    /// The signature does not verify with the channel's operator key over this channel and
    /// this manifest.
    BadSignature,
}

impl std::fmt::Display for ShellStatementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ShellStatementError::Channel => "the descriptor does not belong to the channel id",
            ShellStatementError::Malformed => "the shell statement is not a hybrid signature",
            ShellStatementError::BadSignature => "the channel's operator did not sign this shell",
        })
    }
}

impl std::error::Error for ShellStatementError {}

/// What is signed: the channel id and the SHA-256 of the manifest bytes. The channel id binds
/// the statement to one channel: an operator key is the key of exactly one.
fn signed_bytes(channel: &ChannelId, manifest: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&channel.0);
    out[32..].copy_from_slice(&Sha256::digest(manifest));
    out
}

/// Sign the statement for `manifest` (the bytes of the bundle's `manifest.json`).
pub fn sign_shell<R: rand::RngCore + rand::CryptoRng>(
    operator: &HybridSigningKey,
    channel: &ChannelId,
    manifest: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HybridSigError> {
    Ok(operator.sign(SHELL_STATEMENT_DOMAIN, &signed_bytes(channel, manifest), rng)?.encode())
}

/// Verify a statement: `descriptor` must be the descriptor of `channel` (the id from the
/// invite code or the stored grant), and its operator key must have signed `manifest`.
pub fn verify_shell(
    channel: &ChannelId,
    descriptor: &WrapChannelDescriptor,
    manifest: &[u8],
    statement: &[u8],
) -> Result<(), ShellStatementError> {
    descriptor.verify_against(channel).map_err(|_| ShellStatementError::Channel)?;
    let signature = HybridSignature::decode(statement).map_err(|_| ShellStatementError::Malformed)?;
    descriptor
        .operator
        .verify(SHELL_STATEMENT_DOMAIN, &signed_bytes(channel, manifest), &signature)
        .map_err(|_| ShellStatementError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags};
    use crate::ctwrap::e2e::SUITE_ID_E2E1;
    use crate::ctwrap::mlkem::MlKemKeypair;
    use rand::SeedableRng;

    fn rng() -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([7; 32])
    }

    fn channel(seed: u8) -> (HybridSigningKey, WrapChannelDescriptor, ChannelId) {
        let operator = HybridSigningKey::from_secret_bytes(&[seed; 64]);
        let descriptor = WrapChannelDescriptor {
            operator: operator.public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(false),
            holder: [0x21; 32],
            noise: [0x22; 32],
            mlkem: MlKemKeypair::from_seed(&[0x23; 64]).public().clone(),
            edge_ca_hash: edge_ca_list_hash(&[b"ca".to_vec()]),
            salt: [seed; 32],
        };
        let id = descriptor.channel_id();
        (operator, descriptor, id)
    }

    const MANIFEST: &[u8] = br#"{"v":1,"build":"00","files":{}}"#;

    #[test]
    fn the_operators_statement_verifies_for_its_channel_and_its_manifest_only() {
        let (operator, descriptor, id) = channel(0x51);
        let statement = sign_shell(&operator, &id, MANIFEST, &mut rng()).unwrap();
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &statement), Ok(()));

        // Another manifest: one byte of a hash changed, or a whole other build.
        let mut other = MANIFEST.to_vec();
        other[20] ^= 1;
        assert_eq!(verify_shell(&id, &descriptor, &other, &statement), Err(ShellStatementError::BadSignature));

        // Another channel's operator signed the same manifest: not this channel's statement.
        let (foreign, foreign_descriptor, foreign_id) = channel(0x52);
        let theirs = sign_shell(&foreign, &foreign_id, MANIFEST, &mut rng()).unwrap();
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &theirs), Err(ShellStatementError::BadSignature));
        // A descriptor that is not the one of the id the browser trusts (the id is the anchor).
        assert_eq!(verify_shell(&id, &foreign_descriptor, MANIFEST, &theirs), Err(ShellStatementError::Channel));
        // The same operator key signing for another channel id does not carry over.
        let moved = sign_shell(&operator, &foreign_id, MANIFEST, &mut rng()).unwrap();
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &moved), Err(ShellStatementError::BadSignature));

        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, b"sig"), Err(ShellStatementError::Malformed));
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &[]), Err(ShellStatementError::Malformed));
    }

    /// Both halves must hold: a statement whose Ed25519 half is right and whose ML-DSA half is
    /// not (what an attacker who breaks Ed25519 can make) is refused, and the other way round.
    #[test]
    fn a_statement_with_one_valid_half_is_refused() {
        let (operator, descriptor, id) = channel(0x51);
        let good = sign_shell(&operator, &id, MANIFEST, &mut rng()).unwrap();
        let other = sign_shell(&operator, &id, b"another manifest", &mut rng()).unwrap();
        assert_eq!(good.len(), other.len());
        // The encoding is: algorithm byte, 64 bytes Ed25519, then ML-DSA-65.
        let split = 1 + 64;
        let ed_only = [&good[..split], &other[split..]].concat();
        let mldsa_only = [&other[..split], &good[split..]].concat();
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &ed_only), Err(ShellStatementError::BadSignature));
        assert_eq!(verify_shell(&id, &descriptor, MANIFEST, &mldsa_only), Err(ShellStatementError::BadSignature));
    }
}
