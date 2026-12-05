//! Grant format v2: a channel grant signed with the operator's hybrid key, for the
//! `legacy-forward` profile only.
//!
//! v1 ([`crate::channel::SignedChannelGrant`]) is untouched and remains the only format of
//! every existing channel. v2 exists next to it:
//!
//! | | v1 | v2 |
//! |---|---|---|
//! | signature | Ed25519 | Ed25519 + ML-DSA-65, both required |
//! | signing bytes | `ct-grant:v1\|...` | `ct-grant:v2\|...\|profile=legacy-forward\|pq=required\|suite=ct-e2e/1` |
//! | wire | 139 bytes, starts with the signature | starts with `"CTG2"`, 3456 bytes |
//!
//! [`GrantAny::decode`] tells the two apart by length and magic, so a verifier that knows
//! both (the edge) keeps decoding v1 byte for byte as before and learns v2 in addition.
//!
//! A ct-wrap endpoint accepts **only** v2 for a ct-wrap channel
//! ([`verify_grant_for_wrap_channel`]): a v1 grant naming the same 32-byte channel id is
//! refused, so a classical-only signature never authorizes a member there.

use sha2::{Digest, Sha256};

use super::channel_id::WrapChannelDescriptor;
use super::e2e::{SUITE_ID_E2E1, SUITE_NAME};
use super::hybrid_sig::{HybridPublicKey, HybridSigError, HybridSignature, HybridSigningKey};
use super::wire::Reader;
use super::PROFILE_LEGACY_FORWARD;
use crate::channel::{ChannelGrant, ChannelId, Direction, GrantError, Rights, SignedChannelGrant, UnixSeconds};

const GRANT_V2_MAGIC: &[u8; 4] = b"CTG2";
/// Signature domain of a grant v2.
pub(crate) const GRANT_V2_DOMAIN: &[u8] = b"ct-grant-v2";

pub(crate) fn direction_byte(d: Direction) -> u8 {
    match d {
        Direction::Initiate => 1,
        Direction::Accept => 2,
        Direction::Both => 3,
    }
}

pub(crate) fn direction_from_byte(b: u8) -> Option<Direction> {
    match b {
        1 => Some(Direction::Initiate),
        2 => Some(Direction::Accept),
        3 => Some(Direction::Both),
        _ => None,
    }
}

pub(crate) fn direction_label(d: Direction) -> &'static str {
    match d {
        Direction::Initiate => "initiate",
        Direction::Accept => "accept",
        Direction::Both => "both",
    }
}

pub(crate) fn rights_byte(r: Rights) -> u8 {
    match r {
        Rights::Read => 1,
        Rights::Write => 2,
        Rights::ReadWrite => 3,
    }
}

pub(crate) fn rights_from_byte(b: u8) -> Option<Rights> {
    match b {
        1 => Some(Rights::Read),
        2 => Some(Rights::Write),
        3 => Some(Rights::ReadWrite),
        _ => None,
    }
}

pub(crate) fn rights_label(r: Rights) -> &'static str {
    match r {
        Rights::Read => "r",
        Rights::Write => "w",
        Rights::ReadWrite => "rw",
    }
}

/// Why a grant v2 was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantV2Error {
    /// Wire bytes malformed.
    Malformed,
    /// The profile, the pq policy or the suite byte is not one this build knows.
    UnsupportedProfile,
    /// The hybrid signature does not verify under the operator key.
    BadSignature(HybridSigError),
    /// The grant has expired.
    Expired,
    /// The grant names a different channel than the one it is presented for.
    WrongChannel,
    /// The grant is bound to a different holder.
    WrongHolder,
    /// A v1 grant was presented where only v2 is acceptable.
    ClassicalGrantRefused,
    /// A v1 grant failed v1 verification.
    V1(V1Error),
}

/// [`GrantError`] without its non-`Copy` baggage, so [`GrantV2Error`] stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V1Error {
    /// v1 signature invalid.
    BadSignature,
    /// v1 grant expired.
    Expired,
    /// v1 operator key invalid.
    BadKey,
    /// v1 bytes malformed.
    Malformed,
    /// v1 grant replayed.
    Replayed,
}

impl From<GrantError> for V1Error {
    fn from(e: GrantError) -> Self {
        match e {
            GrantError::BadSignature => V1Error::BadSignature,
            GrantError::Expired => V1Error::Expired,
            GrantError::BadKey => V1Error::BadKey,
            GrantError::Malformed => V1Error::Malformed,
            GrantError::Replayed => V1Error::Replayed,
        }
    }
}

impl std::fmt::Display for GrantV2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantV2Error::Malformed => write!(f, "grant v2 bytes malformed"),
            GrantV2Error::UnsupportedProfile => write!(f, "grant v2 names an unsupported profile, policy or suite"),
            GrantV2Error::BadSignature(e) => write!(f, "grant v2 signature invalid: {e}"),
            GrantV2Error::Expired => write!(f, "grant v2 expired"),
            GrantV2Error::WrongChannel => write!(f, "grant v2 is for a different channel"),
            GrantV2Error::WrongHolder => write!(f, "grant v2 is bound to a different holder"),
            GrantV2Error::ClassicalGrantRefused => {
                write!(f, "a v1 grant cannot authorize a member of a {PROFILE_LEGACY_FORWARD} channel")
            }
            GrantV2Error::V1(e) => write!(f, "grant v1 rejected: {e:?}"),
        }
    }
}

impl std::error::Error for GrantV2Error {}

/// The claims of a grant v2: the v1 claims plus the profile. In this version the profile is
/// always `legacy-forward` with `pq=required` and suite `ct-e2e/1`; the fields are on the wire
/// and in the signing bytes so a later profile is a new value, not a new format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelGrantV2 {
    /// Channel, holder, direction, rights, delegable, expiry -- same meaning as in v1.
    pub base: ChannelGrant,
}

impl ChannelGrantV2 {
    /// Canonical bytes covered by the operator's hybrid signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let g = &self.base;
        format!(
            "ct-grant:v2|{}|{}|{}|{}|{}|{}|profile={}|pq=required|suite={}",
            crate::hex::encode(&g.channel.0),
            crate::hex::encode(&g.holder),
            direction_label(g.direction),
            rights_label(g.rights),
            g.delegable as u8,
            g.expires_at,
            PROFILE_LEGACY_FORWARD,
            SUITE_NAME,
        )
        .into_bytes()
    }
}

/// A grant v2 with the operator's hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedChannelGrantV2 {
    /// The claims.
    pub grant: ChannelGrantV2,
    /// Hybrid signature over [`ChannelGrantV2::signing_bytes`].
    pub signature: HybridSignature,
}

const PROFILE_BYTE_LEGACY_FORWARD: u8 = 1;
const PQ_BYTE_REQUIRED: u8 = 1;

impl SignedChannelGrantV2 {
    /// Wire length of [`SignedChannelGrantV2::encode`].
    pub const WIRE_LEN: usize = 4 + 32 + 32 + 1 + 1 + 1 + 8 + 1 + 1 + 1 + HybridSignature::WIRE_LEN; // 3456

    /// Sign `grant` with the operator key.
    pub fn sign<R: rand::RngCore + rand::CryptoRng>(
        grant: ChannelGrantV2,
        operator: &HybridSigningKey,
        rng: &mut R,
    ) -> Result<Self, GrantV2Error> {
        let signature =
            operator.sign(GRANT_V2_DOMAIN, &grant.signing_bytes(), rng).map_err(GrantV2Error::BadSignature)?;
        Ok(Self { grant, signature })
    }

    /// `"CTG2" ‖ channel(32) ‖ holder(32) ‖ direction(1) ‖ rights(1) ‖ delegable(1) ‖
    /// expires_at(u64 LE) ‖ profile(1) ‖ pq(1) ‖ suite(1) ‖ signature(3374)`.
    pub fn encode(&self) -> Vec<u8> {
        let g = &self.grant.base;
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(GRANT_V2_MAGIC);
        out.extend_from_slice(&g.channel.0);
        out.extend_from_slice(&g.holder);
        out.push(direction_byte(g.direction));
        out.push(rights_byte(g.rights));
        out.push(g.delegable as u8);
        out.extend_from_slice(&g.expires_at.to_le_bytes());
        out.push(PROFILE_BYTE_LEGACY_FORWARD);
        out.push(PQ_BYTE_REQUIRED);
        out.push(SUITE_ID_E2E1);
        out.extend_from_slice(&self.signature.encode());
        out
    }

    /// Inverse of [`SignedChannelGrantV2::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantV2Error> {
        let mut r = Reader::new(bytes);
        if r.take(4) != Some(&GRANT_V2_MAGIC[..]) {
            return Err(GrantV2Error::Malformed);
        }
        let channel = ChannelId(r.array::<32>().ok_or(GrantV2Error::Malformed)?);
        let holder = r.array::<32>().ok_or(GrantV2Error::Malformed)?;
        let direction = direction_from_byte(r.u8().ok_or(GrantV2Error::Malformed)?).ok_or(GrantV2Error::Malformed)?;
        let rights = rights_from_byte(r.u8().ok_or(GrantV2Error::Malformed)?).ok_or(GrantV2Error::Malformed)?;
        let delegable = match r.u8().ok_or(GrantV2Error::Malformed)? {
            0 => false,
            1 => true,
            _ => return Err(GrantV2Error::Malformed),
        };
        let expires_at = r.u64_le().ok_or(GrantV2Error::Malformed)?;
        let profile = r.u8().ok_or(GrantV2Error::Malformed)?;
        let pq = r.u8().ok_or(GrantV2Error::Malformed)?;
        let suite = r.u8().ok_or(GrantV2Error::Malformed)?;
        if profile != PROFILE_BYTE_LEGACY_FORWARD || pq != PQ_BYTE_REQUIRED || suite != SUITE_ID_E2E1 {
            return Err(GrantV2Error::UnsupportedProfile);
        }
        let signature = HybridSignature::decode(r.take(HybridSignature::WIRE_LEN).ok_or(GrantV2Error::Malformed)?)
            .map_err(|_| GrantV2Error::Malformed)?;
        if !r.finish() {
            return Err(GrantV2Error::Malformed);
        }
        Ok(Self {
            grant: ChannelGrantV2 { base: ChannelGrant { channel, holder, direction, rights, delegable, expires_at } },
            signature,
        })
    }

    /// SHA-256 over the encoding: the identity of this signed grant, as in v1, for
    /// revocation lists.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

/// Verify a grant v2: hybrid signature under `operator`, then expiry. Stateless, like
/// [`crate::channel::verify_stateless`]; pair it with a holder-possession challenge.
pub fn verify_grant_v2(
    operator: &HybridPublicKey,
    signed: &SignedChannelGrantV2,
    now: UnixSeconds,
) -> Result<(), GrantV2Error> {
    operator
        .verify(GRANT_V2_DOMAIN, &signed.grant.signing_bytes(), &signed.signature)
        .map_err(GrantV2Error::BadSignature)?;
    if now >= signed.grant.base.expires_at {
        return Err(GrantV2Error::Expired);
    }
    Ok(())
}

/// A grant in either format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantAny {
    /// The classic format, exactly as [`SignedChannelGrant::decode`] returns it.
    V1(SignedChannelGrant),
    /// The hybrid format.
    V2(SignedChannelGrantV2),
}

impl GrantAny {
    /// Decode either format. Exactly 139 bytes is v1 and goes through the unchanged v1
    /// decoder; anything starting with `"CTG2"` is v2; everything else is malformed. A v1
    /// grant starts with a signature, so its first four bytes could by chance read `CTG2`,
    /// which is why the length is tested first.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantV2Error> {
        if bytes.len() == SignedChannelGrant::WIRE_LEN {
            return SignedChannelGrant::decode(bytes).map(GrantAny::V1).map_err(|e| GrantV2Error::V1(e.into()));
        }
        SignedChannelGrantV2::decode(bytes).map(GrantAny::V2)
    }

    /// The v1-shaped claims of either format.
    pub fn claims(&self) -> &ChannelGrant {
        match self {
            GrantAny::V1(g) => &g.grant,
            GrantAny::V2(g) => &g.grant.base,
        }
    }

    /// The grant's digest (SHA-256 of its encoding).
    pub fn digest(&self) -> [u8; 32] {
        match self {
            GrantAny::V1(g) => g.digest(),
            GrantAny::V2(g) => g.digest(),
        }
    }

    /// Verify either format the way a verifier that serves both kinds of channel does (the
    /// edge): v1 exactly as before under the channel's Ed25519 operator key, v2 under the
    /// hybrid operator key. `operator_v2` is `None` for a channel that has no hybrid operator
    /// key on record; a v2 grant is then refused.
    pub fn verify(
        &self,
        operator_v1: &[u8; 32],
        operator_v2: Option<&HybridPublicKey>,
        now: UnixSeconds,
    ) -> Result<(), GrantV2Error> {
        match self {
            GrantAny::V1(g) => {
                crate::channel::verify_stateless(operator_v1, g, now).map_err(|e| GrantV2Error::V1(e.into()))
            }
            GrantAny::V2(g) => match operator_v2 {
                Some(op) => verify_grant_v2(op, g, now),
                None => Err(GrantV2Error::BadSignature(HybridSigError::BadKey)),
            },
        }
    }
}

/// Verify grant bytes presented by `holder` for the ct-wrap channel described by
/// `descriptor`. Only v2 is accepted, signed by the operator key the channel id commits to.
pub fn verify_grant_for_wrap_channel(
    descriptor: &WrapChannelDescriptor,
    grant_bytes: &[u8],
    holder: &[u8; 32],
    now: UnixSeconds,
) -> Result<SignedChannelGrantV2, GrantV2Error> {
    let signed = match GrantAny::decode(grant_bytes)? {
        GrantAny::V1(_) => return Err(GrantV2Error::ClassicalGrantRefused),
        GrantAny::V2(g) => g,
    };
    if signed.grant.base.channel != descriptor.channel_id() {
        return Err(GrantV2Error::WrongChannel);
    }
    if &signed.grant.base.holder != holder {
        return Err(GrantV2Error::WrongHolder);
    }
    verify_grant_v2(&descriptor.operator, &signed, now)?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags};
    use crate::ctwrap::mlkem::MlKemKeypair;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::SeedableRng;

    fn rng(n: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([n; 32])
    }

    fn operator() -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[0x51; 64])
    }

    fn descriptor() -> WrapChannelDescriptor {
        WrapChannelDescriptor {
            operator: operator().public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(false),
            holder: [0x21; 32],
            noise: [0x22; 32],
            mlkem: MlKemKeypair::from_seed(&[0x23; 64]).public().clone(),
            edge_ca_hash: edge_ca_list_hash(&[b"ca".to_vec()]),
            salt: [0x24; 32],
        }
    }

    fn claims(channel: ChannelId) -> ChannelGrant {
        ChannelGrant {
            channel,
            holder: [0x31; 32],
            direction: Direction::Initiate,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 2_000,
        }
    }

    fn signed() -> SignedChannelGrantV2 {
        SignedChannelGrantV2::sign(ChannelGrantV2 { base: claims(descriptor().channel_id()) }, &operator(), &mut rng(1))
            .unwrap()
    }

    #[test]
    fn a_grant_v2_round_trips_verifies_and_expires() {
        let g = signed();
        let bytes = g.encode();
        assert_eq!(bytes.len(), SignedChannelGrantV2::WIRE_LEN);
        assert_eq!(bytes.len(), 3456);
        assert_eq!(SignedChannelGrantV2::decode(&bytes).unwrap(), g);
        assert_eq!(verify_grant_v2(operator().public(), &g, 1_999), Ok(()));
        assert_eq!(verify_grant_v2(operator().public(), &g, 2_000), Err(GrantV2Error::Expired));
    }

    #[test]
    fn the_signing_bytes_name_profile_policy_and_suite() {
        let text = String::from_utf8(signed().grant.signing_bytes()).unwrap();
        assert!(text.starts_with("ct-grant:v2|"));
        assert!(text.ends_with("|initiate|rw|0|2000|profile=legacy-forward|pq=required|suite=ct-e2e/1"), "{text}");
    }

    /// The byte and label tables here duplicate private ones in `channel.rs` (kept private
    /// there so that file stays untouched). This test ties them together: if v1 ever changed
    /// a value, it fails.
    #[test]
    fn direction_and_rights_encodings_are_the_v1_encodings() {
        let op = SigningKey::from_bytes(&[1; 32]);
        for direction in [Direction::Initiate, Direction::Accept, Direction::Both] {
            for rights in [Rights::Read, Rights::Write, Rights::ReadWrite] {
                let grant = ChannelGrant {
                    channel: ChannelId([7; 32]),
                    holder: [8; 32],
                    direction,
                    rights,
                    delegable: true,
                    expires_at: 9,
                };
                let v1 = SignedChannelGrant { signature: op.sign(&grant.signing_bytes()).to_bytes(), grant: grant.clone() };
                let wire = v1.encode();
                assert_eq!(wire[64 + 64], direction_byte(direction));
                assert_eq!(wire[64 + 65], rights_byte(rights));
                assert_eq!(direction_from_byte(wire[64 + 64]), Some(direction));
                assert_eq!(rights_from_byte(wire[64 + 65]), Some(rights));
                let text = String::from_utf8(grant.signing_bytes()).unwrap();
                assert!(text.contains(&format!("|{}|{}|1|9", direction_label(direction), rights_label(rights))));
            }
        }
        assert_eq!(direction_from_byte(0), None);
        assert_eq!(rights_from_byte(4), None);
    }

    #[test]
    fn any_changed_claim_breaks_the_signature() {
        let g = signed();
        let mut variants = Vec::new();
        let mut t = g.clone();
        t.grant.base.holder[0] ^= 1;
        variants.push(t);
        let mut t = g.clone();
        t.grant.base.channel.0[0] ^= 1;
        variants.push(t);
        let mut t = g.clone();
        t.grant.base.direction = Direction::Both;
        variants.push(t);
        let mut t = g.clone();
        t.grant.base.rights = Rights::Read;
        variants.push(t);
        let mut t = g.clone();
        t.grant.base.delegable = true;
        variants.push(t);
        let mut t = g.clone();
        t.grant.base.expires_at += 1;
        variants.push(t);
        for t in variants {
            assert!(matches!(verify_grant_v2(operator().public(), &t, 1), Err(GrantV2Error::BadSignature(_))));
        }
        let other = HybridSigningKey::from_secret_bytes(&[0x52; 64]);
        assert!(matches!(verify_grant_v2(other.public(), &g, 1), Err(GrantV2Error::BadSignature(_))));
    }

    #[test]
    fn decoding_is_strict() {
        let bytes = signed().encode();
        assert_eq!(SignedChannelGrantV2::decode(&bytes[..bytes.len() - 1]), Err(GrantV2Error::Malformed));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(SignedChannelGrantV2::decode(&longer), Err(GrantV2Error::Malformed));
        let mut magic = bytes.clone();
        magic[3] = b'3';
        assert_eq!(SignedChannelGrantV2::decode(&magic), Err(GrantV2Error::Malformed));
        // profile, pq, suite bytes sit right before the signature.
        let tail = 4 + 32 + 32 + 3 + 8;
        for (offset, what) in [(0, "profile"), (1, "pq"), (2, "suite")] {
            let mut t = bytes.clone();
            t[tail + offset] = 0;
            assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::UnsupportedProfile), "{what}");
            let mut t = bytes.clone();
            t[tail + offset] = 2;
            assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::UnsupportedProfile), "{what}");
        }
        let mut t = bytes.clone();
        t[4 + 64] = 9;
        assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::Malformed), "direction");
        let mut t = bytes.clone();
        t[4 + 66] = 2;
        assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::Malformed), "delegable");
    }

    #[test]
    fn grant_any_decodes_v1_unchanged_and_v2_in_addition() {
        let op = SigningKey::from_bytes(&[1; 32]);
        let grant = claims(ChannelId([7; 32]));
        let v1 = SignedChannelGrant { signature: op.sign(&grant.signing_bytes()).to_bytes(), grant };
        let v1_bytes = v1.encode();
        let any = GrantAny::decode(&v1_bytes).unwrap();
        assert_eq!(any, GrantAny::V1(SignedChannelGrant::decode(&v1_bytes).unwrap()));
        assert_eq!(any.digest(), v1.digest());
        assert_eq!(any.verify(&op.verifying_key().to_bytes(), None, 1), Ok(()));
        assert_eq!(any.verify(&op.verifying_key().to_bytes(), None, 2_000), Err(GrantV2Error::V1(V1Error::Expired)));
        assert!(any.verify(&[9; 32], None, 1).is_err());

        let v2 = signed();
        let any = GrantAny::decode(&v2.encode()).unwrap();
        assert_eq!(any, GrantAny::V2(v2.clone()));
        assert_eq!(any.claims(), &v2.grant.base);
        assert_eq!(any.verify(&[0; 32], Some(operator().public()), 1), Ok(()));
        assert!(any.verify(&[0; 32], None, 1).is_err(), "no hybrid operator key on record: v2 refused");

        assert!(GrantAny::decode(&v1_bytes[..138]).is_err());
        assert!(GrantAny::decode(b"").is_err());
    }

    /// A v1 grant whose signature happens to start with the v2 magic is still v1.
    #[test]
    fn a_v1_grant_starting_with_the_v2_magic_is_decoded_as_v1() {
        let mut bytes = vec![0u8; SignedChannelGrant::WIRE_LEN];
        bytes[..4].copy_from_slice(GRANT_V2_MAGIC);
        bytes[64 + 64] = 1;
        bytes[64 + 65] = 1;
        assert!(matches!(GrantAny::decode(&bytes), Ok(GrantAny::V1(_))));
    }

    #[test]
    fn a_wrap_channel_accepts_only_its_own_v2_grant() {
        let d = descriptor();
        let g = signed();
        let holder = g.grant.base.holder;
        assert_eq!(verify_grant_for_wrap_channel(&d, &g.encode(), &holder, 1).unwrap(), g);
        assert_eq!(verify_grant_for_wrap_channel(&d, &g.encode(), &[0x99; 32], 1), Err(GrantV2Error::WrongHolder));
        assert_eq!(verify_grant_for_wrap_channel(&d, &g.encode(), &holder, 2_000), Err(GrantV2Error::Expired));

        // A grant for another channel, validly signed by the same operator.
        let other =
            SignedChannelGrantV2::sign(ChannelGrantV2 { base: claims(ChannelId([5; 32])) }, &operator(), &mut rng(2))
                .unwrap();
        assert_eq!(verify_grant_for_wrap_channel(&d, &other.encode(), &holder, 1), Err(GrantV2Error::WrongChannel));

        // A grant for this channel signed by another operator.
        let evil = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let forged = SignedChannelGrantV2::sign(g.grant.clone(), &evil, &mut rng(3)).unwrap();
        assert!(matches!(
            verify_grant_for_wrap_channel(&d, &forged.encode(), &holder, 1),
            Err(GrantV2Error::BadSignature(_))
        ));

        // A v1 grant for the same channel id, validly signed with the operator's Ed25519 half
        // as a plain Ed25519 key would sign it: refused because it is v1.
        let ed = SigningKey::from_bytes(&[0x51; 32]);
        let grant = claims(d.channel_id());
        let v1 = SignedChannelGrant { signature: ed.sign(&grant.signing_bytes()).to_bytes(), grant };
        assert_eq!(crate::channel::verify_stateless(d.operator.ed25519(), &v1, 1), Ok(()), "a valid v1 grant");
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &v1.encode(), &holder, 1),
            Err(GrantV2Error::ClassicalGrantRefused)
        );
    }
}
