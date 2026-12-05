//! Grant format v2: a channel grant signed with the operator's hybrid key, for the
//! `legacy-forward` profile only.
//!
//! v1 ([`crate::channel::SignedChannelGrant`]) is untouched and remains the only format of
//! every existing channel. v2 exists next to it:
//!
//! | | v1 | v2 |
//! |---|---|---|
//! | signature | Ed25519 | Ed25519 + ML-DSA-65, both required |
//! | signing bytes | `ct-grant:v1\|...` | `ct-grant:v2\|...\|noise=...\|mlkem=...\|profile=legacy-forward\|pq=required\|suite=ct-e2e/1` |
//! | member's Noise key | not in the grant (attestation v1, Ed25519) | in the grant, under the hybrid signature |
//! | member's ML-KEM-768 key | none | in the grant, under the hybrid signature |
//! | wire | 139 bytes, starts with the signature | starts with `"CTG2"`, 4672 bytes |
//!
//! [`GrantAny::decode`] tells the two apart by length and magic, so a verifier that knows
//! both (the edge) keeps decoding v1 byte for byte as before and learns v2 in addition.
//!
//! A ct-wrap endpoint accepts **only** v2 for a ct-wrap channel
//! ([`verify_grant_for_wrap_channel`]): a v1 grant naming the same 32-byte channel id is
//! refused, so a classical-only signature never authorizes a member there.
//!
//! ## Both handshake keys of the member are part of the grant
//!
//! A grant v2 names the member's X25519 static key ([`ChannelGrantV2::noise_pubkey`]) **and**
//! its static ML-KEM-768 key ([`ChannelGrantV2::holder_mlkem`]); the operator's hybrid
//! signature covers both. The `ct-e2e/1` handshake authenticates the initiator with both: it
//! proves possession of the X25519 key (`ss`, `se`) and of the ML-KEM key (the responder
//! encapsulates against it in message 2, and the transport keys depend on that secret). Which
//! member the two keys belong to is decided by the grant alone:
//!
//! - the responder (`expose`) authorizes the initiator's X25519 key with
//!   [`authorize_handshake_peer`], which accepts it only if a valid grant v2 of this channel
//!   names exactly that key, and takes the ML-KEM key to encapsulate against from the same
//!   grant;
//! - the member (`wrap`) accepts a grant only if it names the member's own holder key, its own
//!   Noise key **and** its own ML-KEM key ([`verify_grant_for_wrap_channel`]).
//!
//! So the binding *member -> handshake keys* does not rest on the holder's Ed25519 attestation
//! (v1, classical) or on a local journal: a forged attestation, or an attacker who breaks
//! Ed25519 alone, cannot make a ct-wrap endpoint accept another key for a member; and an
//! attacker who computes the member's X25519 secret from its public key (which the control
//! plane sees) still lacks the ML-KEM secret the handshake asks for.
//! `formal/ct-wrap/redeem.spthy` models exactly these signing bytes and both checks.

use sha2::{Digest, Sha256};

use super::channel_id::WrapChannelDescriptor;
use super::e2e::{SUITE_ID_E2E1, SUITE_NAME};
use super::hybrid_sig::{HybridPublicKey, HybridSigError, HybridSignature, HybridSigningKey};
use super::mlkem::{MlKemPublicKey, MLKEM768_EK_LEN};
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
    /// The grant is bound to a different Noise static key than the one presented or proved.
    WrongNoiseKey,
    /// The grant is bound to a different static ML-KEM key than the member's own.
    WrongMlKemKey,
    /// The grant does not permit the direction it is used for.
    WrongDirection,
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
            GrantV2Error::WrongNoiseKey => write!(f, "grant v2 is bound to a different noise key"),
            GrantV2Error::WrongMlKemKey => write!(f, "grant v2 is bound to a different ML-KEM key"),
            GrantV2Error::WrongDirection => write!(f, "grant v2 does not permit this direction"),
            GrantV2Error::ClassicalGrantRefused => {
                write!(f, "a v1 grant cannot authorize a member of a {PROFILE_LEGACY_FORWARD} channel")
            }
            GrantV2Error::V1(e) => write!(f, "grant v1 rejected: {e:?}"),
        }
    }
}

impl std::error::Error for GrantV2Error {}

/// The claims of a grant v2: the v1 claims, the member's two handshake keys and the profile. In this
/// version the profile is always `legacy-forward` with `pq=required` and suite `ct-e2e/1`; the
/// fields are on the wire and in the signing bytes so a later profile is a new value, not a
/// new format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelGrantV2 {
    /// Channel, holder, direction, rights, delegable, expiry -- same meaning as in v1.
    pub base: ChannelGrant,
    /// The member's X25519 static key: the only key this grant authorizes in a `ct-e2e/1`
    /// handshake on the channel.
    pub noise_pubkey: [u8; 32],
    /// The member's static ML-KEM-768 key. The `ct-e2e/1` responder encapsulates against it in
    /// message 2, so a session exists only with whoever holds its secret. This is what makes
    /// the authentication of the initiator hybrid: X25519 **and** ML-KEM, not X25519 alone.
    pub holder_mlkem: MlKemPublicKey,
}

impl ChannelGrantV2 {
    /// Canonical bytes covered by the operator's hybrid signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let g = &self.base;
        format!(
            "ct-grant:v2|{}|{}|noise={}|mlkem={}|{}|{}|{}|{}|profile={}|pq=required|suite={}",
            crate::hex::encode(&g.channel.0),
            crate::hex::encode(&g.holder),
            crate::hex::encode(&self.noise_pubkey),
            crate::hex::encode(self.holder_mlkem.as_bytes()),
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
    pub const WIRE_LEN: usize =
        4 + 32 + 32 + 32 + MLKEM768_EK_LEN + 1 + 1 + 1 + 8 + 1 + 1 + 1 + HybridSignature::WIRE_LEN; // 4672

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

    /// `"CTG2" ‖ channel(32) ‖ holder(32) ‖ noise(32) ‖ mlkem(1184) ‖ direction(1) ‖ rights(1) ‖
    /// delegable(1) ‖ expires_at(u64 LE) ‖ profile(1) ‖ pq(1) ‖ suite(1) ‖ signature(3374)`.
    pub fn encode(&self) -> Vec<u8> {
        let g = &self.grant.base;
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(GRANT_V2_MAGIC);
        out.extend_from_slice(&g.channel.0);
        out.extend_from_slice(&g.holder);
        out.extend_from_slice(&self.grant.noise_pubkey);
        out.extend_from_slice(self.grant.holder_mlkem.as_bytes());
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
        let noise_pubkey = r.array::<32>().ok_or(GrantV2Error::Malformed)?;
        // Parsing validates the key (FIPS 203 §7.2): a grant never carries a key that is
        // unsafe to encapsulate against.
        let holder_mlkem = MlKemPublicKey::from_bytes(r.take(MLKEM768_EK_LEN).ok_or(GrantV2Error::Malformed)?)
            .map_err(|_| GrantV2Error::Malformed)?;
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
            grant: ChannelGrantV2 {
                base: ChannelGrant { channel, holder, direction, rights, delegable, expires_at },
                noise_pubkey,
                holder_mlkem,
            },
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

/// Decode grant bytes as a v2 grant of the ct-wrap channel described by `descriptor` and
/// verify the hybrid signature of the operator the channel id commits to, then expiry.
fn verified_v2_for_channel(
    descriptor: &WrapChannelDescriptor,
    grant_bytes: &[u8],
    now: UnixSeconds,
) -> Result<SignedChannelGrantV2, GrantV2Error> {
    let signed = match GrantAny::decode(grant_bytes)? {
        GrantAny::V1(_) => return Err(GrantV2Error::ClassicalGrantRefused),
        GrantAny::V2(g) => g,
    };
    if signed.grant.base.channel != descriptor.channel_id() {
        return Err(GrantV2Error::WrongChannel);
    }
    verify_grant_v2(&descriptor.operator, &signed, now)?;
    Ok(signed)
}

/// Verify grant bytes for the member with holder key `holder`, Noise static key
/// `noise_pubkey` and static ML-KEM key `holder_mlkem` on the ct-wrap channel described by
/// `descriptor`. Only v2 is accepted, signed by the operator key the channel id commits to,
/// and only if it names exactly this holder and exactly these two handshake keys.
///
/// This is the check `wrap` runs on the grant it gets back from a redemption, and the check
/// any party runs that knows all keys of a member (the initiator checking the accept side's
/// grant against the descriptor's `holder`, `noise` and `mlkem`).
pub fn verify_grant_for_wrap_channel(
    descriptor: &WrapChannelDescriptor,
    grant_bytes: &[u8],
    holder: &[u8; 32],
    noise_pubkey: &[u8; 32],
    holder_mlkem: &MlKemPublicKey,
    now: UnixSeconds,
) -> Result<SignedChannelGrantV2, GrantV2Error> {
    let signed = verified_v2_for_channel(descriptor, grant_bytes, now)?;
    if &signed.grant.base.holder != holder {
        return Err(GrantV2Error::WrongHolder);
    }
    if &signed.grant.noise_pubkey != noise_pubkey {
        return Err(GrantV2Error::WrongNoiseKey);
    }
    if &signed.grant.holder_mlkem != holder_mlkem {
        return Err(GrantV2Error::WrongMlKemKey);
    }
    Ok(signed)
}

/// Authorize the initiator of a `ct-e2e/1` handshake on the responder (`expose`) side.
///
/// `peer_static` is the X25519 static key the handshake proved
/// ([`super::e2e::Responder::peer_static`], the first argument of `e2e_respond`'s `authorize`
/// callback); `grant_bytes` is the grant the initiator presents (in the payload of message 1)
/// or the one the responder stored when it issued it. The key is authorized only if the grant
/// is a v2 grant of this channel, carries a valid hybrid signature of the channel's operator,
/// has not expired, permits initiating, and names **exactly** `peer_static` as the member's
/// Noise key. The returned grant tells the caller who the member is (`grant.base.holder`),
/// gives the digest for the revocation check, and carries the member's static ML-KEM key
/// (`grant.holder_mlkem`): the `authorize` callback hands exactly that key back to the
/// handshake ([`super::e2e::Authorized::peer_mlkem`]), which encapsulates against it. An
/// initiator that holds only the X25519 secret of the key in the grant gets a message 2 it
/// cannot use.
///
/// This check alone does not cover revocation, and it says nothing yet about who is on the
/// other end: message 1 can be a replay. The caller asks the control plane with the returned
/// grant's digest (profile rule `CT_CHANNEL_REVOCATION=require`) and connects to the service
/// only after [`super::e2e::e2e_respond`] has returned, that is after the initiator confirmed
/// the session keys.
pub fn authorize_handshake_peer(
    descriptor: &WrapChannelDescriptor,
    grant_bytes: &[u8],
    peer_static: &[u8; 32],
    now: UnixSeconds,
) -> Result<SignedChannelGrantV2, GrantV2Error> {
    let signed = verified_v2_for_channel(descriptor, grant_bytes, now)?;
    if &signed.grant.noise_pubkey != peer_static {
        return Err(GrantV2Error::WrongNoiseKey);
    }
    if !signed.grant.base.direction.permits(Direction::Initiate) {
        return Err(GrantV2Error::WrongDirection);
    }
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

    const MEMBER_NOISE: [u8; 32] = [0x32; 32];

    fn member_kem() -> MlKemPublicKey {
        MlKemKeypair::from_seed(&[0x33; 64]).public().clone()
    }

    fn other_kem() -> MlKemPublicKey {
        MlKemKeypair::from_seed(&[0x34; 64]).public().clone()
    }

    fn v2(base: ChannelGrant) -> ChannelGrantV2 {
        ChannelGrantV2 { base, noise_pubkey: MEMBER_NOISE, holder_mlkem: member_kem() }
    }

    fn signed() -> SignedChannelGrantV2 {
        SignedChannelGrantV2::sign(v2(claims(descriptor().channel_id())), &operator(), &mut rng(1)).unwrap()
    }

    #[test]
    fn a_grant_v2_round_trips_verifies_and_expires() {
        let g = signed();
        let bytes = g.encode();
        assert_eq!(bytes.len(), SignedChannelGrantV2::WIRE_LEN);
        assert_eq!(bytes.len(), 4672);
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

    /// Review finding (Kern, round 1): the formal model signs the member's Noise key with the
    /// grant, the code did not. Round 2 adds the member's ML-KEM key. The signing bytes are
    /// spelled out here in full so that the model (`redeem.spthy`, `gbody`) and the code
    /// cannot drift apart again unnoticed.
    #[test]
    fn the_signing_bytes_are_exactly_channel_holder_both_keys_claims_and_profile() {
        let g = ChannelGrantV2 {
            base: ChannelGrant {
                channel: ChannelId([0x77; 32]),
                holder: [0x09; 32],
                direction: Direction::Both,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at: 99,
            },
            noise_pubkey: [0xAB; 32],
            holder_mlkem: member_kem(),
        };
        let expected = format!(
            "ct-grant:v2|{}|{}|noise={}|mlkem={}|both|rw|0|99|profile=legacy-forward|pq=required|suite=ct-e2e/1",
            "77".repeat(32),
            "09".repeat(32),
            "ab".repeat(32),
            crate::hex::encode(member_kem().as_bytes()),
        );
        assert_eq!(String::from_utf8(g.signing_bytes()).unwrap(), expected);
    }

    #[test]
    fn the_noise_key_and_the_mlkem_key_are_on_the_wire_right_after_the_holder() {
        let g = signed();
        let bytes = g.encode();
        assert_eq!(&bytes[4 + 32..4 + 64], &g.grant.base.holder);
        assert_eq!(&bytes[4 + 64..4 + 96], &MEMBER_NOISE);
        assert_eq!(&bytes[4 + 96..4 + 96 + MLKEM768_EK_LEN], &member_kem().as_bytes()[..]);
        let decoded = SignedChannelGrantV2::decode(&bytes).unwrap();
        assert_eq!(decoded.grant.noise_pubkey, MEMBER_NOISE);
        assert_eq!(decoded.grant.holder_mlkem, member_kem());
    }

    /// Review finding (Kern, round 2, point 20): the grant named no ML-KEM key of the member,
    /// so nothing a quantum attacker could not compute stood behind the initiator. The key is
    /// under the hybrid signature: swapping it on the wire breaks the grant, and a grant for
    /// ML-KEM key A is not the member's grant if its key is B.
    #[test]
    fn the_hybrid_signature_covers_the_members_mlkem_key() {
        let d = descriptor();
        let g = signed();
        let holder = g.grant.base.holder;
        assert!(verify_grant_for_wrap_channel(&d, &g.encode(), &holder, &MEMBER_NOISE, &member_kem(), 1).is_ok());
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &g.encode(), &holder, &MEMBER_NOISE, &other_kem(), 1),
            Err(GrantV2Error::WrongMlKemKey)
        );

        // Rewriting the key on the wire: the signature no longer verifies.
        let mut rewritten = g.encode();
        rewritten[4 + 96..4 + 96 + MLKEM768_EK_LEN].copy_from_slice(other_kem().as_bytes());
        assert!(matches!(
            authorize_handshake_peer(&d, &rewritten, &MEMBER_NOISE, 1),
            Err(GrantV2Error::BadSignature(_))
        ));
        let mut t = g.clone();
        t.grant.holder_mlkem = other_kem();
        assert!(matches!(verify_grant_v2(operator().public(), &t, 1), Err(GrantV2Error::BadSignature(_))));

        // What the responder encapsulates against is the key in the grant.
        let authorized = authorize_handshake_peer(&d, &g.encode(), &MEMBER_NOISE, 1).unwrap();
        assert_eq!(authorized.grant.holder_mlkem, member_kem());
    }

    /// A grant whose ML-KEM key fails the FIPS 203 §7.2 check does not decode: the responder
    /// never encapsulates against a malformed key taken from a grant.
    #[test]
    fn a_grant_with_an_invalid_mlkem_key_does_not_decode() {
        let mut bytes = signed().encode();
        // A coefficient of 0xFFF (>= q = 3329) in the first two 12-bit fields.
        bytes[4 + 96] = 0xFF;
        bytes[4 + 97] = 0xFF;
        bytes[4 + 98] = 0xFF;
        assert_eq!(SignedChannelGrantV2::decode(&bytes), Err(GrantV2Error::Malformed));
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
        t.grant.noise_pubkey[0] ^= 1;
        variants.push(t);
        let mut t = g.clone();
        t.grant.noise_pubkey[31] ^= 0x80;
        variants.push(t);
        let mut t = g.clone();
        t.grant.holder_mlkem = other_kem();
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
        let tail = 4 + 32 + 32 + 32 + MLKEM768_EK_LEN + 3 + 8;
        for (offset, what) in [(0, "profile"), (1, "pq"), (2, "suite")] {
            let mut t = bytes.clone();
            t[tail + offset] = 0;
            assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::UnsupportedProfile), "{what}");
            let mut t = bytes.clone();
            t[tail + offset] = 2;
            assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::UnsupportedProfile), "{what}");
        }
        let mut t = bytes.clone();
        t[4 + 96 + MLKEM768_EK_LEN] = 9;
        assert_eq!(SignedChannelGrantV2::decode(&t), Err(GrantV2Error::Malformed), "direction");
        let mut t = bytes.clone();
        t[4 + 98 + MLKEM768_EK_LEN] = 2;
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
        let noise = MEMBER_NOISE;
        let kem = member_kem();
        assert_eq!(verify_grant_for_wrap_channel(&d, &g.encode(), &holder, &noise, &kem, 1).unwrap(), g);
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &g.encode(), &[0x99; 32], &noise, &kem, 1),
            Err(GrantV2Error::WrongHolder)
        );
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &g.encode(), &holder, &[0x99; 32], &kem, 1),
            Err(GrantV2Error::WrongNoiseKey)
        );
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &g.encode(), &holder, &noise, &kem, 2_000),
            Err(GrantV2Error::Expired)
        );

        // A grant for another channel, validly signed by the same operator.
        let other = SignedChannelGrantV2::sign(v2(claims(ChannelId([5; 32]))), &operator(), &mut rng(2)).unwrap();
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &other.encode(), &holder, &noise, &kem, 1),
            Err(GrantV2Error::WrongChannel)
        );

        // A grant for this channel signed by another operator.
        let evil = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let forged = SignedChannelGrantV2::sign(g.grant.clone(), &evil, &mut rng(3)).unwrap();
        assert!(matches!(
            verify_grant_for_wrap_channel(&d, &forged.encode(), &holder, &noise, &kem, 1),
            Err(GrantV2Error::BadSignature(_))
        ));

        // A v1 grant for the same channel id, validly signed with the operator's Ed25519 half
        // as a plain Ed25519 key would sign it: refused because it is v1.
        let ed = SigningKey::from_bytes(&[0x51; 32]);
        let grant = claims(d.channel_id());
        let v1 = SignedChannelGrant { signature: ed.sign(&grant.signing_bytes()).to_bytes(), grant };
        assert_eq!(crate::channel::verify_stateless(d.operator.ed25519(), &v1, 1), Ok(()), "a valid v1 grant");
        assert_eq!(
            verify_grant_for_wrap_channel(&d, &v1.encode(), &holder, &noise, &kem, 1),
            Err(GrantV2Error::ClassicalGrantRefused)
        );
        assert_eq!(authorize_handshake_peer(&d, &v1.encode(), &noise, 1), Err(GrantV2Error::ClassicalGrantRefused));
    }

    /// Review finding (Kern, round 1): a grant issued for Noise key A must not authorize a
    /// handshake made with Noise key B. Before the fix a grant v2 named no Noise key at all,
    /// so nothing hybrid-signed tied the handshake key to the member.
    #[test]
    fn a_grant_for_noise_key_a_does_not_authorize_handshake_key_b() {
        let d = descriptor();
        let g = signed();
        let key_a = MEMBER_NOISE;
        let key_b = [0x33; 32];
        assert_eq!(authorize_handshake_peer(&d, &g.encode(), &key_a, 1).unwrap(), g);
        assert_eq!(authorize_handshake_peer(&d, &g.encode(), &key_b, 1), Err(GrantV2Error::WrongNoiseKey));

        // Rewriting the key on the wire does not help: the hybrid signature covers it.
        let mut rewritten = g.encode();
        rewritten[4 + 64..4 + 96].copy_from_slice(&key_b);
        assert!(matches!(
            authorize_handshake_peer(&d, &rewritten, &key_b, 1),
            Err(GrantV2Error::BadSignature(_))
        ));
    }

    #[test]
    fn handshake_authorization_checks_channel_operator_expiry_and_direction() {
        let d = descriptor();
        let g = signed();
        assert_eq!(authorize_handshake_peer(&d, &g.encode(), &MEMBER_NOISE, 2_000), Err(GrantV2Error::Expired));

        let other = SignedChannelGrantV2::sign(v2(claims(ChannelId([5; 32]))), &operator(), &mut rng(2)).unwrap();
        assert_eq!(authorize_handshake_peer(&d, &other.encode(), &MEMBER_NOISE, 1), Err(GrantV2Error::WrongChannel));

        let evil = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let forged = SignedChannelGrantV2::sign(g.grant.clone(), &evil, &mut rng(3)).unwrap();
        assert!(matches!(
            authorize_handshake_peer(&d, &forged.encode(), &MEMBER_NOISE, 1),
            Err(GrantV2Error::BadSignature(_))
        ));

        // An accept-only grant (the expose side's own) does not let its holder initiate.
        let mut accept = claims(d.channel_id());
        accept.direction = Direction::Accept;
        let accept = SignedChannelGrantV2::sign(v2(accept), &operator(), &mut rng(4)).unwrap();
        assert_eq!(
            authorize_handshake_peer(&d, &accept.encode(), &MEMBER_NOISE, 1),
            Err(GrantV2Error::WrongDirection)
        );
        let mut both = claims(d.channel_id());
        both.direction = Direction::Both;
        let both = SignedChannelGrantV2::sign(v2(both), &operator(), &mut rng(5)).unwrap();
        assert!(authorize_handshake_peer(&d, &both.encode(), &MEMBER_NOISE, 1).is_ok());

        assert_eq!(authorize_handshake_peer(&d, b"garbage", &MEMBER_NOISE, 1), Err(GrantV2Error::Malformed));
    }
}
