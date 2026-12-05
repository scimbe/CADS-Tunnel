//! Invitation v2, the invite code, and the one-time-seed redemption protocol.
//!
//! The operator key never leaves the provider's host and the control plane only stores bytes:
//!
//! 1. **`expose` invites.** It draws a 32-byte one-time seed. The seed goes into the
//!    [`InviteCode`] the provider hands to the user out of band. A hash commitment to the seed
//!    ([`WrapInvitation::seed_commit`]) goes into a [`SignedWrapInvitation`], signed with the
//!    operator's hybrid key. The local [`RedemptionJournal`] records the commitment as
//!    *issued*, together with the MAC key derived from the seed ([`RedeemKey`]).
//! 2. **`wrap` redeems.** It verifies the manifest against the channel id in the code
//!    ([`super::channel_id`]), creates its own holder key, Noise key and static ML-KEM key,
//!    and builds a [`RedeemRequest`]: the invitation, its three public keys, the v1 Noise
//!    attestation signed by the holder, and a MAC with the seed's key over
//!    `channel ‖ commitment ‖ holder ‖ noise key ‖ ML-KEM key`. It deposits the request at the
//!    control plane.
//! 3. **`expose` issues.** The running `expose` process collects the request and calls
//!    [`issue_grant`], which checks the operator signature on the invitation, looks the
//!    commitment up in the journal, verifies the MAC with the key stored there and the
//!    attestation, signs a grant v2 with the operator key, and records the redemption in the
//!    journal before returning. The grant names the holder key, the Noise key **and** the
//!    ML-KEM key from the request, all under the operator's hybrid signature. It goes back
//!    through the control plane; `wrap` verifies it with
//!    [`super::grant::verify_grant_for_wrap_channel`] against its own keys, and `expose`
//!    later authorizes a handshake with [`super::grant::authorize_handshake_peer`] against
//!    the grant, not against the journal or the attestation.
//!
//! ## The proof of the code is a MAC, not a signature
//!
//! ```text
//! seed_commit = SHA-256(preimage("ct-wrap-invite-commit-v1") ‖ seed)
//! redeem_key  = SHA-256(preimage("ct-wrap-redeem-v1 key")    ‖ seed)
//! redeem_mac  = HMAC-SHA-256(redeem_key,
//!                 preimage("ct-wrap-redeem-v1") ‖ channel ‖ seed_commit ‖ holder ‖ noise ‖ mlkem)
//! ```
//!
//! Nothing public is a function of the seed other than through SHA-256: the invitation carries
//! the commitment, the request carries the MAC. There is no public key of the seed anywhere,
//! so there is nothing a quantum computer could invert into a signing key. The control plane
//! sees the invitation and every request; it can neither produce a MAC (it never sees the seed
//! or the key) nor sign a grant (it never sees the operator key). A request it invents, or one
//! in which it swaps any of the three member keys, fails in step 3. What it can do is drop or
//! delay requests. `formal/ct-wrap/redeem.spthy` proves `issue_only_for_the_code_holder`
//! without any assumption on a signature scheme.
//!
//! The verifier of a MAC holds the key. That is `expose` itself, on the host that already
//! holds the operator key; the journal entry is as sensitive as the code until the invitation
//! is redeemed or withdrawn, and it is useless afterwards.
//!
//! One seed is one grant. A second request with the same seed and the *same* three keys
//! returns the stored grant (a retry after a lost answer); with different keys it is refused.
//! Whoever holds the code first wins, which is why the code is a bearer secret and its
//! delivery path is part of the trust model.

use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::channel_id::WrapChannelDescriptor;
use super::grant::{
    direction_byte, direction_from_byte, direction_label, rights_byte, rights_from_byte, rights_label,
    verify_grant_for_wrap_channel, ChannelGrantV2, GrantV2Error, SignedChannelGrantV2,
};
use super::hybrid_sig::{HybridSigError, HybridSignature, HybridSigningKey};
use super::mlkem::{MlKemPublicKey, MLKEM768_EK_LEN};
use super::wire::{base32_decode, base32_encode, Reader};
use super::PROFILE_LEGACY_FORWARD;
use crate::channel::{
    member_noise_attest_bytes, verify_member_noise_attestation, ChannelGrant, ChannelId, Direction, Rights, UnixSeconds,
};
use crate::preimage::Preimage;

const INVITE_MAGIC: &[u8; 4] = b"CTI2";
const REQUEST_MAGIC: &[u8; 4] = b"CTQ2";
const INVITE_DOMAIN: &[u8] = b"ct-chan-invite-v2";
/// Domain of the redemption MAC's message.
const REDEEM_DOMAIN: &[u8] = b"ct-wrap-redeem-v1";
/// Domain of the MAC key derived from the seed.
const REDEEM_KEY_DOMAIN: &[u8] = b"ct-wrap-redeem-v1 key";
/// Domain of the seed commitment an invitation carries.
const SEED_COMMIT_DOMAIN: &[u8] = b"ct-wrap-invite-commit-v1";
const CODE_CHECK_DOMAIN: &[u8] = b"ct-wrap-invite-code-v1";
/// Prefix of the printed invite code.
pub const INVITE_CODE_PREFIX: &str = "ctw1-";
const CODE_VERSION: u8 = 1;
const MAX_CP_URL: usize = 512;

/// Why an invitation, a code or a redemption was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteError {
    /// Wire bytes or code text malformed.
    Malformed,
    /// The invite code's checksum does not match: a typo or a truncated paste.
    CodeChecksum,
    /// The invitation's hybrid operator signature does not verify.
    BadSignature(HybridSigError),
    /// The invitation is for a different channel.
    WrongChannel,
    /// The seed in the code does not belong to this invitation.
    WrongSeed,
    /// The redemption deadline has passed.
    Expired,
    /// The journal has no record of this invitation: it was not issued by this `expose`.
    UnknownInvitation,
    /// The invitation was withdrawn.
    Revoked,
    /// The invitation was already redeemed by a different holder or Noise key.
    AlreadyRedeemed,
    /// The MAC made with the one-time seed's key does not verify.
    BadRedeemProof,
    /// The holder's attestation of its Noise key does not verify.
    BadNoiseAttestation,
    /// The signing key is not the channel's operator key.
    NotOperator,
    /// The journal could not record the redemption; no grant is released.
    Journal,
    /// The grant could not be signed or did not verify.
    Grant(GrantV2Error),
}

impl std::fmt::Display for InviteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InviteError::Malformed => write!(f, "invitation bytes or invite code malformed"),
            InviteError::CodeChecksum => write!(f, "invite code checksum mismatch (typo or truncated)"),
            InviteError::BadSignature(e) => write!(f, "invitation signature invalid: {e}"),
            InviteError::WrongChannel => write!(f, "invitation is for a different channel"),
            InviteError::WrongSeed => write!(f, "invite code does not belong to this invitation"),
            InviteError::Expired => write!(f, "invitation expired"),
            InviteError::UnknownInvitation => write!(f, "invitation was not issued here"),
            InviteError::Revoked => write!(f, "invitation was withdrawn"),
            InviteError::AlreadyRedeemed => write!(f, "invitation was already redeemed by another member"),
            InviteError::BadRedeemProof => write!(f, "redemption proof invalid"),
            InviteError::BadNoiseAttestation => write!(f, "noise key attestation invalid"),
            InviteError::NotOperator => write!(f, "signing key is not the channel operator"),
            InviteError::Journal => write!(f, "redemption journal write failed"),
            InviteError::Grant(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for InviteError {}

/// The claims of an invitation v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapInvitation {
    /// The ct-wrap channel.
    pub channel: ChannelId,
    /// Hash commitment to the one-time seed in the invite code
    /// (`SHA-256(preimage("ct-wrap-invite-commit-v1") ‖ seed)`). Not a public key: nothing can
    /// be verified against it except knowledge of the seed itself, and nothing can be derived
    /// from it.
    pub seed_commit: [u8; 32],
    /// Direction the resulting grant confers.
    pub direction: Direction,
    /// Rights the resulting grant confers.
    pub rights: Rights,
    /// Whether the resulting grant is delegable.
    pub delegable: bool,
    /// Redemption deadline (unix seconds).
    pub redeem_by: UnixSeconds,
    /// Expiry of the resulting grant (unix seconds).
    pub grant_expires_at: UnixSeconds,
}

impl WrapInvitation {
    /// Canonical bytes covered by the operator's hybrid signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "ct-chan-invite:v2|{}|commit={}|{}|{}|{}|{}|{}|profile={}",
            crate::hex::encode(&self.channel.0),
            crate::hex::encode(&self.seed_commit),
            direction_label(self.direction),
            rights_label(self.rights),
            self.delegable as u8,
            self.redeem_by,
            self.grant_expires_at,
            PROFILE_LEGACY_FORWARD,
        )
        .into_bytes()
    }
}

/// An invitation v2 with the operator's hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWrapInvitation {
    /// The claims.
    pub invitation: WrapInvitation,
    /// Hybrid signature over [`WrapInvitation::signing_bytes`].
    pub signature: HybridSignature,
}

impl SignedWrapInvitation {
    /// Wire length of [`SignedWrapInvitation::encode`].
    pub const WIRE_LEN: usize = 4 + 32 + 32 + 1 + 1 + 1 + 8 + 8 + HybridSignature::WIRE_LEN;

    /// `"CTI2" ‖ channel(32) ‖ seed_commit(32) ‖ direction(1) ‖ rights(1) ‖ delegable(1) ‖
    /// redeem_by(u64 LE) ‖ grant_expires_at(u64 LE) ‖ signature(3374)`.
    pub fn encode(&self) -> Vec<u8> {
        let i = &self.invitation;
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(INVITE_MAGIC);
        out.extend_from_slice(&i.channel.0);
        out.extend_from_slice(&i.seed_commit);
        out.push(direction_byte(i.direction));
        out.push(rights_byte(i.rights));
        out.push(i.delegable as u8);
        out.extend_from_slice(&i.redeem_by.to_le_bytes());
        out.extend_from_slice(&i.grant_expires_at.to_le_bytes());
        out.extend_from_slice(&self.signature.encode());
        out
    }

    /// Inverse of [`SignedWrapInvitation::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, InviteError> {
        let mut r = Reader::new(bytes);
        let signed = Self::read(&mut r)?;
        if !r.finish() {
            return Err(InviteError::Malformed);
        }
        Ok(signed)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InviteError> {
        const M: InviteError = InviteError::Malformed;
        if r.take(4) != Some(&INVITE_MAGIC[..]) {
            return Err(M);
        }
        let channel = ChannelId(r.array::<32>().ok_or(M)?);
        let seed_commit = r.array::<32>().ok_or(M)?;
        let direction = direction_from_byte(r.u8().ok_or(M)?).ok_or(M)?;
        let rights = rights_from_byte(r.u8().ok_or(M)?).ok_or(M)?;
        let delegable = match r.u8().ok_or(M)? {
            0 => false,
            1 => true,
            _ => return Err(M),
        };
        let redeem_by = r.u64_le().ok_or(M)?;
        let grant_expires_at = r.u64_le().ok_or(M)?;
        let signature = HybridSignature::decode(r.take(HybridSignature::WIRE_LEN).ok_or(M)?).map_err(|_| M)?;
        Ok(Self {
            invitation: WrapInvitation {
                channel,
                seed_commit,
                direction,
                rights,
                delegable,
                redeem_by,
                grant_expires_at,
            },
            signature,
        })
    }

    /// Verify the invitation for the channel described by `descriptor`: right channel, hybrid
    /// signature of the operator the channel id commits to, not past its deadline.
    pub fn verify(&self, descriptor: &WrapChannelDescriptor, now: UnixSeconds) -> Result<(), InviteError> {
        if self.invitation.channel != descriptor.channel_id() {
            return Err(InviteError::WrongChannel);
        }
        descriptor
            .operator
            .verify(INVITE_DOMAIN, &self.invitation.signing_bytes(), &self.signature)
            .map_err(InviteError::BadSignature)?;
        if now >= self.invitation.redeem_by {
            return Err(InviteError::Expired);
        }
        Ok(())
    }
}

/// The code a provider hands to a user out of band: the channel id, the one-time seed and the
/// control-plane URL. Possession of the code is the right to redeem the invitation once.
pub struct InviteCode {
    /// The channel id: the anchor everything else is verified against.
    pub channel: ChannelId,
    seed: Zeroizing<[u8; 32]>,
    /// Where to fetch the manifest and deposit the redemption.
    pub cp_url: String,
}

impl InviteCode {
    /// Assemble a code.
    pub fn new(channel: ChannelId, seed: [u8; 32], cp_url: String) -> Result<Self, InviteError> {
        if cp_url.len() > MAX_CP_URL || !cp_url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(InviteError::Malformed);
        }
        Ok(Self { channel, seed: Zeroizing::new(seed), cp_url })
    }

    /// The commitment to this code's seed, as an invitation carries it.
    pub fn seed_commit(&self) -> [u8; 32] {
        seed_commit(&self.seed)
    }

    /// The MAC key of this code's seed.
    fn redeem_key(&self) -> RedeemKey {
        RedeemKey::derive(&self.seed)
    }

    fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut p = Zeroizing::new(Vec::with_capacity(1 + 32 + 32 + 2 + self.cp_url.len() + 4));
        p.push(CODE_VERSION);
        p.extend_from_slice(&self.channel.0);
        p.extend_from_slice(&self.seed[..]);
        p.extend_from_slice(&(self.cp_url.len() as u16).to_be_bytes());
        p.extend_from_slice(self.cp_url.as_bytes());
        let check = code_check(&p);
        p.extend_from_slice(&check);
        p
    }

    /// The printable code: `ctw1-` followed by lower-case base32. Contains the seed: treat it
    /// as a secret and never log it.
    pub fn to_code_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{INVITE_CODE_PREFIX}{}", base32_encode(&self.payload())))
    }

    /// Parse a code as typed or pasted by a user. Upper case, spaces and dashes inside the
    /// body are tolerated; a wrong checksum is reported as such.
    pub fn parse(text: &str) -> Result<Self, InviteError> {
        let text = text.trim();
        let body = match text.get(..INVITE_CODE_PREFIX.len()) {
            Some(p) if p.eq_ignore_ascii_case(INVITE_CODE_PREFIX) => &text[INVITE_CODE_PREFIX.len()..],
            _ => return Err(InviteError::Malformed),
        };
        let cleaned: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_whitespace() && *c != '-').collect());
        let raw = Zeroizing::new(base32_decode(&cleaned).ok_or(InviteError::Malformed)?);
        if raw.len() < 1 + 32 + 32 + 2 + 4 {
            return Err(InviteError::Malformed);
        }
        let (data, check) = raw.split_at(raw.len() - 4);
        if code_check(data) != check {
            return Err(InviteError::CodeChecksum);
        }
        let mut r = Reader::new(data);
        if r.u8() != Some(CODE_VERSION) {
            return Err(InviteError::Malformed);
        }
        let channel = ChannelId(r.array::<32>().ok_or(InviteError::Malformed)?);
        let seed = r.array::<32>().ok_or(InviteError::Malformed)?;
        let n = r.u16_be().ok_or(InviteError::Malformed)? as usize;
        let url = r.take(n).ok_or(InviteError::Malformed)?;
        if !r.finish() {
            return Err(InviteError::Malformed);
        }
        let cp_url = String::from_utf8(url.to_vec()).map_err(|_| InviteError::Malformed)?;
        Self::new(channel, seed, cp_url)
    }
}

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InviteCode {{ channel: {}.., seed: .. }}", crate::hex::encode(&self.channel.0[..8]))
    }
}

fn code_check(data: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(Preimage::new(CODE_CHECK_DOMAIN).finish());
    h.update(data);
    let d: [u8; 32] = h.finalize().into();
    [d[0], d[1], d[2], d[3]]
}

fn seed_commit(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(Preimage::new(SEED_COMMIT_DOMAIN).finish());
    h.update(seed);
    h.finalize().into()
}

/// The MAC key of one invitation: `SHA-256(preimage("ct-wrap-redeem-v1 key") ‖ seed)`.
///
/// `wrap` derives it from the code; `expose` derives it when it creates the invitation and
/// keeps it in its journal, because the verifier of a MAC needs the key. It is a secret of the
/// same weight as the code until the invitation is redeemed or withdrawn. Wiped on drop; its
/// `Debug` form shows nothing.
#[derive(Clone)]
pub struct RedeemKey(Zeroizing<[u8; 32]>);

impl RedeemKey {
    fn derive(seed: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(Preimage::new(REDEEM_KEY_DOMAIN).finish());
        h.update(seed);
        RedeemKey(Zeroizing::new(h.finalize().into()))
    }

    /// Restore a key from a journal.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        RedeemKey(Zeroizing::new(bytes))
    }

    /// The key bytes, for a journal that persists them. Secret.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn mac(&self, message: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..]).expect("HMAC accepts a key of any length");
        mac.update(message);
        mac
    }

    /// `HMAC-SHA-256(key, message)`.
    fn tag(&self, message: &[u8]) -> [u8; 32] {
        self.mac(message).finalize().into_bytes().into()
    }

    /// Whether `tag` is the MAC of `message`. Constant time in the tag.
    fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
        self.mac(message).verify_slice(tag).is_ok()
    }
}

impl PartialEq for RedeemKey {
    fn eq(&self, other: &Self) -> bool {
        // Compared only inside a journal; fold instead of an early exit all the same.
        self.0.iter().zip(other.0.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl Eq for RedeemKey {}

impl std::fmt::Debug for RedeemKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedeemKey(..)")
    }
}

/// What `expose` produces for one invitation.
#[derive(Debug)]
pub struct IssuedInvitation {
    /// The code for the user. Secret.
    pub code: InviteCode,
    /// The signed invitation; not secret, may be stored at the control plane.
    pub signed: SignedWrapInvitation,
    /// The MAC key of this invitation, for the journal. Secret; it never leaves the host.
    pub redeem_key: RedeemKey,
}

/// Create an invitation for the channel described by `descriptor` (step 1). The caller records
/// `signed.invitation.seed_commit` and `redeem_key` in its journal with
/// [`RedemptionJournal::record_issued`] before handing out the code.
#[allow(clippy::too_many_arguments)]
pub fn create_invitation<R: RngCore + CryptoRng>(
    operator: &HybridSigningKey,
    descriptor: &WrapChannelDescriptor,
    direction: Direction,
    rights: Rights,
    redeem_by: UnixSeconds,
    grant_expires_at: UnixSeconds,
    cp_url: &str,
    rng: &mut R,
) -> Result<IssuedInvitation, InviteError> {
    if operator.public() != &descriptor.operator {
        return Err(InviteError::NotOperator);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let channel = descriptor.channel_id();
    let code = InviteCode::new(channel, *seed, cp_url.to_string())?;
    let redeem_key = code.redeem_key();
    let invitation = WrapInvitation {
        channel,
        seed_commit: code.seed_commit(),
        direction,
        rights,
        delegable: false,
        redeem_by,
        grant_expires_at,
    };
    let signature =
        operator.sign(INVITE_DOMAIN, &invitation.signing_bytes(), rng).map_err(InviteError::BadSignature)?;
    Ok(IssuedInvitation { code, signed: SignedWrapInvitation { invitation, signature }, redeem_key })
}

/// The message of the redemption MAC: domain, channel, seed commitment, holder key, Noise key,
/// ML-KEM key. Every field has a fixed length.
pub fn redeem_mac_bytes(
    channel: &ChannelId,
    seed_commit: &[u8; 32],
    holder: &[u8; 32],
    noise_pubkey: &[u8; 32],
    holder_mlkem: &MlKemPublicKey,
) -> Vec<u8> {
    Preimage::new(REDEEM_DOMAIN)
        .fixed(&channel.0)
        .fixed(seed_commit)
        .fixed(holder)
        .fixed(noise_pubkey)
        .fixed(holder_mlkem.as_bytes())
        .finish()
}

/// What `wrap` deposits at the control plane to redeem an invitation (step 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemRequest {
    /// The invitation being redeemed.
    pub invitation: SignedWrapInvitation,
    /// The new member's holder key (Ed25519).
    pub holder: [u8; 32],
    /// The new member's Noise static key (X25519).
    pub noise_pubkey: [u8; 32],
    /// The new member's static ML-KEM-768 key.
    pub holder_mlkem: MlKemPublicKey,
    /// The holder's signature over [`member_noise_attest_bytes`] (attestation v1, unchanged).
    pub noise_attestation: [u8; 64],
    /// `HMAC-SHA-256` with the seed's [`RedeemKey`] over [`redeem_mac_bytes`].
    pub redeem_mac: [u8; 32],
}

impl RedeemRequest {
    /// Wire length of [`RedeemRequest::encode`].
    pub const WIRE_LEN: usize = 4 + SignedWrapInvitation::WIRE_LEN + 32 + 32 + MLKEM768_EK_LEN + 64 + 32;

    /// Build the request on the `wrap` side. Verifies the invitation first, so a `wrap` never
    /// authenticates a redemption for an invitation the channel's operator did not issue, and
    /// checks that the invitation commits to the code's seed.
    pub fn build(
        code: &InviteCode,
        invitation: &SignedWrapInvitation,
        descriptor: &WrapChannelDescriptor,
        holder: &SigningKey,
        noise_pubkey: &[u8; 32],
        holder_mlkem: &MlKemPublicKey,
        now: UnixSeconds,
    ) -> Result<Self, InviteError> {
        if descriptor.channel_id() != code.channel {
            return Err(InviteError::WrongChannel);
        }
        invitation.verify(descriptor, now)?;
        let commit = code.seed_commit();
        if commit != invitation.invitation.seed_commit {
            return Err(InviteError::WrongSeed);
        }
        let holder_pk = holder.verifying_key().to_bytes();
        let channel = &invitation.invitation.channel;
        let noise_attestation = holder.sign(&member_noise_attest_bytes(channel, &holder_pk, noise_pubkey)).to_bytes();
        let redeem_mac =
            code.redeem_key().tag(&redeem_mac_bytes(channel, &commit, &holder_pk, noise_pubkey, holder_mlkem));
        Ok(Self {
            invitation: invitation.clone(),
            holder: holder_pk,
            noise_pubkey: *noise_pubkey,
            holder_mlkem: holder_mlkem.clone(),
            noise_attestation,
            redeem_mac,
        })
    }

    /// `"CTQ2" ‖ invitation ‖ holder(32) ‖ noise(32) ‖ mlkem(1184) ‖ attestation(64) ‖ mac(32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(REQUEST_MAGIC);
        out.extend_from_slice(&self.invitation.encode());
        out.extend_from_slice(&self.holder);
        out.extend_from_slice(&self.noise_pubkey);
        out.extend_from_slice(self.holder_mlkem.as_bytes());
        out.extend_from_slice(&self.noise_attestation);
        out.extend_from_slice(&self.redeem_mac);
        out
    }

    /// Inverse of [`RedeemRequest::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, InviteError> {
        const M: InviteError = InviteError::Malformed;
        let mut r = Reader::new(bytes);
        if r.take(4) != Some(&REQUEST_MAGIC[..]) {
            return Err(M);
        }
        let invitation = SignedWrapInvitation::read(&mut r)?;
        let holder = r.array::<32>().ok_or(M)?;
        let noise_pubkey = r.array::<32>().ok_or(M)?;
        // Parsing validates the key (FIPS 203 §7.2).
        let holder_mlkem = MlKemPublicKey::from_bytes(r.take(MLKEM768_EK_LEN).ok_or(M)?).map_err(|_| M)?;
        let noise_attestation = r.array::<64>().ok_or(M)?;
        let redeem_mac = r.array::<32>().ok_or(M)?;
        if !r.finish() {
            return Err(M);
        }
        Ok(Self { invitation, holder, noise_pubkey, holder_mlkem, noise_attestation, redeem_mac })
    }
}

/// The state of one invitation in the provider's local journal. Every state keeps the MAC
/// key, so a request is authenticated before its state is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEntry {
    /// Issued and not yet redeemed.
    Issued {
        /// The MAC key of the invitation's seed.
        redeem_key: RedeemKey,
    },
    /// Redeemed: by whom, and the grant that was issued, so a retry gets the same answer.
    Redeemed {
        /// The MAC key of the invitation's seed.
        redeem_key: RedeemKey,
        /// The member's holder key.
        holder: [u8; 32],
        /// The member's Noise key.
        noise_pubkey: [u8; 32],
        /// The member's static ML-KEM key.
        holder_mlkem: MlKemPublicKey,
        /// The encoded grant v2.
        grant: Vec<u8>,
    },
    /// Withdrawn by the provider before redemption.
    Revoked {
        /// The MAC key of the invitation's seed.
        redeem_key: RedeemKey,
    },
}

impl JournalEntry {
    /// The MAC key of the entry.
    pub fn redeem_key(&self) -> &RedeemKey {
        match self {
            JournalEntry::Issued { redeem_key }
            | JournalEntry::Redeemed { redeem_key, .. }
            | JournalEntry::Revoked { redeem_key } => redeem_key,
        }
    }
}

/// The journal could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalError;

/// The provider's local, durable record of invitations, keyed by the seed commitment. It lives
/// on the provider's host only and holds one secret per open invitation (the [`RedeemKey`]):
/// protect it like the operator key it sits next to.
///
/// An implementation must make [`RedemptionJournal::record_redeemed`] durable before it
/// returns `Ok`: the one-time property of a seed is exactly the durability of this write. It
/// must also be atomic with respect to concurrent calls for the same invitation (the trait
/// takes `&mut self`, so a single owner serializes them).
pub trait RedemptionJournal {
    /// The entry for `seed_commit`, if any.
    fn lookup(&self, seed_commit: &[u8; 32]) -> Option<JournalEntry>;
    /// Record that an invitation was issued, with the MAC key of its seed.
    fn record_issued(&mut self, seed_commit: &[u8; 32], redeem_key: &RedeemKey) -> Result<(), JournalError>;
    /// Record a redemption. Called only for an entry that is currently [`JournalEntry::Issued`].
    fn record_redeemed(
        &mut self,
        seed_commit: &[u8; 32],
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        holder_mlkem: &MlKemPublicKey,
        grant: &[u8],
    ) -> Result<(), JournalError>;
    /// Withdraw an invitation that has not been redeemed.
    fn record_revoked(&mut self, seed_commit: &[u8; 32]) -> Result<(), JournalError>;
}

/// An in-memory [`RedemptionJournal`]. For tests and as a reference; a real `expose` persists.
#[derive(Debug, Default)]
pub struct MemoryJournal {
    entries: std::collections::HashMap<[u8; 32], JournalEntry>,
}

impl MemoryJournal {
    /// An empty journal.
    pub fn new() -> Self {
        Self::default()
    }
}

impl RedemptionJournal for MemoryJournal {
    fn lookup(&self, seed_commit: &[u8; 32]) -> Option<JournalEntry> {
        self.entries.get(seed_commit).cloned()
    }

    fn record_issued(&mut self, seed_commit: &[u8; 32], redeem_key: &RedeemKey) -> Result<(), JournalError> {
        match self.entries.get(seed_commit) {
            None => {
                self.entries.insert(*seed_commit, JournalEntry::Issued { redeem_key: redeem_key.clone() });
                Ok(())
            }
            // Never overwrite an existing entry: that would reset a redeemed or revoked seed,
            // or swap the key of an open one.
            Some(JournalEntry::Issued { redeem_key: known }) if known == redeem_key => Ok(()),
            Some(_) => Err(JournalError),
        }
    }

    fn record_redeemed(
        &mut self,
        seed_commit: &[u8; 32],
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        holder_mlkem: &MlKemPublicKey,
        grant: &[u8],
    ) -> Result<(), JournalError> {
        match self.entries.get(seed_commit) {
            Some(JournalEntry::Issued { redeem_key }) => {
                let entry = JournalEntry::Redeemed {
                    redeem_key: redeem_key.clone(),
                    holder: *holder,
                    noise_pubkey: *noise_pubkey,
                    holder_mlkem: holder_mlkem.clone(),
                    grant: grant.to_vec(),
                };
                self.entries.insert(*seed_commit, entry);
                Ok(())
            }
            _ => Err(JournalError),
        }
    }

    fn record_revoked(&mut self, seed_commit: &[u8; 32]) -> Result<(), JournalError> {
        match self.entries.get(seed_commit) {
            Some(JournalEntry::Issued { redeem_key }) => {
                let entry = JournalEntry::Revoked { redeem_key: redeem_key.clone() };
                self.entries.insert(*seed_commit, entry);
                Ok(())
            }
            Some(JournalEntry::Revoked { .. }) => Ok(()),
            _ => Err(JournalError),
        }
    }
}

/// The result of a successful redemption on the provider's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedGrant {
    /// The grant to hand back to the member. It names the member's holder key, Noise key
    /// (`grant.grant.noise_pubkey`) and ML-KEM key (`grant.grant.holder_mlkem`); the `ct-e2e/1`
    /// responder authorizes a handshake against it with
    /// [`super::grant::authorize_handshake_peer`].
    pub grant: SignedChannelGrantV2,
    /// True if this answers a retry of an earlier, identical redemption.
    pub replayed: bool,
}

/// Check a redemption request and issue the grant (step 3). Runs inside the `expose` process,
/// the only place that holds the operator key and the journal.
pub fn issue_grant<J: RedemptionJournal + ?Sized, R: RngCore + CryptoRng>(
    operator: &HybridSigningKey,
    descriptor: &WrapChannelDescriptor,
    request: &RedeemRequest,
    journal: &mut J,
    now: UnixSeconds,
    rng: &mut R,
) -> Result<IssuedGrant, InviteError> {
    if operator.public() != &descriptor.operator {
        return Err(InviteError::NotOperator);
    }
    let inv = &request.invitation.invitation;
    // The operator's own signature, re-checked: the invitation came back through an
    // untrusted store.
    request.invitation.verify(descriptor, now)?;

    // The verifier of a MAC needs the key, and the key is in the journal. An invitation the
    // journal does not know cannot be checked any further; saying so reveals only that this
    // journal has no entry for a commitment the operator signed.
    let Some(entry) = journal.lookup(&inv.seed_commit) else {
        return Err(InviteError::UnknownInvitation);
    };
    // The MAC and the attestation are checked before the state of the entry is reported, so a
    // request without the code learns nothing about whether it was redeemed or withdrawn.
    let message =
        redeem_mac_bytes(&inv.channel, &inv.seed_commit, &request.holder, &request.noise_pubkey, &request.holder_mlkem);
    if !entry.redeem_key().verify(&message, &request.redeem_mac) {
        return Err(InviteError::BadRedeemProof);
    }
    if !verify_member_noise_attestation(&inv.channel, &request.holder, &request.noise_pubkey, &request.noise_attestation)
    {
        return Err(InviteError::BadNoiseAttestation);
    }

    match entry {
        JournalEntry::Revoked { .. } => Err(InviteError::Revoked),
        JournalEntry::Redeemed { holder, noise_pubkey, holder_mlkem, grant, .. } => {
            if holder != request.holder || noise_pubkey != request.noise_pubkey || holder_mlkem != request.holder_mlkem
            {
                return Err(InviteError::AlreadyRedeemed);
            }
            // The stored grant is re-verified, including that it names the requester's keys:
            // a journal that was tampered with cannot hand out another member's grant.
            let grant = verify_grant_for_wrap_channel(
                descriptor,
                &grant,
                &request.holder,
                &request.noise_pubkey,
                &request.holder_mlkem,
                now,
            )
            .map_err(InviteError::Grant)?;
            Ok(IssuedGrant { grant, replayed: true })
        }
        JournalEntry::Issued { .. } => {
            let claims = ChannelGrantV2 {
                base: ChannelGrant {
                    channel: inv.channel,
                    holder: request.holder,
                    direction: inv.direction,
                    rights: inv.rights,
                    delegable: inv.delegable,
                    expires_at: inv.grant_expires_at,
                },
                // The keys the code's owner chose (covered by the MAC): from here on the
                // operator's hybrid signature binds them.
                noise_pubkey: request.noise_pubkey,
                holder_mlkem: request.holder_mlkem.clone(),
            };
            let grant = SignedChannelGrantV2::sign(claims, operator, rng).map_err(InviteError::Grant)?;
            journal
                .record_redeemed(
                    &inv.seed_commit,
                    &request.holder,
                    &request.noise_pubkey,
                    &request.holder_mlkem,
                    &grant.encode(),
                )
                .map_err(|_| InviteError::Journal)?;
            Ok(IssuedGrant { grant, replayed: false })
        }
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

    struct Setup {
        descriptor: WrapChannelDescriptor,
        issued: IssuedInvitation,
        journal: MemoryJournal,
    }

    fn setup() -> Setup {
        let descriptor = descriptor();
        let issued = create_invitation(
            &operator(),
            &descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            1_000,
            5_000,
            "https://cp.example.test",
            &mut rng(1),
        )
        .unwrap();
        let mut journal = MemoryJournal::new();
        journal.record_issued(&issued.signed.invitation.seed_commit, &issued.redeem_key).unwrap();
        Setup { descriptor, issued, journal }
    }

    /// A member's three keys: holder (Ed25519), Noise (X25519 public), static ML-KEM.
    fn member(n: u8) -> (SigningKey, [u8; 32], MlKemPublicKey) {
        (SigningKey::from_bytes(&[n; 32]), [n ^ 0xF0; 32], MlKemKeypair::from_seed(&[n; 64]).public().clone())
    }

    fn request(s: &Setup, n: u8) -> RedeemRequest {
        let (holder, noise, kem) = member(n);
        RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, &noise, &kem, 10).unwrap()
    }

    fn commit(s: &Setup) -> [u8; 32] {
        s.issued.signed.invitation.seed_commit
    }

    fn issued_entry(s: &Setup) -> JournalEntry {
        JournalEntry::Issued { redeem_key: s.issued.redeem_key.clone() }
    }

    #[test]
    fn the_full_protocol_yields_a_grant_the_member_can_verify() {
        let mut s = setup();
        let req = RedeemRequest::decode(&request(&s, 0x41).encode()).unwrap();
        let out = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        assert!(!out.replayed);
        let (holder, noise, kem) = member(0x41);
        let holder_pk = holder.verifying_key().to_bytes();
        assert_eq!(out.grant.grant.noise_pubkey, noise, "the grant names the Noise key of the request");
        assert_eq!(out.grant.grant.holder_mlkem, kem, "the grant names the ML-KEM key of the request");
        let g = verify_grant_for_wrap_channel(&s.descriptor, &out.grant.encode(), &holder_pk, &noise, &kem, 10).unwrap();
        assert_eq!(g.grant.base.expires_at, 5_000);
        assert_eq!(g.grant.base.direction, Direction::Initiate);
        assert_eq!(g.grant.base.rights, Rights::ReadWrite);
        assert!(!g.grant.base.delegable);
    }

    /// Review finding (Kern, round 1): the redemption must end in a grant whose hybrid
    /// signature covers the member's Noise key, and both ends must check it. Round 2: the same
    /// for the member's ML-KEM key. `wrap` refuses a grant that names another key; `expose`
    /// authorizes exactly the Noise key in the grant and takes the ML-KEM key from it.
    #[test]
    fn the_issued_grant_binds_the_members_handshake_keys_on_both_ends() {
        use crate::ctwrap::grant::authorize_handshake_peer;
        let mut s = setup();
        let req = request(&s, 0x41);
        let out = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        let (holder, noise, kem) = member(0x41);
        let (_, other_noise, other_kem) = member(0x42);
        let holder_pk = holder.verifying_key().to_bytes();
        let bytes = out.grant.encode();

        // wrap: its own keys, or nothing.
        assert!(verify_grant_for_wrap_channel(&s.descriptor, &bytes, &holder_pk, &noise, &kem, 10).is_ok());
        assert_eq!(
            verify_grant_for_wrap_channel(&s.descriptor, &bytes, &holder_pk, &[0x77; 32], &kem, 10),
            Err(GrantV2Error::WrongNoiseKey)
        );
        assert_eq!(
            verify_grant_for_wrap_channel(&s.descriptor, &bytes, &holder_pk, &noise, &other_kem, 10),
            Err(GrantV2Error::WrongMlKemKey)
        );

        // expose: the handshake key must be the one in the grant.
        let authorized = authorize_handshake_peer(&s.descriptor, &bytes, &noise, 10).unwrap();
        assert_eq!(authorized.grant.base.holder, holder_pk);
        assert_eq!(authorized.grant.holder_mlkem, kem);
        assert_eq!(
            authorize_handshake_peer(&s.descriptor, &bytes, &[0x77; 32], 10),
            Err(GrantV2Error::WrongNoiseKey)
        );
        // Another member's valid attestation for another key changes nothing: the grant decides.
        assert_eq!(
            authorize_handshake_peer(&s.descriptor, &bytes, &other_noise, 10),
            Err(GrantV2Error::WrongNoiseKey)
        );
    }

    /// A journal entry whose stored grant names other keys than the entry itself is not
    /// handed out on a retry.
    #[test]
    fn a_retry_never_returns_a_stored_grant_for_other_keys() {
        let mut s = setup();
        let req = request(&s, 0x41);
        let first = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        let entry = |grant: &SignedChannelGrantV2| JournalEntry::Redeemed {
            redeem_key: s.issued.redeem_key.clone(),
            holder: req.holder,
            noise_pubkey: req.noise_pubkey,
            holder_mlkem: req.holder_mlkem.clone(),
            grant: grant.encode(),
        };
        // Tamper with the journal: keep the entry's keys, swap in a grant for another Noise key.
        let mut claims = first.grant.grant.clone();
        claims.noise_pubkey = [0x77; 32];
        let swapped = SignedChannelGrantV2::sign(claims, &operator(), &mut rng(9)).unwrap();
        let e = entry(&swapped);
        s.journal.entries.insert(commit(&s), e);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 11, &mut rng(3)).unwrap_err(),
            InviteError::Grant(GrantV2Error::WrongNoiseKey)
        );
        // The same with a grant for another ML-KEM key.
        let mut claims = first.grant.grant.clone();
        claims.holder_mlkem = member(0x42).2;
        let swapped = SignedChannelGrantV2::sign(claims, &operator(), &mut rng(9)).unwrap();
        let e = entry(&swapped);
        s.journal.entries.insert(commit(&s), e);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 11, &mut rng(3)).unwrap_err(),
            InviteError::Grant(GrantV2Error::WrongMlKemKey)
        );
    }

    /// Negative test "reused code" (point 16): one seed, one grant. The same keys again get
    /// the stored grant; any other key is refused, whichever of the three it is.
    #[test]
    fn a_seed_yields_one_grant_and_a_retry_gets_the_same_one() {
        let mut s = setup();
        let req = request(&s, 0x41);
        let first = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        let again = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 11, &mut rng(3)).unwrap();
        assert!(again.replayed);
        assert_eq!(again.grant, first.grant, "the retry returns the stored grant, not a second one");

        // The same seed with another holder: the code was copied.
        let other = request(&s, 0x42);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &other, &mut s.journal, 12, &mut rng(4)).unwrap_err(),
            InviteError::AlreadyRedeemed
        );
        // The same holder with another Noise key.
        let (holder, noise, kem) = member(0x41);
        let build = |noise: &[u8; 32], kem: &MlKemPublicKey| {
            RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, noise, kem, 10).unwrap()
        };
        let other = build(&[9; 32], &kem);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &other, &mut s.journal, 12, &mut rng(4)).unwrap_err(),
            InviteError::AlreadyRedeemed
        );
        // The same holder and Noise key with another ML-KEM key.
        let other = build(&noise, &member(0x42).2);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &other, &mut s.journal, 12, &mut rng(4)).unwrap_err(),
            InviteError::AlreadyRedeemed
        );
        // Still exactly the first grant in the journal.
        assert!(matches!(
            s.journal.lookup(&commit(&s)),
            Some(JournalEntry::Redeemed { grant, .. }) if grant == first.grant.encode()
        ));
    }

    /// Gate G20: the control plane holds the invitation and every public key, but not the
    /// seed. Whatever it puts into the request, no grant comes out.
    #[test]
    fn a_control_plane_without_the_seed_cannot_obtain_a_grant() {
        let mut s = setup();
        let genuine = request(&s, 0x41);
        let (evil_holder, evil_noise, evil_kem) = member(0x66);
        let evil_pk = evil_holder.verifying_key().to_bytes();
        let channel = s.descriptor.channel_id();
        let attest = |noise: &[u8; 32]| evil_holder.sign(&member_noise_attest_bytes(&channel, &evil_pk, noise)).to_bytes();
        let issue = |r: &RedeemRequest, journal: &mut MemoryJournal| {
            issue_grant(&operator(), &s.descriptor, r, journal, 10, &mut rng(2)).map(|_| ())
        };

        // Swap in its own holder, Noise key and ML-KEM key, keep the genuine MAC.
        let mut r = genuine.clone();
        r.holder = evil_pk;
        r.noise_pubkey = evil_noise;
        r.holder_mlkem = evil_kem.clone();
        r.noise_attestation = attest(&evil_noise);
        assert_eq!(issue(&r, &mut s.journal), Err(InviteError::BadRedeemProof));

        // Compute the MAC itself, with every key it can think of: none is the seed's.
        let message = redeem_mac_bytes(&channel, &genuine.invitation.invitation.seed_commit, &evil_pk, &evil_noise, &evil_kem);
        for guess in [
            genuine.invitation.invitation.seed_commit,
            Sha256::digest(genuine.invitation.invitation.seed_commit).into(),
            channel.0,
            [0u8; 32],
        ] {
            let mut r2 = r.clone();
            r2.redeem_mac = RedeemKey::from_bytes(guess).tag(&message);
            assert_eq!(issue(&r2, &mut s.journal), Err(InviteError::BadRedeemProof));
        }

        // Keep the genuine holder but swap the Noise key (to sit in the middle later).
        let mut r3 = genuine.clone();
        r3.noise_pubkey = evil_noise;
        assert_eq!(issue(&r3, &mut s.journal), Err(InviteError::BadRedeemProof));

        // Keep holder and Noise key but swap the ML-KEM key (to read the member's message 2).
        let mut r4 = genuine.clone();
        r4.holder_mlkem = evil_kem;
        assert_eq!(issue(&r4, &mut s.journal), Err(InviteError::BadRedeemProof));

        // Invent an invitation for a seed of its own: no operator signature.
        let mut forged_inv = genuine.invitation.clone();
        forged_inv.invitation.seed_commit = seed_commit(&[0x67; 32]);
        let mut r5 = genuine.clone();
        r5.invitation = forged_inv;
        assert!(matches!(issue(&r5, &mut s.journal), Err(InviteError::BadSignature(_))));

        // After all of that the genuine member still redeems, and nothing was consumed.
        assert_eq!(s.journal.lookup(&commit(&s)), Some(issued_entry(&s)));
        assert_eq!(issue(&genuine, &mut s.journal), Ok(()));
    }

    /// Negative test "wrong MAC" (point 16): any changed byte of the MAC, a MAC of all zeroes
    /// and the MAC of another request are refused, and none of them consumes the invitation.
    #[test]
    fn a_wrong_mac_is_refused_and_consumes_nothing() {
        let mut s = setup();
        let genuine = request(&s, 0x41);
        for i in 0..32 {
            let mut r = genuine.clone();
            r.redeem_mac[i] ^= 0x01;
            assert_eq!(
                issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
                InviteError::BadRedeemProof,
                "byte {i}"
            );
        }
        let mut r = genuine.clone();
        r.redeem_mac = [0u8; 32];
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );
        // The valid MAC of another member's request for the same code.
        let mut r = genuine.clone();
        r.redeem_mac = request(&s, 0x42).redeem_mac;
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );
        // The valid MAC of the same member for another invitation of the same channel.
        let other = create_invitation(
            &operator(),
            &s.descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            1_000,
            5_000,
            "https://cp.example.test",
            &mut rng(7),
        )
        .unwrap();
        let (holder, noise, kem) = member(0x41);
        let for_other = RedeemRequest::build(&other.code, &other.signed, &s.descriptor, &holder, &noise, &kem, 10).unwrap();
        let mut r = genuine.clone();
        r.redeem_mac = for_other.redeem_mac;
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );

        assert_eq!(s.journal.lookup(&commit(&s)), Some(issued_entry(&s)), "nothing was consumed");
        assert!(issue_grant(&operator(), &s.descriptor, &genuine, &mut s.journal, 10, &mut rng(2)).is_ok());
    }

    /// Review finding (Kern, round 2, point 16): the proof of the code was an Ed25519 signature
    /// and the invitation carried the seed's Ed25519 public key. Whoever can turn a public key
    /// into its secret key (a quantum computer at the control plane) could redeem first. Now
    /// nothing public is a public key of the seed, and a signature is not a proof.
    #[test]
    fn nothing_public_is_a_public_key_of_the_seed_and_a_signature_with_it_proves_nothing() {
        let mut s = setup();
        let code = InviteCode::parse(&s.issued.code.to_code_string()).unwrap();
        let seed_key = SigningKey::from_bytes(&code.seed);
        let ed_public = seed_key.verifying_key().to_bytes();
        let x_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*code.seed)).to_bytes();

        // Neither public key appears in what the control plane sees.
        let genuine = request(&s, 0x41);
        for public in [&s.issued.signed.encode(), &genuine.encode()] {
            for key in [&ed_public, &x_public] {
                assert!(!public.windows(32).any(|w| w == key), "a public key of the seed is on the wire");
            }
        }
        assert_ne!(s.issued.signed.invitation.seed_commit, ed_public);

        // The proof of the previous format: an Ed25519 signature of the seed over the request.
        // Even made with the genuine seed it is not accepted, in either half.
        let inv = &genuine.invitation.invitation;
        let message =
            redeem_mac_bytes(&inv.channel, &inv.seed_commit, &genuine.holder, &genuine.noise_pubkey, &genuine.holder_mlkem);
        let signature = seed_key.sign(&message).to_bytes();
        for half in [&signature[..32], &signature[32..]] {
            let mut r = genuine.clone();
            r.redeem_mac.copy_from_slice(half);
            assert_eq!(
                issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
                InviteError::BadRedeemProof
            );
        }
    }

    /// The MAC is checked before the state of an entry is reported: without the code, a
    /// redeemed and a withdrawn invitation both answer "bad proof".
    #[test]
    fn a_request_without_the_code_does_not_learn_whether_an_invitation_was_used() {
        let mut s = setup();
        let genuine = request(&s, 0x41);
        let mut forged = genuine.clone();
        forged.redeem_mac[0] ^= 1;

        issue_grant(&operator(), &s.descriptor, &genuine, &mut s.journal, 10, &mut rng(2)).unwrap();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &forged, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof,
            "redeemed"
        );

        let mut s = setup();
        s.journal.record_revoked(&commit(&s)).unwrap();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &forged, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof,
            "withdrawn"
        );
    }

    #[test]
    fn an_invitation_that_was_never_issued_here_expired_or_withdrawn_yields_nothing() {
        // Validly signed by the operator, but absent from the journal (for example a journal
        // restored from an older backup).
        let s = setup();
        let req = request(&s, 0x41);
        let mut empty = MemoryJournal::new();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut empty, 10, &mut rng(2)).unwrap_err(),
            InviteError::UnknownInvitation
        );

        let mut s = setup();
        let req = request(&s, 0x41);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 1_000, &mut rng(2)).unwrap_err(),
            InviteError::Expired
        );

        let mut s = setup();
        let req = request(&s, 0x41);
        s.journal.record_revoked(&req.invitation.invitation.seed_commit).unwrap();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::Revoked
        );
    }

    #[test]
    fn a_bad_attestation_or_a_foreign_operator_key_is_refused() {
        let mut s = setup();
        let mut req = request(&s, 0x41);
        req.noise_attestation[0] ^= 1;
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadNoiseAttestation
        );
        let other = HybridSigningKey::from_secret_bytes(&[0x52; 64]);
        let req = request(&s, 0x41);
        assert_eq!(
            issue_grant(&other, &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::NotOperator
        );
        assert_eq!(
            create_invitation(&other, &s.descriptor, Direction::Initiate, Rights::Read, 1, 2, "x", &mut rng(1))
                .unwrap_err(),
            InviteError::NotOperator
        );
    }

    struct FailingJournal(MemoryJournal);

    impl RedemptionJournal for FailingJournal {
        fn lookup(&self, i: &[u8; 32]) -> Option<JournalEntry> {
            self.0.lookup(i)
        }
        fn record_issued(&mut self, i: &[u8; 32], k: &RedeemKey) -> Result<(), JournalError> {
            self.0.record_issued(i, k)
        }
        fn record_redeemed(
            &mut self,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &[u8; 32],
            _: &MlKemPublicKey,
            _: &[u8],
        ) -> Result<(), JournalError> {
            Err(JournalError)
        }
        fn record_revoked(&mut self, i: &[u8; 32]) -> Result<(), JournalError> {
            self.0.record_revoked(i)
        }
    }

    #[test]
    fn no_grant_is_released_if_the_journal_cannot_record_it() {
        let s = setup();
        let req = request(&s, 0x41);
        let expected = issued_entry(&s);
        let mut journal = FailingJournal(s.journal);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::Journal
        );
        assert_eq!(journal.lookup(&req.invitation.invitation.seed_commit), Some(expected));
    }

    #[test]
    fn wrap_refuses_to_redeem_a_foreign_expired_or_mismatched_invitation() {
        let s = setup();
        let (holder, noise, kem) = member(0x41);
        // Another channel's descriptor.
        let mut other = descriptor();
        other.salt = [0x99; 32];
        assert_eq!(
            RedeemRequest::build(&s.issued.code, &s.issued.signed, &other, &holder, &noise, &kem, 10).unwrap_err(),
            InviteError::WrongChannel
        );
        // Past the deadline.
        assert_eq!(
            RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, &noise, &kem, 1_000)
                .unwrap_err(),
            InviteError::Expired
        );
        // A code whose seed the invitation does not commit to.
        let wrong = InviteCode::new(s.descriptor.channel_id(), [0x77; 32], "https://cp.example.test".into()).unwrap();
        assert_eq!(
            RedeemRequest::build(&wrong, &s.issued.signed, &s.descriptor, &holder, &noise, &kem, 10).unwrap_err(),
            InviteError::WrongSeed
        );
        // An invitation whose rights were raised after signing.
        let mut tampered = s.issued.signed.clone();
        tampered.invitation.delegable = true;
        assert!(matches!(
            RedeemRequest::build(&s.issued.code, &tampered, &s.descriptor, &holder, &noise, &kem, 10).unwrap_err(),
            InviteError::BadSignature(_)
        ));
        // An invitation whose commitment was replaced after signing.
        let mut tampered = s.issued.signed.clone();
        tampered.invitation.seed_commit = seed_commit(&[0x77; 32]);
        assert!(matches!(
            RedeemRequest::build(&wrong, &tampered, &s.descriptor, &holder, &noise, &kem, 10).unwrap_err(),
            InviteError::BadSignature(_)
        ));
    }

    /// Commitment, key and MAC against values computed independently (Python `hashlib` and
    /// `hmac`): the domains and the construction are what the module documentation says.
    #[test]
    fn commitment_key_and_mac_match_independently_computed_values() {
        let code = InviteCode::new(ChannelId([1; 32]), [0xC5; 32], "https://cp".into()).unwrap();
        assert_eq!(
            crate::hex::encode(&code.seed_commit()),
            "876dd9149971dec9389aa99805452b2acf6446b9a427899a38461df3402abd27"
        );
        let key = code.redeem_key();
        assert_eq!(
            crate::hex::encode(key.as_bytes()),
            "02f440b8b83048b815744dbb41c2f01ba4f43bd270a7407830b4fe91766ed7df"
        );
        assert_ne!(&code.seed_commit(), key.as_bytes(), "commitment and key are separated by their domains");
        let message = Preimage::new(REDEEM_DOMAIN).fixed(b"abc").finish();
        let tag = key.tag(&message);
        assert_eq!(crate::hex::encode(&tag), "ebc704f403a28f0aaec4b37e438e101c91f819d6166582f037aeae7ec902700c");
        assert!(key.verify(&message, &tag));
        assert!(!key.verify(b"other", &tag));
        assert_eq!(
            crate::hex::encode(&RedeemKey::from_bytes([0x0b; 32]).tag(b"Hi There")),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );

        // HMAC by its definition (RFC 2104), on top of SHA-256 alone.
        let reference = |key: &[u8; 32], message: &[u8]| -> [u8; 32] {
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..32 {
                ipad[i] ^= key[i];
                opad[i] ^= key[i];
            }
            let inner = Sha256::new().chain_update(ipad).chain_update(message).finalize();
            Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
        };
        assert_eq!(tag, reference(key.as_bytes(), &message));
    }

    #[test]
    fn the_mac_message_is_domain_channel_commitment_and_the_three_keys() {
        let (_, noise, kem) = member(0x41);
        let bytes = redeem_mac_bytes(&ChannelId([1; 32]), &[2; 32], &[3; 32], &noise, &kem);
        let mut expected = Vec::new();
        expected.extend_from_slice(&17u32.to_le_bytes());
        expected.extend_from_slice(b"ct-wrap-redeem-v1");
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&noise);
        expected.extend_from_slice(kem.as_bytes());
        assert_eq!(bytes, expected);
    }

    #[test]
    fn the_invitation_signing_bytes_name_the_commitment() {
        let s = setup();
        let text = String::from_utf8(s.issued.signed.invitation.signing_bytes()).unwrap();
        let expected = format!(
            "ct-chan-invite:v2|{}|commit={}|initiate|rw|0|1000|5000|profile=legacy-forward",
            crate::hex::encode(&s.descriptor.channel_id().0),
            crate::hex::encode(&s.issued.code.seed_commit()),
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn the_invite_code_round_trips_and_tolerates_how_people_type() {
        let s = setup();
        let text = s.issued.code.to_code_string();
        assert!(text.starts_with("ctw1-"));
        let parsed = InviteCode::parse(&text).unwrap();
        assert_eq!(parsed.channel, s.issued.code.channel);
        assert_eq!(parsed.cp_url, "https://cp.example.test");
        assert_eq!(parsed.seed_commit(), s.issued.code.seed_commit());
        assert_eq!(parsed.redeem_key(), s.issued.redeem_key);

        let body = &text[5..];
        let grouped: String =
            body.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-");
        let typed = format!("  CTW1-{}\n", grouped.to_uppercase());
        assert_eq!(InviteCode::parse(&typed).unwrap().seed_commit(), parsed.seed_commit());
    }

    #[test]
    fn a_mistyped_or_truncated_code_is_reported_not_misread() {
        let s = setup();
        let text = s.issued.code.to_code_string().to_string();
        let mut typo = text.clone().into_bytes();
        let i = 20;
        typo[i] = if typo[i] == b'a' { b'b' } else { b'a' };
        assert_eq!(InviteCode::parse(std::str::from_utf8(&typo).unwrap()).unwrap_err(), InviteError::CodeChecksum);
        assert!(InviteCode::parse(&text[..text.len() - 8]).is_err());
        assert_eq!(InviteCode::parse("ctw2-abc").unwrap_err(), InviteError::Malformed);
        assert_eq!(InviteCode::parse("").unwrap_err(), InviteError::Malformed);
        assert_eq!(InviteCode::parse("ctw1-").unwrap_err(), InviteError::Malformed);
        assert_eq!(InviteCode::parse("ctw1-!!!!").unwrap_err(), InviteError::Malformed);
    }

    #[test]
    fn the_debug_forms_do_not_contain_the_seed_or_the_key() {
        let code = InviteCode::new(ChannelId([1; 32]), [0xEE; 32], "https://cp".into()).unwrap();
        assert!(!format!("{code:?}").contains("eeee"));
        let key = RedeemKey::from_bytes([0xEE; 32]);
        let entry = JournalEntry::Issued { redeem_key: key.clone() };
        for text in [format!("{key:?}"), format!("{entry:?}")] {
            assert!(!text.to_lowercase().contains("eeee"), "{text}");
            assert!(!text.contains("238"), "{text}");
        }
    }

    #[test]
    fn wire_forms_are_strict() {
        let s = setup();
        let inv = s.issued.signed.encode();
        assert_eq!(inv.len(), SignedWrapInvitation::WIRE_LEN);
        assert_eq!(SignedWrapInvitation::decode(&inv).unwrap(), s.issued.signed);
        assert!(SignedWrapInvitation::decode(&inv[..inv.len() - 1]).is_err());
        let mut longer = inv.clone();
        longer.push(0);
        assert!(SignedWrapInvitation::decode(&longer).is_err());

        let req = request(&s, 0x41).encode();
        assert_eq!(req.len(), RedeemRequest::WIRE_LEN);
        assert_eq!(RedeemRequest::decode(&req).unwrap(), request(&s, 0x41));
        assert!(RedeemRequest::decode(&req[..req.len() - 1]).is_err());
        let mut longer = req.clone();
        longer.push(0);
        assert!(RedeemRequest::decode(&longer).is_err());
        let mut magic = req.clone();
        magic[0] = b'X';
        assert!(RedeemRequest::decode(&magic).is_err());
        // An ML-KEM key that fails the FIPS 203 check: the request does not decode.
        let kem_at = 4 + SignedWrapInvitation::WIRE_LEN + 64;
        let mut bad_key = req.clone();
        bad_key[kem_at..kem_at + 3].copy_from_slice(&[0xFF; 3]);
        assert_eq!(RedeemRequest::decode(&bad_key).unwrap_err(), InviteError::Malformed);
    }

    #[test]
    fn the_memory_journal_never_resets_a_used_seed() {
        let mut j = MemoryJournal::new();
        let id = [1u8; 32];
        let key = RedeemKey::from_bytes([7; 32]);
        let kem = member(0x41).2;
        j.record_issued(&id, &key).unwrap();
        j.record_issued(&id, &key).unwrap();
        assert_eq!(
            j.record_issued(&id, &RedeemKey::from_bytes([8; 32])),
            Err(JournalError),
            "the key of an open invitation cannot be replaced"
        );
        j.record_redeemed(&id, &[2; 32], &[3; 32], &kem, b"grant").unwrap();
        assert_eq!(j.record_issued(&id, &key), Err(JournalError), "a redeemed seed cannot be re-issued");
        assert_eq!(j.record_redeemed(&id, &[2; 32], &[3; 32], &kem, b"grant"), Err(JournalError));
        assert_eq!(j.record_revoked(&id), Err(JournalError), "a redeemed invitation is revoked via its grant");
        assert_eq!(j.record_redeemed(&[9; 32], &[2; 32], &[3; 32], &kem, b"grant"), Err(JournalError));
        assert_eq!(j.lookup(&id).unwrap().redeem_key(), &key, "the key stays with the entry in every state");
    }
}
