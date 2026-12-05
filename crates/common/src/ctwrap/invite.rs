//! Invitation v2, the invite code, and the one-time-seed redemption protocol.
//!
//! The operator key never leaves the provider's host and the control plane only stores bytes:
//!
//! 1. **`expose` invites.** It creates a one-time Ed25519 identity. The 32-byte seed goes
//!    into the [`InviteCode`] the provider hands to the user out of band; the public key goes
//!    into a [`SignedWrapInvitation`], signed with the operator's hybrid key, and into the
//!    local [`RedemptionJournal`] as *issued*.
//! 2. **`wrap` redeems.** It verifies the manifest against the channel id in the code
//!    ([`super::channel_id`]), creates its own holder and Noise keys, and builds a
//!    [`RedeemRequest`]: the invitation, its holder and Noise public keys, the v1 Noise
//!    attestation signed by the holder, and a proof signed with the seed over
//!    `channel ‖ invitee ‖ holder ‖ noise key`. It deposits the request at the control plane.
//! 3. **`expose` issues.** The running `expose` process collects the request and calls
//!    [`issue_grant`], which checks the operator signature on the invitation, the journal
//!    (issued, not yet redeemed), the seed proof and the attestation, signs a grant v2 with
//!    the operator key, and records the redemption in the journal before returning. The grant
//!    names the holder key **and** the Noise key from the request, both under the operator's
//!    hybrid signature. It goes back through the control plane; `wrap` verifies it with
//!    [`super::grant::verify_grant_for_wrap_channel`] against its own two keys, and `expose`
//!    later authorizes a handshake key with [`super::grant::authorize_handshake_peer`] against
//!    the grant, not against the journal or the attestation.
//!
//! The control plane can neither produce a seed proof (it never sees the seed) nor sign a
//! grant (it never sees the operator key). A request it invents, or one that names a holder
//! other than the one the seed's owner chose, fails in step 3. What it can do is drop or
//! delay requests.
//!
//! One seed is one grant. A second request with the same seed and the *same* holder and Noise
//! key returns the stored grant (a retry after a lost answer); with different keys it is
//! refused. Whoever holds the code first wins, which is why the code is a bearer secret and
//! its delivery path is part of the trust model.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::channel_id::WrapChannelDescriptor;
use super::grant::{
    direction_byte, direction_from_byte, direction_label, rights_byte, rights_from_byte, rights_label,
    verify_grant_for_wrap_channel, ChannelGrantV2, GrantV2Error, SignedChannelGrantV2,
};
use super::hybrid_sig::{HybridSigError, HybridSignature, HybridSigningKey};
use super::wire::{base32_decode, base32_encode, Reader};
use super::PROFILE_LEGACY_FORWARD;
use crate::channel::{
    member_noise_attest_bytes, verify_member_noise_attestation, ChannelGrant, ChannelId, Direction, Rights, UnixSeconds,
};
use crate::preimage::Preimage;

const INVITE_MAGIC: &[u8; 4] = b"CTI2";
const REQUEST_MAGIC: &[u8; 4] = b"CTQ2";
const INVITE_DOMAIN: &[u8] = b"ct-chan-invite-v2";
const REDEEM_DOMAIN: &[u8] = b"ct-wrap-redeem-v2";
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
    /// The proof signed with the one-time seed does not verify.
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
    /// Public key of the one-time identity whose seed is in the invite code.
    pub invitee_identity: [u8; 32],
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
            "ct-chan-invite:v2|{}|{}|{}|{}|{}|{}|{}|profile={}",
            crate::hex::encode(&self.channel.0),
            crate::hex::encode(&self.invitee_identity),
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

    /// `"CTI2" ‖ channel(32) ‖ invitee(32) ‖ direction(1) ‖ rights(1) ‖ delegable(1) ‖
    /// redeem_by(u64 LE) ‖ grant_expires_at(u64 LE) ‖ signature(3374)`.
    pub fn encode(&self) -> Vec<u8> {
        let i = &self.invitation;
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(INVITE_MAGIC);
        out.extend_from_slice(&i.channel.0);
        out.extend_from_slice(&i.invitee_identity);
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
        let invitee_identity = r.array::<32>().ok_or(M)?;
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
                invitee_identity,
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

    /// The public key of the one-time identity.
    pub fn invitee_identity(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed).verifying_key().to_bytes()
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

/// What `expose` produces for one invitation.
#[derive(Debug)]
pub struct IssuedInvitation {
    /// The code for the user. Secret.
    pub code: InviteCode,
    /// The signed invitation; not secret, may be stored at the control plane.
    pub signed: SignedWrapInvitation,
}

/// Create an invitation for the channel described by `descriptor` (step 1). The caller records
/// `signed.invitation.invitee_identity` in its journal with [`RedemptionJournal::record_issued`]
/// before handing out the code.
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
    let invitation = WrapInvitation {
        channel,
        invitee_identity: code.invitee_identity(),
        direction,
        rights,
        delegable: false,
        redeem_by,
        grant_expires_at,
    };
    let signature =
        operator.sign(INVITE_DOMAIN, &invitation.signing_bytes(), rng).map_err(InviteError::BadSignature)?;
    Ok(IssuedInvitation { code, signed: SignedWrapInvitation { invitation, signature } })
}

/// The bytes the one-time seed signs to redeem: domain, channel, invitee, holder, Noise key.
pub fn redeem_proof_bytes(
    channel: &ChannelId,
    invitee_identity: &[u8; 32],
    holder: &[u8; 32],
    noise_pubkey: &[u8; 32],
) -> Vec<u8> {
    Preimage::new(REDEEM_DOMAIN).fixed(&channel.0).fixed(invitee_identity).fixed(holder).fixed(noise_pubkey).finish()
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
    /// The holder's signature over [`member_noise_attest_bytes`] (attestation v1, unchanged).
    pub noise_attestation: [u8; 64],
    /// The one-time seed's signature over [`redeem_proof_bytes`].
    pub redeem_proof: [u8; 64],
}

impl RedeemRequest {
    /// Wire length of [`RedeemRequest::encode`].
    pub const WIRE_LEN: usize = 4 + SignedWrapInvitation::WIRE_LEN + 32 + 32 + 64 + 64;

    /// Build the request on the `wrap` side. Verifies the invitation first, so a `wrap` never
    /// signs a redemption for an invitation the channel's operator did not issue, and checks
    /// that the code's seed is the invitation's identity.
    pub fn build(
        code: &InviteCode,
        invitation: &SignedWrapInvitation,
        descriptor: &WrapChannelDescriptor,
        holder: &SigningKey,
        noise_pubkey: &[u8; 32],
        now: UnixSeconds,
    ) -> Result<Self, InviteError> {
        if descriptor.channel_id() != code.channel {
            return Err(InviteError::WrongChannel);
        }
        invitation.verify(descriptor, now)?;
        let invitee = SigningKey::from_bytes(&code.seed);
        if invitee.verifying_key().to_bytes() != invitation.invitation.invitee_identity {
            return Err(InviteError::WrongSeed);
        }
        let holder_pk = holder.verifying_key().to_bytes();
        let channel = &invitation.invitation.channel;
        let noise_attestation = holder.sign(&member_noise_attest_bytes(channel, &holder_pk, noise_pubkey)).to_bytes();
        let redeem_proof = invitee
            .sign(&redeem_proof_bytes(channel, &invitation.invitation.invitee_identity, &holder_pk, noise_pubkey))
            .to_bytes();
        Ok(Self {
            invitation: invitation.clone(),
            holder: holder_pk,
            noise_pubkey: *noise_pubkey,
            noise_attestation,
            redeem_proof,
        })
    }

    /// `"CTQ2" ‖ invitation ‖ holder(32) ‖ noise(32) ‖ attestation(64) ‖ proof(64)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(REQUEST_MAGIC);
        out.extend_from_slice(&self.invitation.encode());
        out.extend_from_slice(&self.holder);
        out.extend_from_slice(&self.noise_pubkey);
        out.extend_from_slice(&self.noise_attestation);
        out.extend_from_slice(&self.redeem_proof);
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
        let noise_attestation = r.array::<64>().ok_or(M)?;
        let redeem_proof = r.array::<64>().ok_or(M)?;
        if !r.finish() {
            return Err(M);
        }
        Ok(Self { invitation, holder, noise_pubkey, noise_attestation, redeem_proof })
    }
}

/// The state of one invitation in the provider's local journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEntry {
    /// Issued and not yet redeemed.
    Issued,
    /// Redeemed: by whom, and the grant that was issued, so a retry gets the same answer.
    Redeemed {
        /// The member's holder key.
        holder: [u8; 32],
        /// The member's Noise key.
        noise_pubkey: [u8; 32],
        /// The encoded grant v2.
        grant: Vec<u8>,
    },
    /// Withdrawn by the provider before redemption.
    Revoked,
}

/// The journal could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalError;

/// The provider's local, durable record of invitations. It lives on the provider's host only.
///
/// An implementation must make [`RedemptionJournal::record_redeemed`] durable before it
/// returns `Ok`: the one-time property of a seed is exactly the durability of this write. It
/// must also be atomic with respect to concurrent calls for the same invitation (the trait
/// takes `&mut self`, so a single owner serializes them).
pub trait RedemptionJournal {
    /// The entry for `invitee_identity`, if any.
    fn lookup(&self, invitee_identity: &[u8; 32]) -> Option<JournalEntry>;
    /// Record that an invitation was issued.
    fn record_issued(&mut self, invitee_identity: &[u8; 32]) -> Result<(), JournalError>;
    /// Record a redemption. Called only for an entry that is currently [`JournalEntry::Issued`].
    fn record_redeemed(
        &mut self,
        invitee_identity: &[u8; 32],
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        grant: &[u8],
    ) -> Result<(), JournalError>;
    /// Withdraw an invitation that has not been redeemed.
    fn record_revoked(&mut self, invitee_identity: &[u8; 32]) -> Result<(), JournalError>;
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
    fn lookup(&self, invitee_identity: &[u8; 32]) -> Option<JournalEntry> {
        self.entries.get(invitee_identity).cloned()
    }

    fn record_issued(&mut self, invitee_identity: &[u8; 32]) -> Result<(), JournalError> {
        match self.entries.get(invitee_identity) {
            None => {
                self.entries.insert(*invitee_identity, JournalEntry::Issued);
                Ok(())
            }
            // Never overwrite an existing entry: that would reset a redeemed or revoked seed.
            Some(JournalEntry::Issued) => Ok(()),
            Some(_) => Err(JournalError),
        }
    }

    fn record_redeemed(
        &mut self,
        invitee_identity: &[u8; 32],
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        grant: &[u8],
    ) -> Result<(), JournalError> {
        match self.entries.get(invitee_identity) {
            Some(JournalEntry::Issued) => {
                self.entries.insert(
                    *invitee_identity,
                    JournalEntry::Redeemed { holder: *holder, noise_pubkey: *noise_pubkey, grant: grant.to_vec() },
                );
                Ok(())
            }
            _ => Err(JournalError),
        }
    }

    fn record_revoked(&mut self, invitee_identity: &[u8; 32]) -> Result<(), JournalError> {
        match self.entries.get(invitee_identity) {
            Some(JournalEntry::Issued) => {
                self.entries.insert(*invitee_identity, JournalEntry::Revoked);
                Ok(())
            }
            Some(JournalEntry::Revoked) => Ok(()),
            _ => Err(JournalError),
        }
    }
}

/// The result of a successful redemption on the provider's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedGrant {
    /// The grant to hand back to the member. It names the member's holder key and Noise key
    /// (`grant.grant.noise_pubkey`); the `ct-e2e/1` responder authorizes a handshake key
    /// against it with [`super::grant::authorize_handshake_peer`].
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

    // The proofs are checked before the journal is consulted, so an unauthenticated request
    // learns nothing about the state of a seed.
    let invitee = VerifyingKey::from_bytes(&inv.invitee_identity).map_err(|_| InviteError::BadRedeemProof)?;
    let proof = redeem_proof_bytes(&inv.channel, &inv.invitee_identity, &request.holder, &request.noise_pubkey);
    if invitee.verify_strict(&proof, &ed25519_dalek::Signature::from_bytes(&request.redeem_proof)).is_err() {
        return Err(InviteError::BadRedeemProof);
    }
    if !verify_member_noise_attestation(&inv.channel, &request.holder, &request.noise_pubkey, &request.noise_attestation)
    {
        return Err(InviteError::BadNoiseAttestation);
    }

    match journal.lookup(&inv.invitee_identity) {
        None => Err(InviteError::UnknownInvitation),
        Some(JournalEntry::Revoked) => Err(InviteError::Revoked),
        Some(JournalEntry::Redeemed { holder, noise_pubkey, grant }) => {
            if holder != request.holder || noise_pubkey != request.noise_pubkey {
                return Err(InviteError::AlreadyRedeemed);
            }
            // The stored grant is re-verified, including that it names the requester's two
            // keys: a journal that was tampered with cannot hand out another member's grant.
            let grant =
                verify_grant_for_wrap_channel(descriptor, &grant, &request.holder, &request.noise_pubkey, now)
                    .map_err(InviteError::Grant)?;
            Ok(IssuedGrant { grant, replayed: true })
        }
        Some(JournalEntry::Issued) => {
            let claims = ChannelGrantV2 {
                base: ChannelGrant {
                    channel: inv.channel,
                    holder: request.holder,
                    direction: inv.direction,
                    rights: inv.rights,
                    delegable: inv.delegable,
                    expires_at: inv.grant_expires_at,
                },
                // The key the seed's owner chose (covered by the seed proof) and the holder
                // attested: from here on the operator's hybrid signature binds it.
                noise_pubkey: request.noise_pubkey,
            };
            let grant = SignedChannelGrantV2::sign(claims, operator, rng).map_err(InviteError::Grant)?;
            journal
                .record_redeemed(&inv.invitee_identity, &request.holder, &request.noise_pubkey, &grant.encode())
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
        journal.record_issued(&issued.signed.invitation.invitee_identity).unwrap();
        Setup { descriptor, issued, journal }
    }

    fn member(n: u8) -> (SigningKey, [u8; 32]) {
        (SigningKey::from_bytes(&[n; 32]), [n ^ 0xF0; 32])
    }

    fn request(s: &Setup, n: u8) -> RedeemRequest {
        let (holder, noise) = member(n);
        RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, &noise, 10).unwrap()
    }

    #[test]
    fn the_full_protocol_yields_a_grant_the_member_can_verify() {
        let mut s = setup();
        let req = RedeemRequest::decode(&request(&s, 0x41).encode()).unwrap();
        let out = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        assert!(!out.replayed);
        let (holder, noise) = member(0x41);
        let holder_pk = holder.verifying_key().to_bytes();
        assert_eq!(out.grant.grant.noise_pubkey, noise, "the grant names the Noise key of the request");
        let g = verify_grant_for_wrap_channel(&s.descriptor, &out.grant.encode(), &holder_pk, &noise, 10).unwrap();
        assert_eq!(g.grant.base.expires_at, 5_000);
        assert_eq!(g.grant.base.direction, Direction::Initiate);
        assert_eq!(g.grant.base.rights, Rights::ReadWrite);
        assert!(!g.grant.base.delegable);
    }

    /// Review finding (Kern, round 1): the redemption must end in a grant whose hybrid
    /// signature covers the member's Noise key, and both ends must check it. `wrap` refuses a
    /// grant that names another Noise key; `expose` authorizes exactly the key in the grant.
    #[test]
    fn the_issued_grant_binds_the_members_noise_key_on_both_ends() {
        use crate::ctwrap::grant::authorize_handshake_peer;
        let mut s = setup();
        let req = request(&s, 0x41);
        let out = issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 10, &mut rng(2)).unwrap();
        let (holder, noise) = member(0x41);
        let holder_pk = holder.verifying_key().to_bytes();
        let bytes = out.grant.encode();

        // wrap: its own keys, or nothing.
        assert!(verify_grant_for_wrap_channel(&s.descriptor, &bytes, &holder_pk, &noise, 10).is_ok());
        assert_eq!(
            verify_grant_for_wrap_channel(&s.descriptor, &bytes, &holder_pk, &[0x77; 32], 10),
            Err(GrantV2Error::WrongNoiseKey)
        );

        // expose: the handshake key must be the one in the grant.
        let authorized = authorize_handshake_peer(&s.descriptor, &bytes, &noise, 10).unwrap();
        assert_eq!(authorized.grant.base.holder, holder_pk);
        assert_eq!(
            authorize_handshake_peer(&s.descriptor, &bytes, &[0x77; 32], 10),
            Err(GrantV2Error::WrongNoiseKey)
        );
        // Another member's valid attestation for another key changes nothing: the grant decides.
        let (_, other_noise) = member(0x42);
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
        // Tamper with the journal: keep the entry's keys, swap in a grant for another Noise key.
        let mut claims = first.grant.grant.clone();
        claims.noise_pubkey = [0x77; 32];
        let swapped = SignedChannelGrantV2::sign(claims, &operator(), &mut rng(9)).unwrap();
        let invitee = s.issued.signed.invitation.invitee_identity;
        s.journal.entries.insert(
            invitee,
            JournalEntry::Redeemed { holder: req.holder, noise_pubkey: req.noise_pubkey, grant: swapped.encode() },
        );
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut s.journal, 11, &mut rng(3)).unwrap_err(),
            InviteError::Grant(GrantV2Error::WrongNoiseKey)
        );
    }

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
        let (holder, _) = member(0x41);
        let other = RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, &[9; 32], 10).unwrap();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &other, &mut s.journal, 12, &mut rng(4)).unwrap_err(),
            InviteError::AlreadyRedeemed
        );
    }

    /// Gate G20: the control plane holds the invitation and every public key, but not the
    /// seed. Whatever it puts into the request, no grant comes out.
    #[test]
    fn a_control_plane_without_the_seed_cannot_obtain_a_grant() {
        let mut s = setup();
        let genuine = request(&s, 0x41);
        let (evil_holder, evil_noise) = member(0x66);
        let evil_pk = evil_holder.verifying_key().to_bytes();
        let channel = s.descriptor.channel_id();

        // Swap in its own holder, keep the genuine proof.
        let mut r = genuine.clone();
        r.holder = evil_pk;
        r.noise_pubkey = evil_noise;
        r.noise_attestation = evil_holder.sign(&member_noise_attest_bytes(&channel, &evil_pk, &evil_noise)).to_bytes();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );

        // Sign the proof with its own key instead of the seed.
        let mut r2 = r.clone();
        r2.redeem_proof = evil_holder
            .sign(&redeem_proof_bytes(&channel, &genuine.invitation.invitation.invitee_identity, &evil_pk, &evil_noise))
            .to_bytes();
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r2, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );

        // Keep the genuine holder but swap the Noise key (to sit in the middle later).
        let mut r3 = genuine.clone();
        r3.noise_pubkey = evil_noise;
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &r3, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadRedeemProof
        );

        // Invent an invitation for its own one-time identity: no operator signature.
        let own_seed = SigningKey::from_bytes(&[0x67; 32]);
        let mut forged_inv = genuine.invitation.clone();
        forged_inv.invitation.invitee_identity = own_seed.verifying_key().to_bytes();
        let mut r4 = genuine.clone();
        r4.invitation = forged_inv;
        assert!(matches!(
            issue_grant(&operator(), &s.descriptor, &r4, &mut s.journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::BadSignature(_)
        ));

        // After all of that the genuine member still redeems, and nothing was consumed.
        assert_eq!(s.journal.lookup(&genuine.invitation.invitation.invitee_identity), Some(JournalEntry::Issued));
        assert!(issue_grant(&operator(), &s.descriptor, &genuine, &mut s.journal, 10, &mut rng(2)).is_ok());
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
        s.journal.record_revoked(&req.invitation.invitation.invitee_identity).unwrap();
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
        fn record_issued(&mut self, i: &[u8; 32]) -> Result<(), JournalError> {
            self.0.record_issued(i)
        }
        fn record_redeemed(&mut self, _: &[u8; 32], _: &[u8; 32], _: &[u8; 32], _: &[u8]) -> Result<(), JournalError> {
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
        let mut journal = FailingJournal(s.journal);
        assert_eq!(
            issue_grant(&operator(), &s.descriptor, &req, &mut journal, 10, &mut rng(2)).unwrap_err(),
            InviteError::Journal
        );
        assert_eq!(journal.lookup(&req.invitation.invitation.invitee_identity), Some(JournalEntry::Issued));
    }

    #[test]
    fn wrap_refuses_to_redeem_a_foreign_expired_or_mismatched_invitation() {
        let s = setup();
        let (holder, noise) = member(0x41);
        // Another channel's descriptor.
        let mut other = descriptor();
        other.salt = [0x99; 32];
        assert_eq!(
            RedeemRequest::build(&s.issued.code, &s.issued.signed, &other, &holder, &noise, 10).unwrap_err(),
            InviteError::WrongChannel
        );
        // Past the deadline.
        assert_eq!(
            RedeemRequest::build(&s.issued.code, &s.issued.signed, &s.descriptor, &holder, &noise, 1_000).unwrap_err(),
            InviteError::Expired
        );
        // A code whose seed is not the invitation's identity.
        let wrong = InviteCode::new(s.descriptor.channel_id(), [0x77; 32], "https://cp.example.test".into()).unwrap();
        assert_eq!(
            RedeemRequest::build(&wrong, &s.issued.signed, &s.descriptor, &holder, &noise, 10).unwrap_err(),
            InviteError::WrongSeed
        );
        // An invitation whose rights were raised after signing.
        let mut tampered = s.issued.signed.clone();
        tampered.invitation.delegable = true;
        assert!(matches!(
            RedeemRequest::build(&s.issued.code, &tampered, &s.descriptor, &holder, &noise, 10).unwrap_err(),
            InviteError::BadSignature(_)
        ));
    }

    #[test]
    fn the_invite_code_round_trips_and_tolerates_how_people_type() {
        let s = setup();
        let text = s.issued.code.to_code_string();
        assert!(text.starts_with("ctw1-"));
        let parsed = InviteCode::parse(&text).unwrap();
        assert_eq!(parsed.channel, s.issued.code.channel);
        assert_eq!(parsed.cp_url, "https://cp.example.test");
        assert_eq!(parsed.invitee_identity(), s.issued.code.invitee_identity());

        let body = &text[5..];
        let grouped: String =
            body.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-");
        let typed = format!("  CTW1-{}\n", grouped.to_uppercase());
        assert_eq!(InviteCode::parse(&typed).unwrap().invitee_identity(), parsed.invitee_identity());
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
    fn the_debug_form_of_a_code_does_not_contain_the_seed() {
        let code = InviteCode::new(ChannelId([1; 32]), [0xEE; 32], "https://cp".into()).unwrap();
        assert!(!format!("{code:?}").contains("eeee"));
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
        assert!(RedeemRequest::decode(&req[..req.len() - 1]).is_err());
        let mut longer = req.clone();
        longer.push(0);
        assert!(RedeemRequest::decode(&longer).is_err());
        let mut magic = req.clone();
        magic[0] = b'X';
        assert!(RedeemRequest::decode(&magic).is_err());
    }

    #[test]
    fn the_memory_journal_never_resets_a_used_seed() {
        let mut j = MemoryJournal::new();
        let id = [1u8; 32];
        j.record_issued(&id).unwrap();
        j.record_issued(&id).unwrap();
        j.record_redeemed(&id, &[2; 32], &[3; 32], b"grant").unwrap();
        assert_eq!(j.record_issued(&id), Err(JournalError), "a redeemed seed cannot be re-issued");
        assert_eq!(j.record_redeemed(&id, &[2; 32], &[3; 32], b"grant"), Err(JournalError));
        assert_eq!(j.record_revoked(&id), Err(JournalError), "a redeemed invitation is revoked via its grant");
        assert_eq!(j.record_redeemed(&[9; 32], &[2; 32], &[3; 32], b"grant"), Err(JournalError));
    }
}
